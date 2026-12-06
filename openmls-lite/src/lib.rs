mod recovery;

use openmls::prelude::*;
use wasm_bindgen::{prelude::*, JsCast};

use openmls::group::{MlsGroup, MlsGroupCreateConfig, StagedWelcome};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{signatures::Signer, OpenMlsProvider};
use tls_codec::{Serialize, Deserialize};
use std::rc::Rc;
use std::collections::HashMap;

type Provider = openmls_rust_crypto::OpenMlsRustCrypto;

#[wasm_bindgen]
pub struct Client {
    provider: Rc<Provider>,
    signer: Rc<SignatureKeyPair>,
    credential: CredentialWithKey,
}

#[wasm_bindgen]
impl Client {
    #[wasm_bindgen(constructor)]
    pub fn new(workspace_cert: &[u8], identity: String) -> Result<Client, JsValue> {
        let provider = Rc::new(Provider::default());
        let suite = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;
        let credential_payload = encode_workspace_credential(identity.as_bytes(), workspace_cert)?;
        let (credential, signer) = generate_credential_with_key(
            credential_payload,
            CredentialType::Basic,
            suite.signature_algorithm(),
            provider.as_ref(),
        )?;
        Ok(Client {provider, signer: Rc::new(signer), credential})
    }

    #[wasm_bindgen]
    pub fn create_group(&self) -> Result<Group, JsValue> {
        self.create_recovery_group(None)
    }

    #[wasm_bindgen]
    pub fn create_recovery_group(&self, authority: Option<String>) -> Result<Group, JsValue> {
        let extensions = recovery::leaf_extensions(self.provider.as_ref(), false).map_err(err)?;
        let mut config = MlsGroupCreateConfig::builder()
            .ciphersuite(Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256)
            .use_ratchet_tree_extension(true)
            .capabilities(recovery::capabilities())
            .with_leaf_node_extensions(extensions).map_err(err)?;
        if let Some(authority) = authority {
            config = config.wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY).with_group_context_extensions(recovery::authority_extensions(&authority, self.signer.public()).map_err(err)?).map_err(err)?;
        }
        let group = MlsGroup::new(
            self.provider.as_ref(),
            self.signer.as_ref(),
            &config.build(),
            self.credential.clone(),
        )
        .map_err(err)?;
        Ok(Group { group, provider: self.provider.clone(), signer: self.signer.clone() })
    }

    #[wasm_bindgen]
    pub fn key_package(&self) -> Result<Vec<u8>, JsValue> {
        let suite = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;
        let kp = KeyPackage::builder()
            .leaf_node_capabilities(recovery::capabilities())
            .leaf_node_extensions(recovery::leaf_extensions(self.provider.as_ref(), false).map_err(err)?)
            .build(suite, self.provider.as_ref(), self.signer.as_ref(), self.credential.clone()).map_err(err)?;
        let kp = kp.key_package();
        kp.tls_serialize_detached().map_err(err)
    }

    #[wasm_bindgen]
    pub fn key_package_identity(&self, kp_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
        let kp = parse_key_package(self.provider.as_ref(), kp_bytes)?;
        let credential = kp.leaf_node().credential();
        if credential.credential_type() != CredentialType::Basic {
            return Err(JsValue::from_str("Unsupported MLS credential type"));
        }
        let (identity, _workspace_cert) = decode_workspace_credential(credential.serialized_content())?;
        Ok(identity.to_vec())
    }

    #[wasm_bindgen]
    pub fn join_from_welcome(
        &self,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: Option<Box<[u8]>>
    ) -> Result<Group, JsValue> {
        let mls_message_in = MlsMessageIn::tls_deserialize(&mut welcome_bytes.as_ref()).map_err(err)?;
        let welcome = match mls_message_in.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => unreachable!("Unexpected message type, expected Welcome."),
        };

        // Build a join config that expects the ratchet tree extension in the Welcome
        let join_cfg = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();

        let tree = ratchet_tree_bytes
            .map(|b| RatchetTreeIn::tls_deserialize(&mut b.as_ref()))
            .transpose()
            .map_err(err)?;

        let staged = StagedWelcome::new_from_welcome(self.provider.as_ref(), &join_cfg, welcome, tree)
            .map_err(err)?;
        let mut group = staged.into_group(self.provider.as_ref()).map_err(err)?;
        if group.extensions().unknown(recovery::RECOVERY_AUTHORITY_EXTENSION).is_some() {
            let config = MlsGroupJoinConfig::builder().use_ratchet_tree_extension(true)
                .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY).build();
            group.set_configuration(self.provider.storage(), &config).map_err(err)?;
        }
        Ok(Group { group, provider: self.provider.clone(), signer: self.signer.clone() })
    }

    #[wasm_bindgen]
    pub fn export_storage_snapshot(&self) -> Result<Vec<u8>, JsValue> {
        let values = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| JsValue::from_str("Failed to read MLS storage"))?;
        encode_storage_snapshot(&values)
    }

    #[wasm_bindgen]
    pub fn import_storage_snapshot(&self, snapshot: &[u8]) -> Result<(), JsValue> {
        let decoded = decode_storage_snapshot(snapshot)?;
        let mut values = self
            .provider
            .storage()
            .values
            .write()
            .map_err(|_| JsValue::from_str("Failed to write MLS storage"))?;
        values.clear();
        values.extend(decoded);
        Ok(())
    }

    #[wasm_bindgen]
    pub fn load_group(&self, group_id_bytes: &[u8]) -> Result<Group, JsValue> {
        load_stored_group(self.provider.clone(), group_id_bytes)
    }
}


fn load_stored_group(provider: Rc<Provider>, group_id_bytes: &[u8]) -> Result<Group, JsValue> {
        let group_id = GroupId::from_slice(group_id_bytes);
        let group = MlsGroup::load(provider.storage(), &group_id)
            .map_err(err)?
            .ok_or_else(|| JsValue::from_str("MLS group not found in storage"))?;

        // Read signer identity from restored group state.
        let sig_pub = group
            .own_leaf_node()
            .ok_or_else(|| JsValue::from_str("MLS group missing own leaf node"))?
            .signature_key()
            .as_slice()
            .to_vec();

        let sig_scheme = group.ciphersuite().signature_algorithm();

        // Reconstruct the matching private signing key from provider storage.
        let signer = SignatureKeyPair::read(provider.storage(), &sig_pub, sig_scheme)
            .ok_or_else(|| JsValue::from_str("MLS signer keypair not found in storage"))?;

        Ok(Group {
            group,
            provider: provider.clone(),
            signer: Rc::new(signer),
        })
}


#[wasm_bindgen]
pub struct Group {
    group: MlsGroup,
    provider: Rc<Provider>,
    signer: Rc<SignatureKeyPair>,
}

#[wasm_bindgen]
impl Group {
    #[wasm_bindgen]
    pub fn restore_storage(snapshot: &[u8], group_id: &[u8]) -> Result<Group, JsValue> {
        let provider = Rc::new(Provider::default());
        provider.storage().values.write().map_err(err)?.extend(decode_storage_snapshot(snapshot)?);
        load_stored_group(provider, group_id)
    }

    #[wasm_bindgen]
    pub fn fork(&self) -> Result<Group, JsValue> {
        Self::restore_storage(&self.export_storage_snapshot()?, self.group.group_id().as_slice())
    }

    fn provider(&self) -> &Provider { self.provider.as_ref() }

    #[wasm_bindgen]
    pub fn apply_commit(&mut self, commit_bytes: &[u8]) -> Result<(), JsValue> {
        let mut input = commit_bytes;
        let msg_in = MlsMessageIn::tls_deserialize(&mut input).map_err(err)?;

        let protocol = msg_in.try_into_protocol_message().map_err(err)?;
        let processed = self
            .group
            .process_message(self.provider.as_ref(), protocol)
            .map_err(err)?;

        // For peer-applied commits, process_message yields a staged commit that must be merged.
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
                self.group
                    .merge_staged_commit(self.provider.as_ref(), *staged_commit)
                    .map_err(err)?;
                Ok(())
            }
            other => Err(JsValue::from_str(&format!(
                "Expected commit message, got {other:?}"
            ))),
        }
    }
    #[wasm_bindgen]
    pub fn merge_pending_commit(&mut self) -> Result<(), JsValue> {
        let provider = self.provider.clone();
        self.group.merge_pending_commit(provider.as_ref()).map_err(err)
    }

    #[wasm_bindgen]
    pub fn my_index(&self) -> u32 {
        self.group.own_leaf_index().u32()
    }

    #[wasm_bindgen]
    pub fn group_id_bytes(&self) -> Vec<u8> {
        self.group.group_id().as_slice().to_vec()
    }

    #[wasm_bindgen]
    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    #[wasm_bindgen]
    pub fn add_members(&mut self, key_packages: Box<[JsValue]>) -> Result<JsValue, JsValue> {
    let kp_vec: Vec<KeyPackage> = key_packages.iter()
        .map(|v| -> Result<_, JsValue> {
            let bytes = v.clone().dyn_into::<js_sys::Uint8Array>()?.to_vec();
            parse_key_package(self.provider(), &bytes)
        })
        .collect::<Result<_, _>>()?;
        let (commit, welcome, _group_info_opt) = self.group.add_members(self.provider.as_ref(), self.signer.as_ref(), &kp_vec).map_err(err)?;
        let out = js_sys::Object::new();
        let commit_bytes = commit.tls_serialize_detached().map_err(err)?;
        let welcome_bytes = welcome.tls_serialize_detached().map_err(err)?;
        js_sys::Reflect::set(&out, &"commit".into(), &js_sys::Uint8Array::from(commit_bytes.as_slice()).into())?;
        js_sys::Reflect::set(&out, &"welcome".into(), &js_sys::Uint8Array::from(welcome_bytes.as_slice()).into())?;
        Ok(out.into())
    }

    #[wasm_bindgen]
    pub fn remove_member(&mut self, leaves: Box<[u32]>) -> Result<JsValue, JsValue> {
        let idxs: Vec<LeafNodeIndex> = leaves.iter().map(|i| LeafNodeIndex::new(*i)).collect();
        let (commit, _mls_msg_out, _group_info_opt) =
            self.group.remove_members(self.provider.as_ref(), self.signer.as_ref(), &idxs)
                .map_err(err)?;
        let out = js_sys::Object::new();
        let commit_bytes = commit.tls_serialize_detached().map_err(err)?;
        js_sys::Reflect::set(&out, &"commit".into(),
            &js_sys::Uint8Array::from(commit_bytes.as_slice()).into())?;
        Ok(out.into())
    }

    #[wasm_bindgen]
    pub fn member_indexes_by_identity_prefix(&self, identity_prefix: &[u8]) -> Box<[u32]> {
        self.group
            .members()
            .filter(|m| {
                if m.credential.credential_type() != CredentialType::Basic {
                    return false;
                }
                let identity = match decode_workspace_credential(m.credential.serialized_content()) {
                    Ok((identity, _workspace_cert)) => identity,
                    Err(_) => return false,
                };
                let Some(device_id) = identity.strip_prefix(identity_prefix) else {
                    return false;
                };
                !device_id.is_empty() && !device_id.contains(&b'/')
            })
            .map(|m| m.index.u32())
            .collect::<Vec<_>>()
            .into_boxed_slice()
    }

    #[wasm_bindgen]
    pub fn member_indexes_by_identity(&self, identity_value: &[u8]) -> Box<[u32]> {
        self.group
            .members()
            .filter(|m| {
                if m.credential.credential_type() != CredentialType::Basic {
                    return false;
                }
                let identity = match decode_workspace_credential(m.credential.serialized_content()) {
                    Ok((identity, _workspace_cert)) => identity,
                    Err(_) => return false,
                };
                identity == identity_value
            })
            .map(|m| m.index.u32())
            .collect::<Vec<_>>()
            .into_boxed_slice()
    }

    #[wasm_bindgen]
    pub fn member_identities(&self) -> Result<js_sys::Array, JsValue> {
        let out = js_sys::Array::new();
        for member in self.group.members() {
            if member.credential.credential_type() != CredentialType::Basic {
                continue;
            }
            let (identity, _workspace_cert) = match decode_workspace_credential(
                member.credential.serialized_content(),
            ) {
                Ok(decoded) => decoded,
                Err(_) => continue,
            };
            let identity = std::str::from_utf8(identity).map_err(err)?;
            out.push(&JsValue::from_str(identity));
        }
        Ok(out)
    }
    
    #[wasm_bindgen]
    pub fn is_active(&self) -> bool { self.group.is_active() }

    #[wasm_bindgen]
    pub fn verify_recovery_info(&self, bytes: &[u8]) -> Result<(), JsValue> {
        let group = PublicGroup::load(self.provider.storage(), self.group.group_id()).map_err(err)?
            .ok_or_else(|| JsValue::from_str("Missing public MLS state"))?;
        recovery::PublicCheckpoint::from_stored_group(group).verify_group_info(bytes).map_err(err)
    }

    #[wasm_bindgen]
    pub fn recovery_id(&self) -> Result<Vec<u8>, JsValue> {
        let owner = self.group.extensions().unknown(recovery::RECOVERY_OWNER_EXTENSION).ok_or_else(|| JsValue::from_str("Missing recovery owner key"))?;
        recovery::registration_id(self.provider.crypto(), self.group.group_id(), &owner.0).map_err(err)
    }

    #[wasm_bindgen]
    pub fn recovery_authority(&self) -> Result<Option<String>, JsValue> {
        self.group.extensions().unknown(recovery::RECOVERY_AUTHORITY_EXTENSION)
            .map(|extension| String::from_utf8(extension.0.clone()).map_err(err)).transpose()
    }

    #[wasm_bindgen]
    pub fn recovery_group_info(&self) -> Result<Vec<u8>, JsValue> {
        self.group.export_group_info(self.provider.crypto(), self.signer.as_ref(), true)
            .map_err(err)?.tls_serialize_detached().map_err(err)
    }

    #[wasm_bindgen]
    pub fn sign_checkpoint_request(&self, payload: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut message = b"ownly/checkpoint-request/v1\0".to_vec();
        message.extend_from_slice(payload);
        self.signer.sign(&message).map_err(err)
    }

    #[wasm_bindgen]
    pub fn prepare_external_resync(&self, group_info: &[u8]) -> Result<RecoveryCandidate, JsValue> {
        let (group, commit) = recovery::external_resync(self, group_info).map_err(err)?;
        Ok(RecoveryCandidate { group: Some(group), commit })
    }

    #[wasm_bindgen]
    pub fn seal_checkpoint_key(&self, key: &[u8], context: &[u8]) -> Result<JsValue, JsValue> {
        serde_wasm_bindgen::to_value(&recovery::seal_capsules(self, key, context).map_err(err)?).map_err(err)
    }

    #[wasm_bindgen]
    pub fn open_checkpoint_key(&self, ciphertext: &[u8], context: &[u8]) -> Result<Vec<u8>, JsValue> {
        recovery::open_capsule(self, ciphertext, context).map_err(err)
    }

    #[wasm_bindgen]
    pub fn export_storage_snapshot(&self) -> Result<Vec<u8>, JsValue> {
        let values = self.provider.storage().values.read().map_err(err)?;
        encode_storage_snapshot(&values)
    }

    #[wasm_bindgen]
    pub fn client(&self) -> Result<Client, JsValue> {
        let leaf = self.group.own_leaf_node().ok_or_else(|| JsValue::from_str("Missing local leaf"))?;
        Ok(Client { provider: self.provider.clone(), signer: self.signer.clone(), credential: CredentialWithKey {
            credential: leaf.credential().clone(), signature_key: leaf.signature_key().clone(),
        } })
    }

    #[wasm_bindgen]
    pub fn export_secret(&self, label: &str, context: &[u8], len: usize) -> Result<Vec<u8>, JsValue> {
        self.group.export_secret(self.provider().crypto(), label, context, len).map_err(err)
    }
}

fn generate_credential_with_key(
    identity: Vec<u8>,
    _credential_type: CredentialType,
    signature_algorithm: SignatureScheme,
    provider: &impl OpenMlsProvider,
) -> Result<(CredentialWithKey, SignatureKeyPair), JsValue> {
    let credential = BasicCredential::new(identity);
    let signature_keys = SignatureKeyPair::new(signature_algorithm).map_err(err)?;
    signature_keys.store(provider.storage()).map_err(err)?;
    Ok((
        CredentialWithKey {
            credential: credential.into(),
            signature_key: signature_keys.public().into(),
        },
        signature_keys,
    ))
}

fn parse_key_package(
    provider: &impl OpenMlsProvider,
    bytes: &[u8],
) -> Result<KeyPackage, JsValue> {
    let mut input = bytes;
    let kp_in = KeyPackageIn::tls_deserialize(&mut input).map_err(err)?;
    kp_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(err)
}

fn err<E: core::fmt::Debug>(e: E) -> JsValue {
    JsValue::from_str(&format!("{e:?}"))
}

fn encode_workspace_credential(identity: &[u8], workspace_cert: &[u8]) -> Result<Vec<u8>, JsValue> {
    let mut out = Vec::with_capacity(4 + identity.len() + workspace_cert.len());
    append_u32_le(&mut out, identity.len())?;
    out.extend_from_slice(identity);
    out.extend_from_slice(workspace_cert);
    Ok(out)
}

fn decode_workspace_credential(payload: &[u8]) -> Result<(&[u8], &[u8]), JsValue> {
    let mut cursor = 0usize;
    let identity_len = read_u32_le(payload, &mut cursor)?;
    if payload.len().saturating_sub(cursor) < identity_len {
        return Err(JsValue::from_str("Invalid workspace MLS credential payload"));
    }

    let identity = &payload[cursor..cursor + identity_len];
    let workspace_cert = &payload[cursor + identity_len..];
    Ok((identity, workspace_cert))
}

fn append_u32_le(out: &mut Vec<u8>, value: usize) -> Result<(), JsValue> {
    let value = u32::try_from(value).map_err(|_| JsValue::from_str("Length does not fit in u32"))?;
    out.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

fn encode_storage_snapshot(values: &HashMap<Vec<u8>, Vec<u8>>) -> Result<Vec<u8>, JsValue> {
    let mut out = Vec::new();
    append_u32_le(&mut out, values.len())?;
    for (k, v) in values {
        append_u32_le(&mut out, k.len())?;
        out.extend_from_slice(k);
        append_u32_le(&mut out, v.len())?;
        out.extend_from_slice(v);
    }
    Ok(out)
}

fn read_u32_le(input: &[u8], cursor: &mut usize) -> Result<usize, JsValue> {
    if input.len().saturating_sub(*cursor) < 4 {
        return Err(JsValue::from_str("Truncated MLS snapshot (missing u32)"));
    }
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&input[*cursor..*cursor + 4]);
    *cursor += 4;
    Ok(u32::from_le_bytes(buf) as usize)
}

fn read_vec(input: &[u8], cursor: &mut usize, len: usize) -> Result<Vec<u8>, JsValue> {
    if input.len().saturating_sub(*cursor) < len {
        return Err(JsValue::from_str("Truncated MLS snapshot (missing payload bytes)"));
    }
    let out = input[*cursor..*cursor + len].to_vec();
    *cursor += len;
    Ok(out)
}

fn decode_storage_snapshot(snapshot: &[u8]) -> Result<HashMap<Vec<u8>, Vec<u8>>, JsValue> {
    let mut cursor = 0usize;
    let count = read_u32_le(snapshot, &mut cursor)?;
    let mut out = HashMap::with_capacity(count);

    for _ in 0..count {
        let k_len = read_u32_le(snapshot, &mut cursor)?;
        let key = read_vec(snapshot, &mut cursor, k_len)?;
        let v_len = read_u32_le(snapshot, &mut cursor)?;
        let val = read_vec(snapshot, &mut cursor, v_len)?;
        out.insert(key, val);
    }

    if cursor != snapshot.len() {
        return Err(JsValue::from_str("Invalid MLS snapshot (trailing bytes)"));
    }
    Ok(out)
}

#[wasm_bindgen]
pub struct RecoveryCandidate {
    group: Option<Group>,
    commit: Vec<u8>,
}

#[wasm_bindgen]
impl RecoveryCandidate {
    pub fn commit(&self) -> Vec<u8> { self.commit.clone() }
    pub fn group_info(&self) -> Result<Vec<u8>, JsValue> {
        self.group.as_ref().ok_or_else(|| JsValue::from_str("Recovery candidate already adopted"))?.recovery_group_info()
    }
    pub fn seal_checkpoint_key(&self, key: &[u8], context: &[u8]) -> Result<JsValue, JsValue> {
        self.group.as_ref().ok_or_else(|| JsValue::from_str("Recovery candidate already adopted"))?.seal_checkpoint_key(key, context)
    }
    pub fn storage_snapshot(&self) -> Result<Vec<u8>, JsValue> {
        self.group.as_ref().ok_or_else(|| JsValue::from_str("Recovery candidate already adopted"))?.export_storage_snapshot()
    }
    pub fn adopt(mut self) -> Result<Group, JsValue> {
        self.group.take().ok_or_else(|| JsValue::from_str("Recovery candidate already adopted"))
    }
}

#[wasm_bindgen]
pub struct PublicCheckpoint { inner: recovery::PublicCheckpoint }

#[wasm_bindgen]
impl PublicCheckpoint {
    #[wasm_bindgen(constructor)]
    pub fn new(group_info: &[u8]) -> Result<PublicCheckpoint, JsValue> {
        Ok(Self { inner: recovery::PublicCheckpoint::new(group_info).map_err(err)? })
    }
    pub fn snapshot(&self) -> Result<Vec<u8>, JsValue> { self.inner.snapshot().map_err(err) }
    pub fn restore(snapshot: &[u8]) -> Result<PublicCheckpoint, JsValue> {
        Ok(Self { inner: recovery::PublicCheckpoint::restore(snapshot).map_err(err)? })
    }
    pub fn verify_device(&self, identity: &str, payload: &[u8], signature: &[u8]) -> bool {
        self.inner.verify_device(identity, payload, signature)
    }
    pub fn advance(&self, commit: &[u8], next_info: &[u8], identity: &str, resync: bool) -> Result<PublicCheckpoint, JsValue> {
        let copy = recovery::PublicCheckpoint::restore(&self.inner.snapshot().map_err(err)?).map_err(err)?;
        Ok(Self { inner: copy.advance(commit, next_info, identity, resync).map_err(err)? })
    }
    pub fn summary(&self) -> Result<JsValue, JsValue> {
        serde_wasm_bindgen::to_value(&self.inner.summary().map_err(err)?).map_err(err)
    }

}

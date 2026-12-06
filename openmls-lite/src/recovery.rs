use openmls::ciphersuite::{signable::Verifiable, signature::OpenMlsSignaturePublicKey};
use openmls::extensions::UnknownExtension;
use openmls::prelude::group_info::VerifiableGroupInfo;
use openmls::prelude::*;
use openmls_traits::types::HpkeCiphertext;
use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand, OpenMlsProvider};
use serde::Serialize;
use tls_codec::{Deserialize, Serialize as TlsSerialize};

use super::{decode_workspace_credential, Provider};

pub const RECOVERY_KEY_EXTENSION: u16 = 0xff00;
pub const RECOVERY_AUTHORITY_EXTENSION: u16 = 0xff01;
pub const RECOVERY_OWNER_EXTENSION: u16 = 0xff02;
const RECOVERY_SEED: &[u8] = b"ownly/recovery/hpke-seed/v1";
const CAPSULE_INFO: &[u8] = b"ownly/checkpoint-capsule/v1";

pub type Result<T> = std::result::Result<T, String>;
fn error(e: impl std::fmt::Debug) -> String {
    format!("{e:?}")
}

pub fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        None,
        Some(&[
            ExtensionType::Unknown(RECOVERY_KEY_EXTENSION),
            ExtensionType::Unknown(RECOVERY_AUTHORITY_EXTENSION),
            ExtensionType::Unknown(RECOVERY_OWNER_EXTENSION),
        ]),
        None,
        None,
    )
}

pub fn recovery_key(provider: &Provider, rotate: bool) -> Result<Vec<u8>> {
    let seed = {
        let mut store = provider.storage().values.write().map_err(error)?;
        if rotate || !store.contains_key(RECOVERY_SEED) {
            let seed = provider.rand().random_vec(32).map_err(error)?;
            store.insert(RECOVERY_SEED.to_vec(), seed);
        }
        store
            .get(RECOVERY_SEED)
            .ok_or("Recovery key is missing")?
            .clone()
    };
    let suite = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;
    Ok(provider
        .crypto()
        .derive_hpke_keypair(suite.hpke_config(), &seed)
        .map_err(error)?
        .public)
}

pub fn leaf_extensions(provider: &Provider, rotate: bool) -> Result<Extensions> {
    Ok(Extensions::single(Extension::Unknown(
        RECOVERY_KEY_EXTENSION,
        UnknownExtension(recovery_key(provider, rotate)?),
    )))
}

pub fn authority_extensions(authority: &str, owner_key: &[u8]) -> Result<Extensions> {
    if authority.is_empty() || authority.len() > 2048 {
        return Err("Invalid recovery authority".into());
    }
    Extensions::from_vec(vec![
        Extension::Unknown(
            RECOVERY_AUTHORITY_EXTENSION,
            UnknownExtension(authority.as_bytes().to_vec()),
        ),
        Extension::Unknown(
            RECOVERY_OWNER_EXTENSION,
            UnknownExtension(owner_key.to_vec()),
        ),
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[
                ExtensionType::Unknown(RECOVERY_KEY_EXTENSION),
                ExtensionType::Unknown(RECOVERY_AUTHORITY_EXTENSION),
                ExtensionType::Unknown(RECOVERY_OWNER_EXTENSION),
            ],
            &[],
            &[],
        )),
    ])
    .map_err(error)
}

pub fn authority(context: &GroupContext) -> Result<Option<String>> {
    context
        .extensions()
        .unknown(RECOVERY_AUTHORITY_EXTENSION)
        .map(|extension| String::from_utf8(extension.0.clone()).map_err(error))
        .transpose()
}

pub fn parse_group_info(bytes: &[u8]) -> Result<VerifiableGroupInfo> {
    let mut input = bytes;
    let message = MlsMessageIn::tls_deserialize(&mut input).map_err(error)?;
    if !input.is_empty() {
        return Err("Trailing data after GroupInfo".into());
    }
    let info = match message.extract() {
        MlsMessageBodyIn::GroupInfo(info) => info,
        _ => return Err("Expected GroupInfo".into()),
    };
    if info.extensions().external_pub().is_none() {
        return Err("GroupInfo does not permit external recovery".into());
    }
    Ok(info)
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct RecoveryMember {
    pub identity: String,
    pub signing_key: Vec<u8>,
    pub recovery_key: Vec<u8>,
}

#[derive(Serialize)]
pub struct CheckpointSummary {
    pub group_id: Vec<u8>,
    pub registration_id: Vec<u8>,
    pub owner_key: Vec<u8>,
    pub epoch: String,
    pub authority: Option<String>,
    pub members: Vec<RecoveryMember>,
}

pub struct PublicCheckpoint {
    provider: Provider,
    group: PublicGroup,
}

impl PublicCheckpoint {
    pub fn from_stored_group(group: PublicGroup) -> Self {
        Self {
            provider: Provider::default(),
            group,
        }
    }
    pub fn new(bytes: &[u8]) -> Result<Self> {
        let info = parse_group_info(bytes)?;
        let tree = info
            .extensions()
            .ratchet_tree()
            .ok_or("Missing public ratchet tree")?
            .ratchet_tree()
            .clone();
        let provider = Provider::default();
        let (group, _) = PublicGroup::from_external(
            provider.crypto(),
            provider.storage(),
            tree,
            info,
            ProposalStore::new(),
        )
        .map_err(error)?;
        let checkpoint = Self { provider, group };
        checkpoint.summary()?;
        Ok(checkpoint)
    }

    pub fn summary(&self) -> Result<CheckpointSummary> {
        let required = self
            .group
            .group_context()
            .extensions()
            .required_capabilities()
            .ok_or("Missing recovery capabilities")?;
        for extension in [
            RECOVERY_KEY_EXTENSION,
            RECOVERY_AUTHORITY_EXTENSION,
            RECOVERY_OWNER_EXTENSION,
        ] {
            if !required
                .extension_types()
                .contains(&ExtensionType::Unknown(extension))
            {
                return Err("Recovery capability is not required".into());
            }
        }
        let mut members = Vec::new();
        for member in self.group.members() {
            let (identity, _) = decode_workspace_credential(member.credential.serialized_content())
                .map_err(error)?;
            let leaf = self.group.leaf(member.index).ok_or("Missing member leaf")?;
            let key = leaf
                .extensions()
                .unknown(RECOVERY_KEY_EXTENSION)
                .ok_or("Member has no recovery key")?;
            if key.0.len() != 65 {
                return Err("Invalid recovery public key".into());
            }
            members.push(RecoveryMember {
                identity: std::str::from_utf8(identity).map_err(error)?.to_owned(),
                signing_key: member.signature_key,
                recovery_key: key.0.clone(),
            });
        }
        members.sort_by(|a, b| a.identity.cmp(&b.identity));
        if members
            .windows(2)
            .any(|pair| pair[0].identity == pair[1].identity)
        {
            return Err("Duplicate device identity".into());
        }
        let owner_key = self
            .group
            .group_context()
            .extensions()
            .unknown(RECOVERY_OWNER_EXTENSION)
            .ok_or("Missing recovery owner key")?
            .0
            .clone();
        let registration_id =
            registration_id(self.provider.crypto(), self.group.group_id(), &owner_key)?;
        Ok(CheckpointSummary {
            registration_id,
            owner_key,
            group_id: self.group.group_id().as_slice().to_vec(),
            epoch: self.group.group_context().epoch().as_u64().to_string(),
            authority: authority(self.group.group_context())?,
            members,
        })
    }

    pub fn snapshot(&self) -> Result<Vec<u8>> {
        let values = self.provider.storage().values.read().map_err(error)?;
        let storage = super::encode_storage_snapshot(&values).map_err(error)?;
        serde_json::to_vec(&(self.group.group_id().as_slice(), storage)).map_err(error)
    }

    pub fn restore(snapshot: &[u8]) -> Result<Self> {
        let (id, storage): (Vec<u8>, Vec<u8>) = serde_json::from_slice(snapshot).map_err(error)?;
        let provider = Provider::default();
        provider
            .storage()
            .values
            .write()
            .map_err(error)?
            .extend(super::decode_storage_snapshot(&storage).map_err(error)?);
        let group = PublicGroup::load(provider.storage(), &GroupId::from_slice(&id))
            .map_err(error)?
            .ok_or("Missing public MLS state")?;
        Ok(Self { provider, group })
    }

    pub fn verify_device(&self, device: &str, payload: &[u8], signature: &[u8]) -> bool {
        self.group.members().any(|member| {
            decode_workspace_credential(member.credential.serialized_content())
                .map(|(identity, _)| identity == device.as_bytes())
                .unwrap_or(false)
                && verify(
                    self.provider.crypto(),
                    &member.signature_key,
                    payload,
                    signature,
                )
        })
    }

    pub fn advance(
        mut self,
        commit_bytes: &[u8],
        next_info: &[u8],
        device: &str,
        resync: bool,
    ) -> Result<Self> {
        let before = self.summary()?;
        let extensions = self.group.group_context().extensions().clone();
        let member = self
            .group
            .members()
            .find(|member| {
                decode_workspace_credential(member.credential.serialized_content())
                    .map(|(identity, _)| identity == device.as_bytes())
                    .unwrap_or(false)
            })
            .ok_or("Device is not admitted")?;
        let mut input = commit_bytes;
        let message = MlsMessageIn::tls_deserialize(&mut input).map_err(error)?;
        if !input.is_empty() {
            return Err("Trailing data after commit".into());
        }
        let protocol = message.try_into_protocol_message().map_err(error)?;
        let processed = self
            .group
            .process_message(self.provider.crypto(), protocol)
            .map_err(error)?;
        if (resync && processed.sender() != &Sender::NewMemberCommit)
            || (!resync && processed.sender() != &Sender::Member(member.index))
        {
            return Err("Commit sender does not match operation".into());
        }
        let (identity, _) =
            decode_workspace_credential(processed.credential().serialized_content())
                .map_err(error)?;
        if identity != device.as_bytes() {
            return Err("Commit credential does not match device".into());
        }
        let staged = match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => staged,
            _ => return Err("Expected membership commit".into()),
        };
        if resync {
            if staged.queued_proposals().any(|proposal| {
                !matches!(
                    proposal.proposal(),
                    Proposal::ExternalInit(_) | Proposal::Remove(_)
                )
            }) {
                return Err(
                    "Recovery permits only external initialization and self-removal".into(),
                );
            }
            let removals: Vec<_> = staged.remove_proposals().collect();
            if removals.len() != 1 || removals[0].remove_proposal().removed() != member.index {
                return Err("Recovery may replace only the requesting device".into());
            }
        }
        self.group
            .merge_commit(self.provider.storage(), *staged)
            .map_err(error)?;
        self.verify_group_info(next_info)?;
        let after = self.summary()?;
        if self.group.group_context().extensions() != &extensions {
            return Err("Cannot replace recovery policy".into());
        }
        if resync {
            if before.members.len() != after.members.len() {
                return Err("Recovery cannot change membership".into());
            }
            for (old, new) in before.members.iter().zip(&after.members) {
                if old.identity != new.identity
                    || old.signing_key != new.signing_key
                    || (old.identity != device && old.recovery_key != new.recovery_key)
                {
                    return Err("Recovery changed another device".into());
                }
            }
        }
        Ok(self)
    }

    pub fn verify_group_info(&self, bytes: &[u8]) -> Result<()> {
        let info = parse_group_info(bytes)?;
        let tree = info
            .extensions()
            .ratchet_tree()
            .ok_or("Missing public tree")?
            .ratchet_tree();
        if tree != &RatchetTreeIn::from(self.group.export_ratchet_tree()) {
            return Err("GroupInfo tree mismatch".into());
        }
        let fields =
            GroupInfoFields::tls_deserialize_exact(info.unsigned_payload().map_err(error)?)
                .map_err(error)?;
        let signer = self
            .group
            .leaf(LeafNodeIndex::new(fields.signer))
            .ok_or("Missing GroupInfo signer")?;
        let key = OpenMlsSignaturePublicKey::new(
            signer.signature_key().as_slice().into(),
            self.group.ciphersuite().signature_algorithm(),
        )
        .map_err(error)?;
        let verified = info.verify(self.provider.crypto(), &key).map_err(error)?;
        if verified.group_context() != self.group.group_context() {
            return Err("GroupInfo context mismatch".into());
        }
        if fields
            .confirmation_tag
            .tls_serialize_detached()
            .map_err(error)?
            != self
                .group
                .confirmation_tag()
                .tls_serialize_detached()
                .map_err(error)?
        {
            return Err("GroupInfo confirmation tag mismatch".into());
        }
        Ok(())
    }
}

pub fn verify(crypto: &impl OpenMlsCrypto, key: &[u8], payload: &[u8], signature: &[u8]) -> bool {
    let mut message = b"ownly/checkpoint-request/v1\0".to_vec();
    message.extend_from_slice(payload);
    crypto
        .verify_signature(
            Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256.signature_algorithm(),
            &message,
            key,
            signature,
        )
        .is_ok()
}

pub fn external_resync(
    source: &super::Group,
    info_bytes: &[u8],
) -> Result<(super::Group, Vec<u8>)> {
    if source
        .group
        .extensions()
        .unknown(RECOVERY_AUTHORITY_EXTENSION)
        .is_none()
    {
        return Err("Workspace has no recovery authority".into());
    }
    let leaf = source
        .group
        .own_leaf_node()
        .ok_or("Local MLS identity is unavailable")?;
    let credential = CredentialWithKey {
        credential: leaf.credential().clone(),
        signature_key: leaf.signature_key().clone(),
    };
    let provider = std::rc::Rc::new(Provider::default());
    source.signer.store(provider.storage()).map_err(error)?;
    let extensions = leaf_extensions(provider.as_ref(), true)?;
    let info = parse_group_info(info_bytes)?;
    let local_id = source.group.group_id();
    if info.group_id() != local_id || info.ciphersuite() != source.group.ciphersuite() {
        return Err("Recovery group mismatch".into());
    }
    if info.epoch() < source.group.epoch() {
        return Err("Recovery would roll back the MLS epoch".into());
    }
    let parameters = LeafNodeParameters::builder()
        .with_capabilities(capabilities())
        .with_extensions(extensions)
        .build();
    let config = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let (group, bundle) = MlsGroup::external_commit_builder()
        .with_config(config)
        .skip_lifetime_validation()
        .build_group(provider.as_ref(), info, credential)
        .map_err(error)?
        .leaf_node_parameters(parameters)
        .load_psks(provider.storage())
        .map_err(error)?
        .build(
            provider.rand(),
            provider.crypto(),
            source.signer.as_ref(),
            |_| true,
        )
        .map_err(error)?
        .finalize(provider.as_ref())
        .map_err(error)?;
    if group.extensions().unknown(RECOVERY_AUTHORITY_EXTENSION)
        != source
            .group
            .extensions()
            .unknown(RECOVERY_AUTHORITY_EXTENSION)
        || group.extensions().unknown(RECOVERY_OWNER_EXTENSION)
            != source.group.extensions().unknown(RECOVERY_OWNER_EXTENSION)
    {
        return Err("Recovery authority mismatch".into());
    }
    if !group
        .members()
        .any(|member| member.signature_key == leaf.signature_key().as_slice())
    {
        return Err("Recovery did not retain the device signing key".into());
    }
    let commit = bundle
        .into_commit()
        .tls_serialize_detached()
        .map_err(error)?;
    Ok((
        super::Group {
            group,
            provider,
            signer: source.signer.clone(),
        },
        commit,
    ))
}

#[derive(Serialize)]
pub struct RecoveryCapsule {
    pub identity: String,
    pub ciphertext: Vec<u8>,
}

pub fn seal_capsules(
    group: &super::Group,
    plaintext: &[u8],
    context: &[u8],
) -> Result<Vec<RecoveryCapsule>> {
    if plaintext.len() != 32 {
        return Err("Checkpoint key must be 32 bytes".into());
    }
    let public = PublicGroup::load(group.provider.storage(), group.group.group_id())
        .map_err(error)?
        .ok_or("Missing public MLS state")?;
    let checkpoint = PublicCheckpoint {
        provider: Provider::default(),
        group: public,
    };
    checkpoint
        .summary()?
        .members
        .into_iter()
        .map(|recipient| {
            let encrypted = group
                .provider
                .crypto()
                .hpke_seal(
                    group.group.ciphersuite().hpke_config(),
                    &recipient.recovery_key,
                    CAPSULE_INFO,
                    context,
                    plaintext,
                )
                .map_err(error)?;
            Ok(RecoveryCapsule {
                identity: recipient.identity,
                ciphertext: encrypted.tls_serialize_detached().map_err(error)?,
            })
        })
        .collect()
}

pub fn open_capsule(group: &super::Group, ciphertext: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    let values = group.provider.storage().values.read().map_err(error)?;
    let seed = values
        .get(RECOVERY_SEED)
        .ok_or("Recovery private key is unavailable")?;
    let pair = group
        .provider
        .crypto()
        .derive_hpke_keypair(group.group.ciphersuite().hpke_config(), seed)
        .map_err(error)?;
    let mut input = ciphertext;
    let encrypted = HpkeCiphertext::tls_deserialize(&mut input).map_err(error)?;
    if !input.is_empty() {
        return Err("Trailing capsule data".into());
    }
    let plaintext = group
        .provider
        .crypto()
        .hpke_open(
            group.group.ciphersuite().hpke_config(),
            &encrypted,
            &pair.private,
            CAPSULE_INFO,
            context,
        )
        .map_err(error)?;
    if plaintext.len() != 32 {
        return Err("Invalid checkpoint key".into());
    }
    Ok(plaintext)
}

// RFC 9420 section 12.4.3.1. OpenMLS 0.7 does not expose GroupInfo's
// confirmation tag; decode the TBS fields and verify them with its signer.
#[derive(tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct GroupInfoFields {
    _context: GroupContext,
    _extensions: Extensions,
    confirmation_tag: tls_codec::VLBytes,
    signer: u32,
}

pub fn registration_id(
    crypto: &impl OpenMlsCrypto,
    group_id: &GroupId,
    owner_key: &[u8],
) -> Result<Vec<u8>> {
    if owner_key.len() != 65 {
        return Err("Invalid recovery owner key".into());
    }
    let mut input = b"ownly/recovery-registration/v1\0".to_vec();
    input.extend_from_slice(group_id.as_slice());
    input.extend_from_slice(owner_key);
    crypto.hash(HashType::Sha2_256, &input).map_err(error)
}

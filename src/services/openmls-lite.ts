type WasmModule = {
    default: () => Promise<unknown>;
    Group: { restore_storage(snapshot: Uint8Array, groupId: Uint8Array): WasmGroup };
    Client: new (workspaceCert: Uint8Array, identity: string) => WasmClient;
    PublicCheckpoint: {
        new (groupInfo: Uint8Array): WasmPublicCheckpoint;
        restore(snapshot: Uint8Array): WasmPublicCheckpoint;
    };
};

type WasmClient = {
    create_group(): WasmGroup;
    create_recovery_group(authority: string): WasmGroup;
    join_from_welcome(welcomeBytes: Uint8Array, ratchetTreeBytes?: Uint8Array | null): WasmGroup;
    key_package(): Uint8Array;
    key_package_identity(kpBytes: Uint8Array): Uint8Array;
    load_group(groupIdBytes: Uint8Array): WasmGroup;
    export_storage_snapshot(): Uint8Array;
    import_storage_snapshot(snapshot: Uint8Array): void;
    free?: () => void;
};

type WasmPublicCheckpoint = {
    summary(): unknown;
    snapshot(): Uint8Array;
    verify_device(identity: string, payload: Uint8Array, signature: Uint8Array): boolean;
    advance(commit: Uint8Array, nextInfo: Uint8Array, identity: string, resync: boolean): WasmPublicCheckpoint;
    free(): void;
};
type WasmRecoveryCandidate = {
    commit(): Uint8Array;
    group_info(): Uint8Array;
    storage_snapshot(): Uint8Array;
    seal_checkpoint_key(key: Uint8Array, context: Uint8Array): unknown;
    adopt(): WasmGroup;
    free(): void;
};

type WasmGroup = {
    fork(): WasmGroup;
    is_active(): boolean;
    verify_recovery_info(info: Uint8Array): void;
    recovery_id(): Uint8Array;
    recovery_authority(): string | undefined;
    recovery_group_info(): Uint8Array;
    sign_checkpoint_request(payload: Uint8Array): Uint8Array;
    prepare_external_resync(groupInfo: Uint8Array): WasmRecoveryCandidate;
    seal_checkpoint_key(key: Uint8Array, context: Uint8Array): unknown;
    open_checkpoint_key(ciphertext: Uint8Array, context: Uint8Array): Uint8Array;
    export_storage_snapshot(): Uint8Array;
    client(): WasmClient;
    add_members(keyPackageBytes: Uint8Array[]): unknown;
    remove_member(leaves: Uint32Array): unknown;
    merge_pending_commit(): void;
    apply_commit(commitBytes: Uint8Array): void;
    my_index(): number;
    member_indexes_by_identity(identityValue: Uint8Array): Uint32Array;
    member_indexes_by_identity_prefix(identityPrefix: Uint8Array): Uint32Array;
    member_identities(): unknown;
    group_id_bytes(): Uint8Array;
    epoch(): bigint;
    export_secret(label: string, context: Uint8Array, len: number): Uint8Array;
    free?: () => void;
};

export type AddMembersResult = {
    commit: Uint8Array;
    welcome: Uint8Array;
};

export type RemoveMembersResult = {
    commit: Uint8Array;
};

let wasmModulePromise: Promise<WasmModule> | null = null;

async function loadWasmModule(): Promise<WasmModule> {
    if (!wasmModulePromise) {
        wasmModulePromise = ( async () => {
            const module = (await import('@/wasm/openmls_lite.js')) as unknown as WasmModule;
            await module.default();
            return module;
        })();
    }
    return wasmModulePromise;
};

function getU8Field(obj: unknown, field: string): Uint8Array {
  const value = (obj as Record<string, unknown>)[field];
  if (!(value instanceof Uint8Array)) {
    throw new Error(`Invalid OpenMLS output: '${field}' is not Uint8Array`);
  }
  return value;
}

export class OpenMlsLiteClient {
    private constructor (private readonly inner: WasmClient) {}

    static async create(workspaceCert: Uint8Array, identity: string): Promise<OpenMlsLiteClient> {
        const module = await loadWasmModule();
        return new OpenMlsLiteClient(new module.Client(workspaceCert, identity));
    }

    keyPackage(): Uint8Array {
        return this.inner.key_package();
    }

    keyPackageIdentity(kp: Uint8Array): Uint8Array {
        return this.inner.key_package_identity(kp);
    }

    createGroup(authority?: string): OpenMlsLiteGroup {
        return new OpenMlsLiteGroup(authority ? this.inner.create_recovery_group(authority) : this.inner.create_group());
    }

    static fromGroup(group: OpenMlsLiteGroup): OpenMlsLiteClient {
        return new OpenMlsLiteClient(group.nativeClient());
    }

    joinFromWelcome(welcome: Uint8Array, ratchetTree?: Uint8Array | null): OpenMlsLiteGroup {
        return new OpenMlsLiteGroup(this.inner.join_from_welcome(welcome, ratchetTree ?? null));
    }

    exportStorageSnapshot(): Uint8Array {
        return this.inner.export_storage_snapshot();
    }

    importStorageSnapshot(snapshot: Uint8Array): void {
        this.inner.import_storage_snapshot(snapshot);
    }

    loadGroup(groupIdBytes: Uint8Array): OpenMlsLiteGroup {
        return new OpenMlsLiteGroup(this.inner.load_group(groupIdBytes));
    }

    free(): void {
        this.inner.free?.();
    }
}

export class OpenMlsLiteGroup {
    constructor (private readonly inner: WasmGroup) {}

    fork(): OpenMlsLiteGroup { return new OpenMlsLiteGroup(this.inner.fork()); }
    static async restoreStorage(snapshot: Uint8Array, groupId: Uint8Array): Promise<OpenMlsLiteGroup> {
        const module = await loadWasmModule();
        return new OpenMlsLiteGroup(module.Group.restore_storage(snapshot, groupId));
    }
    nativeClient(): WasmClient { return this.inner.client(); }
    signCheckpointRequest(payload: Uint8Array): Uint8Array { return this.inner.sign_checkpoint_request(payload); }
    isActive(): boolean { return this.inner.is_active(); }
    verifyRecoveryInfo(info: Uint8Array): void { this.inner.verify_recovery_info(info); }
    recoveryId(): Uint8Array { return this.inner.recovery_id(); }
    recoveryAuthority(): string | undefined { return this.inner.recovery_authority(); }
    recoveryGroupInfo(): Uint8Array { return this.inner.recovery_group_info(); }
    prepareExternalResync(groupInfo: Uint8Array): OpenMlsRecoveryCandidate {
        return new OpenMlsRecoveryCandidate(this.inner.prepare_external_resync(groupInfo));
    }
    sealCheckpointKey(key: Uint8Array, context: Uint8Array): CheckpointCapsule[] {
        return decodeCapsules(this.inner.seal_checkpoint_key(key, context));
    }
    openCheckpointKey(ciphertext: Uint8Array, context: Uint8Array): Uint8Array {
        return this.inner.open_checkpoint_key(ciphertext, context);
    }
    exportStorageSnapshot(): Uint8Array { return this.inner.export_storage_snapshot(); }

    myIndex(): number {
        return this.inner.my_index();
    }

    groupIdBytes(): Uint8Array {
        return this.inner.group_id_bytes();
    }

    epoch(): bigint {
        return this.inner.epoch();
    }

    mergePendingCommit(): void {
        this.inner.merge_pending_commit();
    }

    applyCommit(commit: Uint8Array): void {
        this.inner.apply_commit(commit);
    }

    addMembers(keyPackages: Uint8Array[]): AddMembersResult {
        const out = this.inner.add_members(keyPackages);
        return {
            commit: getU8Field(out, "commit"),
            welcome: getU8Field(out, "welcome"),
        };
    }

    removeMembers(leaves: number[] | Uint32Array): RemoveMembersResult {
        const idx = leaves instanceof Uint32Array ? leaves : new Uint32Array(leaves);
        const out = this.inner.remove_member(idx);
        return {
            commit: getU8Field(out, "commit"),
        };
    }

    memberIndexesByIdentityPrefix(identityPrefix: Uint8Array): number[] {
        return Array.from(this.inner.member_indexes_by_identity_prefix(identityPrefix));
    }

    memberIndexesByIdentity(identityValue: Uint8Array): number[] {
        return Array.from(this.inner.member_indexes_by_identity(identityValue));
    }

    memberIdentities(): string[] {
        return Array.from(this.inner.member_identities() as Iterable<unknown>)
            .filter((identity): identity is string => typeof identity === 'string');
    }

    exportSecret(label: string, context = new Uint8Array(), len = 32): Uint8Array {
        return this.inner.export_secret(label, context, len);
    }

    exportWorkspaceSecret(context = new Uint8Array()): Uint8Array {
        return this.exportSecret('ownly/svs/aead', context, 32);
    }

    free(): void {
        this.inner.free?.();
    }
}

export type CheckpointCapsule = { identity: string; ciphertext: Uint8Array };
export type MlsCheckpointSummary = {
    groupId: Uint8Array;
    registrationId: Uint8Array;
    ownerKey: Uint8Array;
    epoch: string;
    authority: string | null;
    members: { identity: string; signingKey: Uint8Array; recoveryKey: Uint8Array }[];
};

function decodeCapsules(value: unknown): CheckpointCapsule[] {
    return (value as { identity: string; ciphertext: number[] }[]).map(capsule => ({
        identity: capsule.identity, ciphertext: new Uint8Array(capsule.ciphertext),
    }));
}

function decodeCheckpointSummary(value: unknown): MlsCheckpointSummary {
    const summary = value as { group_id: number[]; registration_id: number[]; owner_key: number[]; epoch: string; authority: string | null; members: { identity: string; signing_key: number[]; recovery_key: number[] }[] };
    return { groupId: new Uint8Array(summary.group_id), registrationId: new Uint8Array(summary.registration_id), ownerKey: new Uint8Array(summary.owner_key), epoch: summary.epoch, authority: summary.authority,
        members: summary.members.map(member => ({ identity: member.identity, signingKey: new Uint8Array(member.signing_key), recoveryKey: new Uint8Array(member.recovery_key) })) };
}

export class OpenMlsPublicCheckpoint {
    private constructor(private readonly inner: WasmPublicCheckpoint) {}
    static async create(groupInfo: Uint8Array): Promise<OpenMlsPublicCheckpoint> {
        const module = await loadWasmModule();
        return new OpenMlsPublicCheckpoint(new module.PublicCheckpoint(groupInfo));
    }
    static async restoreTrustedState(snapshot: Uint8Array): Promise<OpenMlsPublicCheckpoint> {
        const module = await loadWasmModule();
        return new OpenMlsPublicCheckpoint(module.PublicCheckpoint.restore(snapshot));
    }
    snapshot(): Uint8Array { return this.inner.snapshot(); }
    verifyDevice(identity: string, payload: Uint8Array, signature: Uint8Array): boolean {
        return this.inner.verify_device(identity, payload, signature);
    }
    advance(commit: Uint8Array, nextInfo: Uint8Array, identity: string, resync: boolean): OpenMlsPublicCheckpoint {
        return new OpenMlsPublicCheckpoint(this.inner.advance(commit, nextInfo, identity, resync));
    }
    summary(): MlsCheckpointSummary { return decodeCheckpointSummary(this.inner.summary()); }
    free(): void { this.inner.free(); }
}

export class OpenMlsRecoveryCandidate {
    constructor(private inner: WasmRecoveryCandidate | null) {}
    private current(): WasmRecoveryCandidate {
        if (!this.inner) throw new Error('Recovery candidate already adopted');
        return this.inner;
    }
    commit(): Uint8Array { return this.current().commit(); }
    groupInfo(): Uint8Array { return this.current().group_info(); }
    storageSnapshot(): Uint8Array { return this.current().storage_snapshot(); }
    sealCheckpointKey(key: Uint8Array, context: Uint8Array): CheckpointCapsule[] {
        return decodeCapsules(this.current().seal_checkpoint_key(key, context));
    }
    adopt(): OpenMlsLiteGroup {
        const group = this.current().adopt(); this.inner = null;
        return new OpenMlsLiteGroup(group);
    }
    free(): void { this.inner?.free(); this.inner = null; }
}

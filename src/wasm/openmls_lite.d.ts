/* tslint:disable */
/* eslint-disable */

export class Client {
    free(): void;
    [Symbol.dispose](): void;
    create_group(): Group;
    create_recovery_group(authority?: string | null): Group;
    export_storage_snapshot(): Uint8Array;
    import_storage_snapshot(snapshot: Uint8Array): void;
    join_from_welcome(welcome_bytes: Uint8Array, ratchet_tree_bytes?: Uint8Array | null): Group;
    key_package(): Uint8Array;
    key_package_identity(kp_bytes: Uint8Array): Uint8Array;
    load_group(group_id_bytes: Uint8Array): Group;
    constructor(workspace_cert: Uint8Array, identity: string);
}

export class Group {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    add_members(key_packages: any[]): any;
    apply_commit(commit_bytes: Uint8Array): void;
    client(): Client;
    epoch(): bigint;
    export_secret(label: string, context: Uint8Array, len: number): Uint8Array;
    export_storage_snapshot(): Uint8Array;
    fork(): Group;
    group_id_bytes(): Uint8Array;
    is_active(): boolean;
    member_identities(): Array<any>;
    member_indexes_by_identity(identity_value: Uint8Array): Uint32Array;
    member_indexes_by_identity_prefix(identity_prefix: Uint8Array): Uint32Array;
    merge_pending_commit(): void;
    my_index(): number;
    open_checkpoint_key(ciphertext: Uint8Array, context: Uint8Array): Uint8Array;
    prepare_external_resync(group_info: Uint8Array): RecoveryCandidate;
    recovery_authority(): string | undefined;
    recovery_group_info(): Uint8Array;
    recovery_id(): Uint8Array;
    remove_member(leaves: Uint32Array): any;
    static restore_storage(snapshot: Uint8Array, group_id: Uint8Array): Group;
    seal_checkpoint_key(key: Uint8Array, context: Uint8Array): any;
    sign_checkpoint_request(payload: Uint8Array): Uint8Array;
    verify_recovery_info(bytes: Uint8Array): void;
}

export class PublicCheckpoint {
    free(): void;
    [Symbol.dispose](): void;
    advance(commit: Uint8Array, next_info: Uint8Array, identity: string, resync: boolean): PublicCheckpoint;
    constructor(group_info: Uint8Array);
    static restore(snapshot: Uint8Array): PublicCheckpoint;
    snapshot(): Uint8Array;
    summary(): any;
    verify_device(identity: string, payload: Uint8Array, signature: Uint8Array): boolean;
}

export class RecoveryCandidate {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    adopt(): Group;
    commit(): Uint8Array;
    group_info(): Uint8Array;
    seal_checkpoint_key(key: Uint8Array, context: Uint8Array): any;
    storage_snapshot(): Uint8Array;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_client_free: (a: number, b: number) => void;
    readonly client_new: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly client_create_group: (a: number) => [number, number, number];
    readonly client_create_recovery_group: (a: number, b: number, c: number) => [number, number, number];
    readonly client_key_package: (a: number) => [number, number, number, number];
    readonly client_key_package_identity: (a: number, b: number, c: number) => [number, number, number, number];
    readonly client_join_from_welcome: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly client_export_storage_snapshot: (a: number) => [number, number, number, number];
    readonly client_import_storage_snapshot: (a: number, b: number, c: number) => [number, number];
    readonly client_load_group: (a: number, b: number, c: number) => [number, number, number];
    readonly __wbg_group_free: (a: number, b: number) => void;
    readonly group_restore_storage: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly group_fork: (a: number) => [number, number, number];
    readonly group_apply_commit: (a: number, b: number, c: number) => [number, number];
    readonly group_merge_pending_commit: (a: number) => [number, number];
    readonly group_my_index: (a: number) => number;
    readonly group_group_id_bytes: (a: number) => [number, number];
    readonly group_epoch: (a: number) => bigint;
    readonly group_add_members: (a: number, b: number, c: number) => [number, number, number];
    readonly group_remove_member: (a: number, b: number, c: number) => [number, number, number];
    readonly group_member_indexes_by_identity_prefix: (a: number, b: number, c: number) => [number, number];
    readonly group_member_indexes_by_identity: (a: number, b: number, c: number) => [number, number];
    readonly group_member_identities: (a: number) => [number, number, number];
    readonly group_is_active: (a: number) => number;
    readonly group_verify_recovery_info: (a: number, b: number, c: number) => [number, number];
    readonly group_recovery_id: (a: number) => [number, number, number, number];
    readonly group_recovery_authority: (a: number) => [number, number, number, number];
    readonly group_recovery_group_info: (a: number) => [number, number, number, number];
    readonly group_sign_checkpoint_request: (a: number, b: number, c: number) => [number, number, number, number];
    readonly group_prepare_external_resync: (a: number, b: number, c: number) => [number, number, number];
    readonly group_seal_checkpoint_key: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly group_open_checkpoint_key: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly group_export_storage_snapshot: (a: number) => [number, number, number, number];
    readonly group_client: (a: number) => [number, number, number];
    readonly group_export_secret: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly __wbg_recoverycandidate_free: (a: number, b: number) => void;
    readonly recoverycandidate_commit: (a: number) => [number, number];
    readonly recoverycandidate_group_info: (a: number) => [number, number, number, number];
    readonly recoverycandidate_seal_checkpoint_key: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly recoverycandidate_storage_snapshot: (a: number) => [number, number, number, number];
    readonly recoverycandidate_adopt: (a: number) => [number, number, number];
    readonly __wbg_publiccheckpoint_free: (a: number, b: number) => void;
    readonly publiccheckpoint_new: (a: number, b: number) => [number, number, number];
    readonly publiccheckpoint_snapshot: (a: number) => [number, number, number, number];
    readonly publiccheckpoint_restore: (a: number, b: number) => [number, number, number];
    readonly publiccheckpoint_verify_device: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => number;
    readonly publiccheckpoint_advance: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number];
    readonly publiccheckpoint_summary: (a: number) => [number, number, number];
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;

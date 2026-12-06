import * as Y from 'yjs';
import { toHex } from '@/utils/url';
import {
  OpenMlsLiteGroup,
  OpenMlsRecoveryCandidate,
  type CheckpointCapsule,
} from '../openmls-lite';
import {
  authorityParts,
  canonical,
  checkpointContext,
  decode,
  digest,
  encode,
  text,
  verifyAuthority,
  verifyReceipt,
  type AcceptedState,
  type EncryptedCheckpoint,
  type MembershipPublication,
  type Proposal,
  type Query,
  type SignedProposal,
  type SignedQuery,
  type SignedReceipt,
  type SignedResult,
} from './protocol';

export type Documents = Record<string, Record<string, string>>;
export interface CheckpointDocuments {
  collect(): Promise<Documents>;
  apply(documents: Documents): Promise<void>;
}
export interface RecoveryJournal {
  stateGet(key: string): Promise<Uint8Array | undefined>;
  statePut(key: string, value: Uint8Array): Promise<unknown>;
}
export interface RecoveryTransport {
  query(request: SignedQuery): Promise<SignedResult>;
  submit(request: SignedProposal): Promise<SignedReceipt>;
}
export class HttpRecoveryTransport implements RecoveryTransport {
  constructor(private readonly authority: string) {
    authorityParts(authority);
  }
  private async post<T>(path: string, request: unknown): Promise<T> {
    const response = await fetch(`${authorityParts(this.authority).url}/${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
      signal: AbortSignal.timeout(15_000),
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
    });
    if (!response.ok) throw new Error(`Recovery ${path} failed (${response.status})`);
    return (await response.json()) as T;
  }
  query(request: SignedQuery): Promise<SignedResult> {
    return this.post('query', request);
  }
  submit(request: SignedProposal): Promise<SignedReceipt> {
    return this.post('submit', request);
  }
}

export function mergeDocuments(...snapshots: Documents[]): Documents {
  const result: Documents = Object.create(null);
  for (const snapshot of snapshots) {
    for (const [group, docs] of Object.entries(snapshot)) {
      const destination = (result[group] ??= Object.create(null));
      for (const [id, update] of Object.entries(docs)) {
        destination[id] = destination[id]
          ? encode(Y.mergeUpdatesV2([decode(destination[id]), decode(update)]))
          : update;
      }
    }
  }
  return result;
}
async function encryptDocuments(
  documents: Documents,
  workspace: string,
  workspaceId: string,
  groupInfo: string,
  seal: (key: Uint8Array, context: Uint8Array) => CheckpointCapsule[],
): Promise<EncryptedCheckpoint> {
  const key = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const context = checkpointContext(workspace, workspaceId, groupInfo);
  const aes = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: new Uint8Array(context) },
    aes,
    canonical(documents),
  );
  return {
    iv: encode(iv),
    ciphertext: encode(new Uint8Array(ciphertext)),
    capsules: seal(key, context).map((c) => ({
      identity: c.identity,
      ciphertext: encode(c.ciphertext),
    })),
  };
}
export async function decryptDocuments(
  group: OpenMlsLiteGroup,
  device: string,
  state: AcceptedState,
): Promise<Documents> {
  const p = state.proposal;
  const capsule = p.checkpoint.capsules.find((c) => c.identity === device);
  if (!capsule) throw new Error('Device has no current recovery capsule');
  const context = checkpointContext(p.workspace, p.workspaceId, p.groupInfo);
  const key = group.openCheckpointKey(decode(capsule.ciphertext), context);
  const aes = await crypto.subtle.importKey('raw', new Uint8Array(key), 'AES-GCM', false, [
    'decrypt',
  ]);
  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: new Uint8Array(decode(p.checkpoint.iv)),
      additionalData: new Uint8Array(context),
    },
    aes,
    new Uint8Array(decode(p.checkpoint.ciphertext)),
  );
  const value: unknown = JSON.parse(text(new Uint8Array(plaintext)));
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new Error('Invalid document checkpoint');
  for (const docs of Object.values(value)) {
    if (
      !docs ||
      typeof docs !== 'object' ||
      Array.isArray(docs) ||
      Object.values(docs).some((update) => typeof update !== 'string')
    )
      throw new Error('Invalid document checkpoint');
  }
  return value as Documents;
}

export type DeliveryTarget = { invitee?: string; removed?: string };
export type RecoveryDelivery = DeliveryTarget & {
  commit: Uint8Array;
  sessionId: string;
  welcome?: Uint8Array;
};
type Pending = {
  request: SignedProposal;
  storage: string;
  delivery?: DeliveryTarget & { welcome?: string };
};
const JOURNAL = 'mls/checkpoint-candidate/v1';

export class WorkspaceRecovery {
  private task: Promise<unknown> = Promise.resolve();
  private cachedState: AcceptedState | null = null;
  private registrationId: string | null = null;
  constructor(
    public readonly authority: string,
    private readonly workspace: string,
    private readonly device: string,
    private readonly transport: RecoveryTransport,
    private readonly journal: RecoveryJournal,
    private readonly documents: CheckpointDocuments,
    private readonly install: (group: OpenMlsLiteGroup) => Promise<void>,
    private readonly currentGroup?: () => OpenMlsLiteGroup,
    private readonly deliver?: (delivery: RecoveryDelivery) => Promise<void>,
  ) {
    authorityParts(authority);
  }

  private bind(group: OpenMlsLiteGroup): void {
    const id = encode(group.recoveryId());
    if (this.registrationId && this.registrationId !== id)
      throw new Error('Recovery group changed');
    this.registrationId = id;
  }

  private get candidateKey(): string {
    if (!this.registrationId) throw new Error('Recovery group is not bound');
    return `${JOURNAL}/${this.registrationId}/${this.device}`;
  }

  private get enrollmentKey(): string {
    if (!this.registrationId) throw new Error('Recovery group is not bound');
    return `mls/checkpoint-enrollment/v1/${this.registrationId}`;
  }

  private serialize<T>(run: () => Promise<T>): Promise<T> {
    const task = this.task.then(run, run);
    this.task = task.catch(() => {});
    return task;
  }
  private async current(
    group: OpenMlsLiteGroup,
    operation?: string,
  ): Promise<{ state: AcceptedState; operation: SignedReceipt | null }> {
    const query: Query = {
      v: 1,
      workspace: this.workspace,
      workspaceId: encode(group.recoveryId()),
      device: this.device,
      nonce: crypto.randomUUID(),
      ...(this.cachedState ? { knownRevision: this.cachedState.receipt.receipt.revision } : {}),
      ...(operation ? { operation } : {}),
    };
    const response = await this.transport.query({
      query,
      signature: encode(group.signCheckpointRequest(canonical(query))),
    });
    await verifyAuthority(this.authority, response.result, response.signature);
    if (encode(canonical(response.result.query)) !== encode(canonical(query)))
      throw new Error('Recovery response replay or query mismatch');
    const state = response.result.state ?? this.cachedState;
    if (!state || state.receipt.receipt.revision !== response.result.revision)
      throw new Error('Recovery response omitted the current state');
    await verifyReceipt(this.authority, state);
    if (
      state.proposal.workspace !== this.workspace ||
      state.proposal.workspaceId !== query.workspaceId
    )
      throw new Error('Recovery workspace mismatch');
    this.cachedState = state;
    return { state, operation: response.result.operation };
  }
  public enroll(group: OpenMlsLiteGroup): Promise<void> {
    return this.serialize(async () => {
      group = this.currentGroup?.() ?? group;
      this.bind(group);
      const enrolled = await this.journal.stateGet(this.enrollmentKey);
      if (enrolled?.length) {
        const receipt = JSON.parse(text(enrolled)) as SignedReceipt;
        await verifyAuthority(this.authority, receipt.receipt, receipt.signature);
        if (
          receipt.receipt.workspace !== this.workspace ||
          receipt.receipt.workspaceId !== encode(group.recoveryId())
        )
          throw new Error('Enrollment receipt mismatch');
        return;
      }
      if (await this.resolvePending(group)) return;
      const proposal = await this.proposal(
        group,
        'enroll',
        null,
        null,
        await this.documents.collect(),
        group.recoveryId(),
      );
      const request = this.sign(group, proposal);
      await this.journal.statePut(
        this.candidateKey,
        canonical({ request, storage: encode(group.exportStorageSnapshot()) } satisfies Pending),
      );
      const receipt = await this.transport.submit(request);
      await verifyReceipt(this.authority, { proposal, receipt });
      await this.journal.statePut(this.enrollmentKey, canonical(receipt));
      await this.journal.statePut(this.candidateKey, new Uint8Array());
    });
  }

  public recover(group: OpenMlsLiteGroup): Promise<void> {
    return this.serialize(async () => {
      group = this.currentGroup?.() ?? group;
      this.bind(group);
      if (await this.resolvePending(group)) return;
      const { state } = await this.current(group);
      const summary = state.receipt.receipt;
      if (BigInt(summary.epoch) < group.epoch())
        throw new Error('Recovery service returned an older MLS state');
      if (BigInt(summary.epoch) === group.epoch())
        group.verifyRecoveryInfo(decode(state.proposal.groupInfo));
      const local = await this.documents.collect();
      const docs = mergeDocuments(await decryptDocuments(group, this.device, state), local);
      if ((await digest(docs)) !== (await digest(local))) await this.documents.apply(docs);
      if (BigInt(summary.epoch) === group.epoch()) return;
      if (BigInt(summary.epoch) === group.epoch() + 1n && state.transition) {
        const wire = canonical(state.transition);
        const commit = await validateMembershipPublication(
          this.authority,
          this.workspace,
          group,
          wire,
        );
        let copy: OpenMlsLiteGroup | null = group.fork();
        try {
          copy.applyCommit(commit.commit);
          copy.verifyRecoveryInfo(commit.groupInfo);
          const accepted = copy;
          copy = null;
          await this.install(accepted);
          return;
        } finally {
          copy?.free();
        }
      }
      const candidate = group.prepareExternalResync(decode(state.proposal.groupInfo));
      try {
        const proposal = await this.proposal(
          candidate,
          'resync',
          summary.revision,
          candidate.commit(),
          docs,
          group.recoveryId(),
        );
        await this.acceptCandidate(group, candidate, proposal);
      } finally {
        candidate.free();
      }
    });
  }

  public checkpoint(group: OpenMlsLiteGroup): Promise<void> {
    return this.serialize(async () => {
      group = this.currentGroup?.() ?? group;
      this.bind(group);
      if (await this.resolvePending(group)) return;
      const { state } = await this.current(group);
      if (BigInt(state.receipt.receipt.epoch) !== group.epoch())
        throw new Error('MLS recovery required before checkpoint publication');
      group.verifyRecoveryInfo(decode(state.proposal.groupInfo));
      const saved = await decryptDocuments(group, this.device, state);
      const local = await this.documents.collect();
      const documents = mergeDocuments(saved, local);
      const mergedHash = await digest(documents);
      if (mergedHash !== (await digest(local))) await this.documents.apply(documents);
      if (mergedHash === (await digest(saved))) return;
      const proposal = await this.proposal(
        group,
        'checkpoint',
        state.receipt.receipt.revision,
        null,
        documents,
        group.recoveryId(),
        state.proposal.groupInfo,
      );
      const request = this.sign(group, proposal);
      const receipt = await this.transport.submit(request);
      await verifyReceipt(this.authority, { proposal, receipt });
    });
  }

  public membership<T extends { commit: Uint8Array; welcome?: Uint8Array }>(
    group: OpenMlsLiteGroup,
    mutation: (copy: OpenMlsLiteGroup) => T,
    target: DeliveryTarget = {},
  ): Promise<T> {
    return this.serialize(async () => {
      group = this.currentGroup?.() ?? group;
      this.bind(group);
      if (await this.resolvePending(group))
        throw new Error('Previous MLS transition completed; retry membership operation');
      const { state } = await this.current(group);
      if (BigInt(state.receipt.receipt.epoch) !== group.epoch())
        throw new Error('MLS recovery required before membership changes');
      group.verifyRecoveryInfo(decode(state.proposal.groupInfo));
      const documents = mergeDocuments(
        await decryptDocuments(group, this.device, state),
        await this.documents.collect(),
      );
      let candidate: OpenMlsLiteGroup | null = group.fork();
      try {
        const result = mutation(candidate);
        candidate.mergePendingCommit();
        const proposal = await this.proposal(
          candidate,
          'membership',
          state.receipt.receipt.revision,
          result.commit,
          documents,
          group.recoveryId(),
        );
        const delivery = {
          ...target,
          ...(result.welcome ? { welcome: encode(result.welcome) } : {}),
        };
        const receipt = await this.submitCandidate(
          group,
          proposal,
          candidate.exportStorageSnapshot(),
          delivery,
        );
        const accepted = candidate;
        candidate = null;
        await this.install(accepted);
        await this.documents.apply(documents);
        await this.deliverAccepted(accepted, proposal, receipt, delivery);
        await this.journal.statePut(this.candidateKey, new Uint8Array());
        return { ...result, commit: this.publication(proposal, receipt) };
      } finally {
        candidate?.free();
      }
    });
  }

  private async acceptCandidate(
    source: OpenMlsLiteGroup,
    candidate: OpenMlsRecoveryCandidate,
    proposal: Proposal,
  ): Promise<void> {
    const receipt = await this.submitCandidate(source, proposal, candidate.storageSnapshot());
    const recovered = candidate.adopt();
    await this.install(recovered);
    await this.deliverAccepted(recovered, proposal, receipt);
    await this.journal.statePut(this.candidateKey, new Uint8Array());
  }
  private async submitCandidate(
    source: OpenMlsLiteGroup,
    proposal: Proposal,
    storage: Uint8Array,
    delivery?: Pending['delivery'],
  ): Promise<SignedReceipt> {
    const request = this.sign(source, proposal);
    await this.journal.statePut(
      this.candidateKey,
      canonical({
        request,
        storage: encode(storage),
        ...(delivery ? { delivery } : {}),
      } satisfies Pending),
    );
    const receipt = await this.transport.submit(request);
    await verifyReceipt(this.authority, { proposal, receipt });
    return receipt;
  }

  private async resolvePending(group: OpenMlsLiteGroup): Promise<boolean> {
    const bytes = await this.journal.stateGet(this.candidateKey);
    if (!bytes?.length) return false;
    const pending = JSON.parse(text(bytes)) as Pending;
    const proposal = pending.request.proposal;
    if (
      proposal.workspace !== this.workspace ||
      proposal.device !== this.device ||
      proposal.workspaceId !== encode(group.recoveryId())
    )
      throw new Error('Recovery journal mismatch');
    let receipt: SignedReceipt | null;
    if (proposal.kind === 'enroll') {
      receipt = await this.transport.submit(pending.request);
    } else {
      const current = await this.current(group, proposal.id);
      receipt = current.operation;
      if (!receipt && current.state.receipt.receipt.revision === proposal.parent)
        receipt = await this.transport.submit(pending.request);
      if (!receipt) {
        await this.journal.statePut(this.candidateKey, new Uint8Array());
        return false;
      }
    }
    await verifyReceipt(this.authority, { proposal, receipt });
    if (proposal.kind === 'enroll')
      await this.journal.statePut(this.enrollmentKey, canonical(receipt));
    const nativeGroupId = group.groupIdBytes();
    let recovered: OpenMlsLiteGroup | null = await OpenMlsLiteGroup.restoreStorage(
      decode(pending.storage),
      nativeGroupId,
    );
    try {
      recovered.verifyRecoveryInfo(decode(proposal.groupInfo));
      if (recovered.epoch() !== BigInt(receipt.receipt.epoch))
        throw new Error('Recovery journal epoch mismatch');
      await this.documents.apply(
        await decryptDocuments(recovered, this.device, { proposal, receipt }),
      );
      if (recovered.epoch() > group.epoch()) {
        const accepted = recovered;
        recovered = null;
        await this.install(accepted);
      } else if (recovered.epoch() === group.epoch()) {
        group.verifyRecoveryInfo(decode(proposal.groupInfo));
      }
      if (proposal.commit)
        await this.deliverAccepted(nativeGroupId, proposal, receipt, pending.delivery);
    } finally {
      recovered?.free();
    }
    await this.journal.statePut(this.candidateKey, new Uint8Array());
    return true;
  }

  private async deliverAccepted(
    group: OpenMlsLiteGroup | Uint8Array,
    proposal: Proposal,
    receipt: SignedReceipt,
    delivery?: Pending['delivery'],
  ): Promise<void> {
    if (!this.deliver) return;
    const groupId = group instanceof Uint8Array ? group : group.groupIdBytes();
    const { welcome, ...target } = delivery ?? {};
    await this.deliver({
      ...target,
      commit: this.publication(proposal, receipt),
      sessionId: `${toHex(groupId)}:${receipt.receipt.epoch}`,
      ...(welcome ? { welcome: decode(welcome) } : {}),
    });
  }

  private publication(proposal: Proposal, receipt: SignedReceipt): Uint8Array {
    if (!proposal.commit) throw new Error('Membership commit is missing');
    return canonical({
      v: 2,
      commit: proposal.commit,
      groupInfo: proposal.groupInfo,
      receipt,
    } satisfies MembershipPublication);
  }
  private sign(group: OpenMlsLiteGroup, proposal: Proposal): SignedProposal {
    return { proposal, signature: encode(group.signCheckpointRequest(canonical(proposal))) };
  }
  private async proposal(
    group: OpenMlsLiteGroup | OpenMlsRecoveryCandidate,
    kind: Proposal['kind'],
    parent: string | null,
    commit: Uint8Array | null,
    documents: Documents,
    workspaceId: Uint8Array,
    acceptedGroupInfo?: string,
  ): Promise<Proposal> {
    const groupInfo =
      acceptedGroupInfo ??
      encode(group instanceof OpenMlsLiteGroup ? group.recoveryGroupInfo() : group.groupInfo());
    const id = encode(workspaceId);
    return {
      v: 1,
      id: crypto.randomUUID(),
      workspace: this.workspace,
      workspaceId: id,
      device: this.device,
      parent,
      kind,
      groupInfo,
      commit: commit ? encode(commit) : null,
      checkpoint: await encryptDocuments(
        documents,
        this.workspace,
        id,
        groupInfo,
        group.sealCheckpointKey.bind(group),
      ),
    };
  }
}

export async function validateMembershipPublication(
  authority: string,
  workspace: string,
  group: OpenMlsLiteGroup,
  wire: Uint8Array,
): Promise<{ commit: Uint8Array; groupInfo: Uint8Array }> {
  const publication = JSON.parse(text(wire)) as MembershipPublication;
  const r = publication.receipt?.receipt;
  if (publication.v !== 2 || !r || !['membership', 'resync'].includes(r.kind))
    throw new Error('Membership change has no authorization receipt');
  await verifyAuthority(authority, r, publication.receipt.signature);
  if (
    r.workspace !== workspace ||
    r.workspaceId !== encode(group.recoveryId()) ||
    BigInt(r.epoch) !== group.epoch() + 1n ||
    r.commitHash !== (await digest(publication.commit)) ||
    r.groupInfoHash !== (await digest(publication.groupInfo))
  )
    throw new Error('Membership receipt mismatch');
  return { commit: decode(publication.commit), groupInfo: decode(publication.groupInfo) };
}

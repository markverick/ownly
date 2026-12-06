import { OpenMlsPublicCheckpoint } from '../openmls-lite';
import { parseMlsIdentity } from '../mls-identity';
import {
  canonical,
  decode,
  digest,
  encode,
  signAuthority,
  type AcceptedState,
  type Proposal,
  type SignedReceipt,
  type SignedProposal,
  type SignedQuery,
  type SignedResult,
} from './protocol';

export type StoredState = {
  state: AcceptedState;
  publicState: Uint8Array;
  requestSignature: string;
};
export type StoredOperation = { receipt: SignedReceipt; requestSignature: string };
export interface RecoveryStore {
  current(workspaceId: string): StoredState | undefined;
  operation(workspaceId: string, id: string): StoredOperation | undefined;
  accept(previous: string | null, next: StoredState): boolean;
}
export class RecoveryConflict extends Error {
  constructor() {
    super('Recovery state changed; retry from the current checkpoint');
  }
}
export class RecoveryCoordinator {
  constructor(
    private readonly store: RecoveryStore,
    private readonly authority: string,
    private readonly signingKey: CryptoKey,
  ) {}

  public async query(request: SignedQuery): Promise<SignedResult> {
    const q = request.query;
    if (q.v !== 1 || typeof q.nonce !== 'string' || q.nonce.length < 16 || q.nonce.length > 128)
      throw new Error('Invalid query');
    const current = this.store.current(q.workspaceId);
    if (!current || current.state.proposal.workspace !== q.workspace)
      throw new Error('Unknown workspace');
    const publicState = await OpenMlsPublicCheckpoint.restoreTrustedState(current.publicState);
    try {
      if (!publicState.verifyDevice(q.device, canonical(q), decode(request.signature)))
        throw new Error('Device is not currently authorized');
      const operation = q.operation
        ? (this.store.operation(q.workspaceId, q.operation)?.receipt ?? null)
        : null;
      const revision = current.state.receipt.receipt.revision;
      const result = {
        query: q,
        state: q.knownRevision === revision ? null : current.state,
        revision,
        operation,
      };
      return { result, signature: await signAuthority(this.signingKey, result) };
    } finally {
      publicState.free();
    }
  }

  public async submit(request: SignedProposal): Promise<SignedReceipt> {
    const p = request.proposal;
    this.validateProposal(p);
    const previous = this.store.current(p.workspaceId);
    const duplicate = this.store.operation(p.workspaceId, p.id);
    if (duplicate) {
      if (
        duplicate.receipt.receipt.revision !== (await digest(p)) ||
        duplicate.requestSignature !== request.signature
      )
        throw new Error('Operation ID already used');
      return duplicate.receipt;
    }
    if ((previous?.state.receipt.receipt.revision ?? null) !== p.parent)
      throw new RecoveryConflict();
    let publicState: OpenMlsPublicCheckpoint;
    if (!previous) {
      if (p.kind !== 'enroll' || p.parent !== null || p.commit !== null)
        throw new Error('Workspace must be explicitly enrolled');
      publicState = await OpenMlsPublicCheckpoint.create(decode(p.groupInfo));
    } else {
      if (previous.state.proposal.workspace !== p.workspace || p.kind === 'enroll')
        throw new Error('Workspace registration mismatch');
      publicState = await OpenMlsPublicCheckpoint.restoreTrustedState(previous.publicState);
    }
    try {
      const summary = publicState.summary();
      if (summary.authority !== this.authority || encode(summary.registrationId) !== p.workspaceId)
        throw new Error('Recovery authority or group mismatch');
      if (!publicState.verifyDevice(p.device, canonical(p), decode(request.signature)))
        throw new Error('Invalid device proof');
      const owner = p.workspace.slice(0, p.workspace.lastIndexOf('/'));
      if (
        (p.kind === 'enroll' || p.kind === 'membership') &&
        parseMlsIdentity(p.device).accountId !== owner
      )
        throw new Error('Only the owner may administer membership');
      if (
        p.kind === 'enroll' &&
        (summary.epoch !== '0' ||
          summary.members.length !== 1 ||
          summary.members[0].identity !== p.device ||
          encode(summary.members[0].signingKey) !== encode(summary.ownerKey))
      )
        throw new Error('Enrollment requires the initial owner group');
      let next = publicState;
      if (p.kind === 'membership' || p.kind === 'resync') {
        if (!p.commit) throw new Error('Missing membership commit');
        next = publicState.advance(
          decode(p.commit),
          decode(p.groupInfo),
          p.device,
          p.kind === 'resync',
        );
      } else if (
        p.commit !== null ||
        (previous && previous.state.proposal.groupInfo !== p.groupInfo)
      ) {
        throw new Error('Checkpoint cannot change MLS state');
      }
      try {
        const members = next
          .summary()
          .members.map((m) => m.identity)
          .sort();
        const recipients = p.checkpoint.capsules.map((c) => c.identity).sort();
        if (
          members.length !== recipients.length ||
          members.some((member, i) => member !== recipients[i])
        )
          throw new Error('Checkpoint recipients must match current membership');
        const receipt = {
          v: 1 as const,
          id: p.id,
          workspace: p.workspace,
          workspaceId: p.workspaceId,
          parent: p.parent,
          revision: await digest(p),
          epoch: next.summary().epoch,
          kind: p.kind,
          groupInfoHash: await digest(p.groupInfo),
          commitHash: await digest(p.commit),
          checkpointHash: await digest(p.checkpoint),
        };
        const signed = { receipt, signature: await signAuthority(this.signingKey, receipt) };
        const state: AcceptedState = {
          proposal: p,
          receipt: signed,
          transition: p.commit
            ? { v: 2, commit: p.commit, groupInfo: p.groupInfo, receipt: signed }
            : previous?.state.transition,
        };
        if (
          !this.store.accept(p.parent, {
            state,
            publicState: next.snapshot(),
            requestSignature: request.signature,
          })
        )
          throw new RecoveryConflict();
        return state.receipt;
      } finally {
        if (next !== publicState) next.free();
      }
    } finally {
      publicState.free();
    }
  }

  private validateProposal(p: Proposal): void {
    if (
      p.v !== 1 ||
      !['enroll', 'membership', 'resync', 'checkpoint'].includes(p.kind) ||
      typeof p.workspace !== 'string' ||
      !p.workspace.startsWith('/') ||
      p.workspace.endsWith('/') ||
      typeof p.id !== 'string' ||
      !/^[0-9a-f-]{36}$/i.test(p.id) ||
      typeof p.workspaceId !== 'string' ||
      decode(p.workspaceId).length < 16 ||
      typeof p.device !== 'string' ||
      (p.parent !== null && typeof p.parent !== 'string') ||
      typeof p.groupInfo !== 'string' ||
      (p.commit !== null && typeof p.commit !== 'string') ||
      !p.checkpoint ||
      decode(p.checkpoint.iv).length !== 12 ||
      decode(p.checkpoint.ciphertext).length < 16 ||
      !Array.isArray(p.checkpoint.capsules) ||
      p.checkpoint.capsules.some(
        (c) => typeof c.identity !== 'string' || decode(c.ciphertext).length < 32,
      )
    )
      throw new Error('Invalid recovery proposal');
    parseMlsIdentity(p.device);
  }
}

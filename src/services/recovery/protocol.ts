import { bytesToBase64, base64ToBytes } from '@/utils/qr-crypto';

export const encode = bytesToBase64;
export const decode = base64ToBytes;
export const utf8 = (text: string) => new TextEncoder().encode(text);
export const text = (data: Uint8Array) => new TextDecoder('utf-8', { fatal: true }).decode(data);
export function canonical(value: unknown): Uint8Array {
  function ordered(value: unknown): unknown {
    if (Array.isArray(value)) return value.map(ordered);
    if (value && typeof value === 'object')
      return Object.fromEntries(
        Object.entries(value)
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .map(([key, val]) => [key, ordered(val)]),
      );
    return value;
  }
  return utf8(JSON.stringify(ordered(value)));
}
export async function digest(value: unknown): Promise<string> {
  return encode(new Uint8Array(await crypto.subtle.digest('SHA-256', canonical(value))));
}
export type Capsule = { identity: string; ciphertext: string };
export type EncryptedCheckpoint = { iv: string; ciphertext: string; capsules: Capsule[] };
export type Proposal = {
  v: 1;
  id: string;
  workspace: string;
  workspaceId: string;
  device: string;
  parent: string | null;
  kind: 'enroll' | 'membership' | 'resync' | 'checkpoint';
  groupInfo: string;
  commit: string | null;
  checkpoint: EncryptedCheckpoint;
};
export type SignedProposal = { proposal: Proposal; signature: string };
export type Receipt = {
  v: 1;
  id: string;
  workspace: string;
  workspaceId: string;
  parent: string | null;
  revision: string;
  epoch: string;
  kind: Proposal['kind'];
  groupInfoHash: string;
  commitHash: string;
  checkpointHash: string;
};
export type SignedReceipt = { receipt: Receipt; signature: string };
export type AcceptedState = {
  proposal: Proposal;
  receipt: SignedReceipt;
  transition?: MembershipPublication;
};
export type Query = {
  v: 1;
  workspace: string;
  workspaceId: string;
  device: string;
  nonce: string;
  knownRevision?: string;
  operation?: string;
};
export type SignedQuery = { query: Query; signature: string };
export type QueryResult = {
  query: Query;
  state: AcceptedState | null;
  revision: string;
  operation: SignedReceipt | null;
};
export type SignedResult = { result: QueryResult; signature: string };
export type MembershipPublication = {
  v: 2;
  commit: string;
  groupInfo: string;
  receipt: SignedReceipt;
};

export function authorityParts(authority: string): { url: string; publicKey: Uint8Array } {
  const value = new URL(authority);
  if (
    value.protocol !== 'https:' &&
    !(value.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(value.hostname))
  )
    throw new Error('Recovery endpoint requires HTTPS');
  const publicKey = decode(decodeURIComponent(value.hash.slice(1)));
  if (
    publicKey.length !== 65 ||
    publicKey[0] !== 4 ||
    value.username ||
    value.password ||
    value.search
  )
    throw new Error('Invalid recovery authority');
  value.hash = '';
  return { url: value.toString().replace(/\/$/, ''), publicKey };
}
function authorityPayload(payload: unknown): Uint8Array {
  return canonical({ protocol: 'ownly/checkpoint-authority/v1', payload });
}
export async function verifyAuthority(
  authority: string,
  payload: unknown,
  signature: string,
): Promise<void> {
  const key = await crypto.subtle.importKey(
    'raw',
    new Uint8Array(authorityParts(authority).publicKey),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  if (
    !(await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      new Uint8Array(decode(signature)),
      new Uint8Array(authorityPayload(payload)),
    ))
  )
    throw new Error('Invalid recovery authority signature');
}
export async function signAuthority(key: CryptoKey, payload: unknown): Promise<string> {
  return encode(
    new Uint8Array(
      await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        key,
        new Uint8Array(authorityPayload(payload)),
      ),
    ),
  );
}
export function checkpointContext(
  workspace: string,
  workspaceId: string,
  groupInfo: string,
): Uint8Array {
  return canonical({
    v: 1,
    purpose: 'ownly/document-checkpoint',
    workspace,
    workspaceId,
    groupInfo,
  });
}
export async function verifyReceipt(authority: string, state: AcceptedState): Promise<void> {
  const { proposal: p, receipt: signed } = state;
  const r = signed.receipt;
  await verifyAuthority(authority, r, signed.signature);
  if (
    r.v !== 1 ||
    r.workspace !== p.workspace ||
    r.workspaceId !== p.workspaceId ||
    r.id !== p.id ||
    r.kind !== p.kind ||
    r.parent !== p.parent ||
    r.revision !== (await digest(p)) ||
    r.groupInfoHash !== (await digest(p.groupInfo)) ||
    r.commitHash !== (await digest(p.commit)) ||
    r.checkpointHash !== (await digest(p.checkpoint))
  )
    throw new Error('Recovery receipt does not match accepted state');
}

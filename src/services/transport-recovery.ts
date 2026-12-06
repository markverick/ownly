import type { OpenMlsLiteGroup } from './openmls-lite';
import { parseMlsIdentity } from './mls-identity';

export type TransportKeyRequest = {
  id: string;
  session: string;
  requester: string;
  helper: string;
  expires: number;
  publicKey: string;
  signature: string;
};

type TransportKeyResponse = {
  id: string;
  session: string;
  requester: string;
  helper: string;
  publicKey: string;
  iv: string;
  ciphertext: string;
  signature: string;
};

export type TransportMember = { identity: string; signingKey: string };
export type RecoveredTransport = { key: Uint8Array; members?: TransportMember[] };
export type TransportState = { session: string; key: Uint8Array; members: TransportMember[] };

export type PendingTransportRecovery = { request: TransportKeyRequest; privateKey: CryptoKey };
const MAX_RESPONSE_BYTES = 1024 * 1024;
const text = new TextEncoder();
const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');

function bytes(value: string, maxLength = 1024): Uint8Array {
  if (!/^(?:[0-9a-f]{2})+$/.test(value) || value.length > maxLength) throw new Error('Invalid recovery bytes');
  return Uint8Array.from(value.match(/../g)!, b => parseInt(b, 16));
}

function payload(request: TransportKeyRequest): Uint8Array {
  return text.encode(JSON.stringify([request.id, request.session, request.requester, request.helper, request.expires, request.publicKey]));
}

function responsePayload(request: TransportKeyRequest, response: TransportKeyResponse): Uint8Array {
  return text.encode(JSON.stringify(['response', hex(payload(request)), response.publicKey, response.iv, response.ciphertext]));
}

function decode<T>(wire: Uint8Array, fields: string[], limit = 16384): T {
  if (wire.length > limit) throw new Error('Recovery message too large');
  const value = JSON.parse(new TextDecoder().decode(wire));
  if (!value || fields.some(field => typeof value[field] !== 'string' || !value[field] || value[field].length > (field === 'ciphertext' ? limit : 4096))) {
    throw new Error('Invalid recovery message');
  }
  return value as T;
}

export function decodeTransportRequest(wire: Uint8Array): TransportKeyRequest {
  const request = decode<TransportKeyRequest>(wire, ['id', 'session', 'requester', 'helper', 'publicKey', 'signature']);
  if (!Number.isSafeInteger(request.expires) || request.expires <= Date.now() || request.expires > Date.now() + 60_000) {
    throw new Error('Expired recovery request');
  }
  return request;
}

async function encryptionKey(privateKey: CryptoKey, publicKey: string, request: TransportKeyRequest): Promise<CryptoKey> {
  const peer = await crypto.subtle.importKey('raw', new Uint8Array(bytes(publicKey)), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, privateKey, 256);
  const material = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const info = text.encode('ownly/transport-key-recovery/key/v1\0' + new TextDecoder().decode(payload(request)));
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info }, material,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function createTransportRequest(group: OpenMlsLiteGroup, session: string, requester: string, helper: string): Promise<PendingTransportRecovery> {
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const request: TransportKeyRequest = { id: crypto.randomUUID(), session, requester, helper,
    expires: Date.now() + 30_000, publicKey: hex(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))), signature: '' };
  request.signature = hex(group.signRecoveryMessage(payload(request)));
  return { request, privateKey: pair.privateKey };
}

export function encodeTransportRequest(pending: PendingTransportRecovery): Uint8Array {
  return text.encode(JSON.stringify(pending.request));
}

function verifyMember(group: OpenMlsLiteGroup, members: TransportMember[], identity: string, message: Uint8Array, signature: string): boolean {
  return members.some(member => member.identity === identity &&
    group.verifyRecoverySignature(bytes(member.signingKey), message, bytes(signature)));
}

function decodeMembers(value: unknown): TransportMember[] {
  if (!Array.isArray(value) || !value.length || value.length > 2048) throw new Error('Invalid recovery membership');
  const identities = new Set<string>();
  for (const member of value) {
    if (!member || typeof member.identity !== 'string' || member.identity.length > 4096 || typeof member.signingKey !== 'string') {
      throw new Error('Invalid recovery member');
    }
    parseMlsIdentity(member.identity);
    bytes(member.signingKey);
    if (identities.has(member.identity)) throw new Error('Duplicate recovery member');
    identities.add(member.identity);
  }
  return value;
}

export async function answerTransportRequest(group: OpenMlsLiteGroup, request: TransportKeyRequest, recovered?: TransportState): Promise<Uint8Array> {
  const session = recovered?.session ?? `${hex(group.groupIdBytes())}:${group.epoch()}`;
  if (request.session !== session || request.expires <= Date.now()) throw new Error('Recovery session is not current');
  const members = recovered?.members ?? group.recoveryMembers().map(member => ({ identity: member.identity, signingKey: hex(member.signingKey) }));
  if (!verifyMember(group, members, request.requester, payload(request), request.signature)) {
    throw new Error('Recovery requester is not a current MLS device');
  }
  const secret = new Uint8Array(recovered?.key ?? group.exportWorkspaceSecret());
  if (secret.length !== 32) throw new Error('Invalid recovered workspace key');
  // Capture the key and membership before asynchronous encryption can overlap a commit.
  const plaintext = text.encode(JSON.stringify({ key: hex(secret), members }));
  if (plaintext.length > MAX_RESPONSE_BYTES / 4) throw new Error('Recovery membership too large');
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const key = await encryptionKey(pair.privateKey, request.publicKey, request);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new Uint8Array(payload(request)) }, key, plaintext);
  const response: TransportKeyResponse = { id: request.id, session: request.session, requester: request.requester, helper: request.helper,
    publicKey: hex(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))), iv: hex(iv), ciphertext: hex(new Uint8Array(ciphertext)), signature: '' };
  const proof = responsePayload(request, response);
  response.signature = hex(group.signRecoveryMessage(proof));
  if (!verifyMember(group, members, request.helper, proof, response.signature)) throw new Error('Wrong recovery helper');
  return text.encode(JSON.stringify(response));
}

export async function openTransportResponse(pending: PendingTransportRecovery, wire: Uint8Array, group: OpenMlsLiteGroup): Promise<RecoveredTransport> {
  const response = decode<TransportKeyResponse>(wire, ['id', 'session', 'requester', 'helper', 'publicKey', 'iv', 'ciphertext', 'signature'], MAX_RESPONSE_BYTES);
  const request = pending.request;
  if (request.expires <= Date.now() || ['id', 'session', 'requester', 'helper'].some(field =>
    response[field as keyof TransportKeyResponse] !== request[field as keyof TransportKeyRequest])) throw new Error('Recovery response mismatch');
  if (!group.verifyRecoveryMessage(text.encode(request.helper), responsePayload(request, response), bytes(response.signature))) {
    throw new Error('Recovery helper proof is invalid');
  }
  const key = await encryptionKey(pending.privateKey, response.publicKey, request);
  const recovered = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(bytes(response.iv)),
    additionalData: new Uint8Array(payload(request)) }, key, new Uint8Array(bytes(response.ciphertext, MAX_RESPONSE_BYTES))));
  // Earlier recovery responders sent only the key and cannot authorize further recovery.
  if (recovered.length === 32) return { key: recovered };
  const state = JSON.parse(new TextDecoder().decode(recovered));
  if (!state || typeof state.key !== 'string') throw new Error('Invalid recovered workspace key');
  const secret = bytes(state.key);
  if (secret.length !== 32) throw new Error('Invalid recovered workspace key');
  const members = decodeMembers(state.members);
  if (!verifyMember(group, members, request.helper, responsePayload(request, response), response.signature) ||
      !verifyMember(group, members, request.requester, payload(request), request.signature)) throw new Error('Recovery membership proof mismatch');
  return { key: secret, members };
}

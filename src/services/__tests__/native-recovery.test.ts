import { readFileSync } from 'node:fs';
import { afterEach, beforeAll, expect, test } from 'vitest';
import initMls from '@/wasm/openmls_lite.js';
import { OpenMlsLiteClient, OpenMlsPublicCheckpoint } from '../openmls-lite';

beforeAll(async () => {
  await initMls({
    module_or_path: readFileSync(new URL('../../wasm/openmls_lite_bg.wasm', import.meta.url)),
  });
});
const cleanup: (() => void)[] = [];
afterEach(() => {
  for (const free of cleanup.splice(0).reverse()) free();
});
async function validateResync(
  current: Uint8Array,
  commit: Uint8Array,
  info: Uint8Array,
  identity: string,
) {
  const checkpoint = await OpenMlsPublicCheckpoint.create(current);
  try {
    const next = checkpoint.advance(commit, info, identity, true);
    try {
      return next.summary();
    } finally {
      next.free();
    }
  } finally {
    checkpoint.free();
  }
}

async function fixture() {
  const identities = ['owner', 'returning', 'new'].map(
    (n) => `/ndn/test/${n}/${crypto.randomUUID()}`,
  );
  const clients = await Promise.all(
    identities.map((id, i) => OpenMlsLiteClient.create(new Uint8Array([i + 1]), id)),
  );
  const owner = clients[0].createGroup('/ndn/test/recovery');
  const first = owner.addMembers([clients[1].keyPackage()]);
  owner.mergePendingCommit();
  const stale = clients[1].joinFromWelcome(first.welcome);
  const missing = owner.addMembers([clients[2].keyPackage()]);
  owner.mergePendingCommit();
  const peer = clients[2].joinFromWelcome(missing.welcome);
  cleanup.push(
    () => clients.forEach((c) => c.free()),
    () => {
      owner.free();
      stale.free();
      peer.free();
    },
  );
  return { identities, clients, owner, stale, peer };
}

test('external resynchronization restores full MLS without the missing commit', async () => {
  const { identities, stale, owner, peer } = await fixture();
  const nativeEpoch = stale.epoch();
  const oldSecret = stale.exportWorkspaceSecret();
  const candidate = stale.prepareExternalResync(owner.recoveryGroupInfo());
  cleanup.push(() => candidate.free());
  expect(stale.epoch()).toBe(nativeEpoch);
  expect(stale.exportWorkspaceSecret()).toEqual(oldSecret);
  const summary = await validateResync(
    owner.recoveryGroupInfo(),
    candidate.commit(),
    candidate.groupInfo(),
    identities[1],
  );
  expect(BigInt(summary.epoch)).toBe(owner.epoch() + 1n);
  peer.applyCommit(candidate.commit());
  const recovered = candidate.adopt();
  cleanup.push(() => recovered.free());
  expect(peer.exportWorkspaceSecret()).toEqual(recovered.exportWorkspaceSecret());
  const remove = peer.removeMembers(
    peer.memberIndexesByIdentity(new TextEncoder().encode(identities[0])),
  );
  peer.mergePendingCommit();
  recovered.applyCommit(remove.commit);
  expect(recovered.exportWorkspaceSecret()).toEqual(peer.exportWorkspaceSecret());
});

test('a stale retained recovery key decrypts the latest checkpoint with all current peers offline', async () => {
  const { identities, owner, stale } = await fixture();
  const key = crypto.getRandomValues(new Uint8Array(32));
  const context = new TextEncoder().encode('workspace/checkpoint/2');
  const capsules = owner.sealCheckpointKey(key, context);
  const capsule = capsules.find((c) => c.identity === identities[1])!;
  expect(stale.openCheckpointKey(capsule.ciphertext, context)).toEqual(key);
  expect(() => stale.openCheckpointKey(capsule.ciphertext, new Uint8Array())).toThrow();
  const candidate = stale.prepareExternalResync(owner.recoveryGroupInfo());
  cleanup.push(() => candidate.free());
  const replacement = candidate
    .sealCheckpointKey(key, context)
    .find((c) => c.identity === identities[1])!;
  expect(() => stale.openCheckpointKey(replacement.ciphertext, context)).toThrow();
  const recovered = candidate.adopt();
  cleanup.push(() => recovered.free());
  expect(recovered.openCheckpointKey(replacement.ciphertext, context)).toEqual(key);
});

test('recovery refuses a removed device and a commit attributed to a different device', async () => {
  const { identities, stale, owner, peer } = await fixture();
  const info = owner.recoveryGroupInfo();
  const candidate = stale.prepareExternalResync(info);
  cleanup.push(() => candidate.free());
  await expect(
    validateResync(info, candidate.commit(), candidate.groupInfo(), identities[0]),
  ).rejects.toBeTruthy();
  const removed = owner.removeMembers(
    owner.memberIndexesByIdentity(new TextEncoder().encode(identities[1])),
  );
  owner.mergePendingCommit();
  peer.applyCommit(removed.commit);
  const attempt = stale.prepareExternalResync(owner.recoveryGroupInfo());
  cleanup.push(() => attempt.free());
  await expect(
    validateResync(owner.recoveryGroupInfo(), attempt.commit(), attempt.groupInfo(), identities[1]),
  ).rejects.toBeTruthy();
  expect(
    owner
      .sealCheckpointKey(new Uint8Array(32), new Uint8Array())
      .some((c) => c.identity === identities[1]),
  ).toBe(false);
});

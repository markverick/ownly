import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeAll, expect, test, vi } from 'vitest';
import initMls from '@/wasm/openmls_lite.js';
import { OpenMlsLiteClient, OpenMlsLiteGroup } from '../openmls-lite';
import { RecoveryCoordinator } from '../recovery/coordinator';
import {
  WorkspaceRecovery,
  type Documents,
  mergeDocuments,
  type RecoveryTransport,
} from '../recovery/client';
import { decode, encode } from '../recovery/protocol';
import { SqliteRecoveryStore } from '../../node/recovery-store';
import * as Y from 'yjs';

beforeAll(async () => {
  await initMls({
    module_or_path: readFileSync(new URL('../../wasm/openmls_lite_bg.wasm', import.meta.url)),
  });
});
const cleanup: (() => void)[] = [];
afterEach(() => {
  for (const f of cleanup.splice(0).reverse()) f();
});
async function fixture() {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const authority = `http://127.0.0.1:8081/#${encodeURIComponent(encode(new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey))))}`;
  const workspace = '/ndn/test/owner/workspace';
  const identities = ['owner', 'member', 'other'].map(
    (n) => `/ndn/test/${n}/${crypto.randomUUID()}`,
  );
  const clients = await Promise.all(
    identities.map((id, i) => OpenMlsLiteClient.create(new Uint8Array([i + 1]), id)),
  );
  cleanup.push(() => clients.forEach((c) => c.free()));
  const directory = mkdtempSync(join(tmpdir(), 'ownly-checkpoint-'));
  cleanup.push(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, 'recovery.sqlite');
  let store = new SqliteRecoveryStore(path);
  let coordinator = new RecoveryCoordinator(store, authority, keys.privateKey);
  cleanup.push(() => store.close());
  const transport: RecoveryTransport = {
    submit: (r) => coordinator.submit(r),
    query: (r) => coordinator.query(r),
  };
  const groups = new Set<OpenMlsLiteGroup>();
  cleanup.push(() => groups.forEach((g) => g.free()));
  function device(i: number, initial: OpenMlsLiteGroup) {
    let group = initial;
    groups.add(initial);
    let documents: Documents = {};
    const journal = new Map<string, Uint8Array>();
    const deliveries: { commit: Uint8Array; sessionId: string; welcome?: Uint8Array }[] = [];
    let deliveryUnavailable = false;
    const recovery = new WorkspaceRecovery(
      authority,
      workspace,
      identities[i],
      transport,
      {
        stateGet: async (k) => journal.get(k),
        statePut: async (k, v) => {
          journal.set(k, v);
        },
      },
      {
        collect: async () => documents,
        apply: async (next) => {
          documents = mergeDocuments(documents, next);
        },
      },
      async (next) => {
        groups.add(next);
        group = next;
      },
      () => group,
      async (delivery) => {
        if (deliveryUnavailable) throw new Error('delivery offline');
        deliveries.push(delivery);
      },
    );
    return {
      recovery,
      journal,
      pending: () =>
        [...journal].find(([key]) => key.startsWith('mls/checkpoint-candidate/v1/'))?.[1],
      deliveries,
      set deliveryUnavailable(value: boolean) {
        deliveryUnavailable = value;
      },
      get group() {
        return group;
      },
      get documents() {
        return documents;
      },
      set documents(d: Documents) {
        documents = d;
      },
    };
  }
  const owner = device(0, clients[0].createGroup(authority));
  await owner.recovery.enroll(owner.group);
  async function add(i: number) {
    const admitted = await owner.recovery.membership(
      owner.group,
      (g) => g.addMembers([clients[i].keyPackage()]),
      { invitee: identities[i] },
    );
    return device(i, clients[i].joinFromWelcome(admitted.welcome!));
  }
  return {
    clients,
    identities,
    owner,
    device,
    add,
    transport,
    authority,
    workspace,
    restart() {
      store.close();
      store = new SqliteRecoveryStore(path);
      coordinator = new RecoveryCoordinator(store, authority, keys.privateKey);
    },
  };
}
function document(value: string): Documents {
  const doc = new Y.Doc();
  doc.getText('text').insert(0, value);
  const update = encode(Y.encodeStateAsUpdateV2(doc));
  doc.destroy();
  return { root: { document: update } };
}
function content(documents: Documents): string {
  const doc = new Y.Doc();
  Y.applyUpdateV2(doc, decode(documents.root.document));
  const result = doc.getText('text').toString();
  doc.destroy();
  return result;
}

test('durable checkpoint restores a stale device without an owner or any current native peer', async () => {
  const f = await fixture();
  const stale = await f.add(1);
  await f.add(2); // this membership publication never reaches the stale device
  f.owner.documents = document('saved current state');
  await f.owner.recovery.checkpoint(f.owner.group);
  f.restart();
  // Two missing transitions force full external resynchronization.
  await f.owner.recovery.membership(f.owner.group, (g) =>
    g.removeMembers(g.memberIndexesByIdentity(new TextEncoder().encode(f.identities[2]))),
  );
  const epoch = stale.group.epoch();
  await stale.recovery.recover(stale.group);
  expect(stale.group.epoch()).toBeGreaterThan(epoch + 1n);
  expect(content(stale.documents)).toBe('saved current state');
  stale.documents = mergeDocuments(stale.documents, document('future'));
  await stale.recovery.checkpoint(stale.group);
  expect(content(stale.documents)).toContain('future');
  expect(stale.pending()?.length).toBe(0);
});

test('a removed device cannot recover even using an old accepted authorization proof', async () => {
  const f = await fixture();
  const removed = await f.add(1);
  await f.owner.recovery.membership(f.owner.group, (g) =>
    g.removeMembers(g.memberIndexesByIdentity(new TextEncoder().encode(f.identities[1]))),
  );
  await expect(removed.recovery.recover(removed.group)).rejects.toThrow('currently authorized');
});

test('membership admission requires an owner leaf, while self-resynchronization does not', async () => {
  const f = await fixture();
  const member = await f.add(1);
  await expect(
    member.recovery.membership(member.group, (g) => g.addMembers([f.clients[2].keyPackage()])),
  ).rejects.toThrow('Only the owner');
  expect(member.group.epoch()).toBe(1n);
});

test('an uncertain acknowledgement resolves the exact durable candidate after service restart', async () => {
  const f = await fixture();
  const stale = await f.add(1);
  await f.add(2);
  await f.owner.recovery.membership(f.owner.group, (g) =>
    g.removeMembers(g.memberIndexesByIdentity(new TextEncoder().encode(f.identities[2]))),
  );
  const submit = f.transport.submit;
  let once = true;
  f.transport.submit = async (request) => {
    const receipt = await submit(request);
    if (once) {
      once = false;
      throw new Error('connection lost after commit');
    }
    return receipt;
  };
  await expect(stale.recovery.recover(stale.group)).rejects.toThrow('connection lost');
  const pending = JSON.parse(new TextDecoder().decode(stale.pending()!));
  expect(stale.group.epoch()).toBe(1n);
  f.restart();
  await stale.recovery.recover(stale.group);
  const restored = await OpenMlsLiteClient.create(new Uint8Array(), f.identities[1]);
  cleanup.push(() => restored.free());
  restored.importStorageSnapshot(decode(pending.storage));
  const expected = restored.loadGroup(stale.group.groupIdBytes());
  cleanup.push(() => expected.free());
  expect(stale.group.epoch()).toBe(expected.epoch());
  expect(stale.group.exportWorkspaceSecret()).toEqual(expected.exportWorkspaceSecret());
});

test('simultaneous recoveries accept one successor and the loser retries without leaving a lock', async () => {
  const f = await fixture();
  const a = await f.add(1);
  const b = await f.add(2);
  const extraIdentity = `/ndn/test/extra/${crypto.randomUUID()}`;
  const extra = await OpenMlsLiteClient.create(new Uint8Array([9]), extraIdentity);
  cleanup.push(() => extra.free());
  await f.owner.recovery.membership(f.owner.group, (g) => g.addMembers([extra.keyPackage()]));
  await f.owner.recovery.membership(f.owner.group, (g) =>
    g.removeMembers(g.memberIndexesByIdentity(new TextEncoder().encode(extraIdentity))),
  );
  const before = [a.group.epoch(), b.group.epoch()];
  const results = await Promise.allSettled([
    a.recovery.recover(a.group),
    b.recovery.recover(b.group),
  ]);
  expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
  const loser = results[0].status === 'rejected' ? a : b;
  expect(loser.group.epoch()).toBe(before[results[0].status === 'rejected' ? 0 : 1]);
  await loser.recovery.recover(loser.group);
  await a.recovery.recover(a.group);
  await b.recovery.recover(b.group);
  expect(a.group.exportWorkspaceSecret()).toEqual(b.group.exportWorkspaceSecret());
});

test('checkpoint compare-and-swap merges both concurrent editors instead of losing the winner', async () => {
  const f = await fixture();
  const member = await f.add(1);
  f.owner.documents = document('A');
  member.documents = document('B');
  const results = await Promise.allSettled([
    f.owner.recovery.checkpoint(f.owner.group),
    member.recovery.checkpoint(member.group),
  ]);
  expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
  const loser = results[0].status === 'rejected' ? f.owner : member;
  await loser.recovery.checkpoint(loser.group);
  await f.owner.recovery.recover(f.owner.group);
  await member.recovery.recover(member.group);
  expect(content(f.owner.documents)).toContain('A');
  expect(content(f.owner.documents)).toContain('B');
  expect(content(member.documents)).toBe(content(f.owner.documents));
});

test('an abandoned recovery leaves healthy membership and checkpoint publication operational', async () => {
  const f = await fixture();
  const stale = await f.add(1);
  await f.add(2);
  const extraIdentity = `/ndn/test/extra/${crypto.randomUUID()}`;
  const extra = await OpenMlsLiteClient.create(new Uint8Array([9]), extraIdentity);
  cleanup.push(() => extra.free());
  await f.owner.recovery.membership(f.owner.group, (g) => g.addMembers([extra.keyPackage()]));
  const submit = f.transport.submit;
  f.transport.submit = (r) =>
    r.proposal.device === f.identities[1]
      ? Promise.reject(new Error('device disconnected'))
      : submit(r);
  await expect(stale.recovery.recover(stale.group)).rejects.toThrow('disconnected');
  f.owner.documents = document('still editing');
  await f.owner.recovery.checkpoint(f.owner.group);
  await f.owner.recovery.membership(f.owner.group, (g) =>
    g.removeMembers(g.memberIndexesByIdentity(new TextEncoder().encode(extraIdentity))),
  );
  expect(content(f.owner.documents)).toBe('still editing');
  f.transport.submit = submit;
  await stale.recovery.recover(stale.group);
  expect(content(stale.documents)).toBe('still editing');
});

test('accepted membership resends its original Welcome after delivery failure without advancing MLS again', async () => {
  const f = await fixture();
  f.owner.deliveryUnavailable = true;
  await expect(
    f.owner.recovery.membership(f.owner.group, (g) => g.addMembers([f.clients[1].keyPackage()]), {
      invitee: f.identities[1],
    }),
  ).rejects.toThrow('delivery offline');
  expect(f.owner.group.epoch()).toBe(1n);
  f.restart();
  f.owner.deliveryUnavailable = false;
  await f.owner.recovery.recover(f.owner.group);
  expect(f.owner.group.epoch()).toBe(1n);
  const delivery = f.owner.deliveries.at(-1)!;
  const admitted = f.clients[1].joinFromWelcome(delivery.welcome!);
  cleanup.push(() => admitted.free());
  expect(admitted.exportWorkspaceSecret()).toEqual(f.owner.group.exportWorkspaceSecret());
  expect(f.owner.pending()?.length).toBe(0);
});

test('admitted leaves keep recovery after their original KeyPackages expire', async () => {
  const f = await fixture();
  const stale = await f.add(1);
  await f.add(2);
  const extraId = `/ndn/test/extra/${crypto.randomUUID()}`;
  const extra = await OpenMlsLiteClient.create(new Uint8Array([9]), extraId);
  cleanup.push(() => extra.free());
  await f.owner.recovery.membership(f.owner.group, (g) => g.addMembers([extra.keyPackage()]));
  f.restart();
  vi.useFakeTimers({ toFake: ['Date'] });
  try {
    vi.setSystemTime(new Date('2100-01-01T00:00:00Z'));
    await stale.recovery.recover(stale.group);
    expect(stale.group.epoch()).toBe(4n);
    await stale.recovery.checkpoint(stale.group);
  } finally {
    vi.useRealTimers();
  }
});

test('unchanged checkpoints neither upload duplicate documents nor append another operation', async () => {
  const f = await fixture();
  f.owner.documents = document('unchanged');
  await f.owner.recovery.checkpoint(f.owner.group);
  const submit = vi.spyOn(f.transport, 'submit');
  const query = vi.spyOn(f.transport, 'query');
  await f.owner.recovery.recover(f.owner.group);
  await f.owner.recovery.checkpoint(f.owner.group);
  expect(submit).not.toHaveBeenCalled();
  expect(query.mock.calls.every(([request]) => !!request.query.knownRevision)).toBe(true);
  expect((await query.mock.results.at(-1)!.value).result.state).toBeNull();
});

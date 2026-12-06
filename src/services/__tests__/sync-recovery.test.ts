import 'fake-indexeddb/auto';
import { readFileSync } from 'node:fs';
import { afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest';
import * as Y from 'yjs';
import { Workspace } from '../workspace';
import { WorkspaceChat } from '../workspace-chat';
import { WorkspaceInviteManager } from '../workspace-invite';
import { WorkspaceProj, WorkspaceProjManager } from '../workspace-proj';
import { SvsProvider } from '../svs-provider';
import { IDBProjDb } from '../database/proj_db_browser';
import { OpenMlsLiteClient } from '../openmls-lite';
import initMls from '@/wasm/openmls_lite.js';

vi.mock('@/services/ndn', () => ({ default: {} }));
vi.mock('@/utils/toast', () => ({ Toast: { loading: vi.fn() } }));
vi.mock('@/services/opfs', () => ({}));
vi.mock('@/services/excalidraw-types', () => ({ excalidrawToFile: vi.fn() }));

const cleanup: (() => void | Promise<void>)[] = [];

beforeAll(async () => {
  await initMls({ module_or_path: readFileSync(new URL('../../wasm/openmls_lite_bg.wasm', import.meta.url)) });
});
beforeEach(() => vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] }));
afterEach(async () => {
  vi.clearAllTimers();
  for (const close of cleanup.splice(0).reverse()) await close();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

function workspace(meta: any, invite: any) {
  return new (Workspace as any)(meta, { name: '/test/member' }, {}, {}, {}, invite);
}

async function metadataStore() {
  const db = new IDBProjDb(`metadata-${crypto.randomUUID()}`);
  cleanup.push(() => db.close());
  const put = vi.fn(async (_name: string, meta: unknown) =>
    db.statePut('metadata', new TextEncoder().encode(JSON.stringify(meta))));
  globalThis._o = { stats: { put } } as any;
  return {
    put,
    load: async () => JSON.parse(new TextDecoder().decode((await db.stateGet('metadata'))!)),
  };
}

async function staleInvite(meta: any) {
  const owner = await OpenMlsLiteClient.create(new Uint8Array([1]), '/test/owner/device');
  const member = await OpenMlsLiteClient.create(new Uint8Array([2]), '/test/member/device');
  const peer = await OpenMlsLiteClient.create(new Uint8Array([3]), '/test/peer/device');
  const group = owner.createGroup();
  const initial = group.addMembers([member.keyPackage()]);
  group.mergePendingCommit();
  const stale = member.joinFromWelcome(initial.welcome);
  const next = group.addMembers([peer.keyPackage()]);
  group.mergePendingCommit();
  const doc = new Y.Doc();
  const invite = new (WorkspaceInviteManager as any)({}, meta, {}, doc);
  invite.mlsGroup = stale;
  const session = `${Buffer.from(group.groupIdBytes()).toString('hex')}:${group.epoch()}`;
  cleanup.push(() => { doc.destroy(); stale.free(); group.free(); owner.free(); member.free(); peer.free(); });
  return { invite, session, member, stale, next };
}

function pong(session: string, publisher = '/32=owner') {
  return { publisher, session_id: session, request_id: 'request', requester: '/test/member/device',
    responder: '/test/owner/device', sent_at: new Date().toISOString() };
}

test('uncorrelated discovery does not install a publishing gate', async () => {
  const store = await metadataStore();
  const meta = { name: '/test/owner/workspace', deviceId: 'device', syncRecoveryPending: true };
  const { invite, session } = await staleInvite(meta);
  await store.put(meta.name, meta);
  const ws = workspace(meta, invite);
  await ws.handleRefreshPong([pong(session)]);
  expect((await store.load()).mlsRecoverySessionId).toBeUndefined();
  expect(invite.canPublish()).toBe(true);
});

test('peer session claims and expired owner responses do not trigger MLS recovery', async () => {
  const store = await metadataStore();
  const meta = { name: '/test/owner/workspace', deviceId: 'device' };
  const { invite, session } = await staleInvite(meta);
  const ws = workspace(meta, invite);
  await ws.handleRefreshPong([pong(session, '/test/peer'),
    { ...pong(session), sent_at: new Date(Date.now() - 60_000).toISOString() }]);
  expect(store.put).not.toHaveBeenCalled();
  expect(invite.canPublish()).toBe(true);
});

test('opening a persisted document with a dependency hole requests recovery once', async () => {
  const author = new Y.Doc();
  const updates: Uint8Array[] = [];
  author.on('updateV2', (update) => updates.push(update));
  for (const ch of ['A', 'B', 'C']) author.getText('text').insert(author.getText('text').length, ch);
  const db = new IDBProjDb(`document-${crypto.randomUUID()}`);
  await db.updatePutAll([0, 2].map((i) => ({ uuid: 'doc', utime: i, update: updates[i] })));
  const gap = vi.fn();
  const provider = new (SvsProvider as any)(db, { on_sync_gap: gap }, {
    subscribe: async () => {}, start: async () => {}, stop: async () => {},
  });
  cleanup.push(async () => { await provider.destroy(); author.destroy(); });
  await provider.start();
  expect(gap).not.toHaveBeenCalled();
  const doc = await provider.getDoc('doc');
  expect(doc.getText('text').toString()).toBe('A');
  expect(doc.store.pendingStructs).not.toBeNull();
  expect(gap).toHaveBeenCalledWith({ reason: 'missing_dependency' });
  await provider.getDoc('doc');
  expect(gap).toHaveBeenCalledTimes(1);
});

test('SOS retries do not republish a successfully restored checkpoint', async () => {
  await metadataStore();
  const ws = workspace({ name: '/test/workspace' }, {
    canPublish: () => true, hasMlsGroup: () => true, recoverMissingSession: async () => false,
  });
  const publish = vi.spyOn(ws, 'republishEncryptedState').mockResolvedValue(undefined);
  vi.spyOn(ws, 'sosRequest').mockRejectedValue(new Error('no responder'));
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  await ws.onSessionRestored();
  await ws.recoverSync();
  await ws.recoverSync();
  expect(publish).toHaveBeenCalledTimes(1);
});

test('a failed checkpoint publication remains durable and retries after restore', async () => {
  const store = await metadataStore();
  const invite = { canPublish: () => true, hasMlsGroup: () => true, recoverMissingSession: async () => false };
  const ws = workspace({ name: '/test/workspace' }, invite);
  vi.spyOn(ws, 'republishEncryptedState').mockRejectedValue(new Error('publish failed'));
  await expect(ws.onSessionRestored()).rejects.toThrow('publish failed');
  const restored = await store.load();
  expect(restored.syncRepublishPending).toBe(true);
  const reopened = workspace(restored, invite);
  const publish = vi.spyOn(reopened, 'republishEncryptedState').mockResolvedValue(undefined);
  vi.spyOn(reopened, 'sosRequest').mockResolvedValue({});
  await reopened.recoverSync();
  await reopened.recoverSync();
  expect(publish).toHaveBeenCalledTimes(1);
  expect((await store.load()).syncRepublishPending).toBe(false);
});

test('concurrent publication requests share the same in-flight checkpoint', async () => {
  await metadataStore();
  const ws = workspace({ name: '/test/workspace', syncRepublishPending: true }, { canPublish: () => true });
  let finish!: () => void;
  const publish = vi.spyOn(ws, 'republishEncryptedState').mockImplementation(() => new Promise<void>((resolve) => { finish = resolve; }));
  const first = ws.publishPendingState();
  const second = ws.publishPendingState();
  expect(publish).toHaveBeenCalledTimes(1);
  finish();
  await Promise.all([first, second]);
});

test('project recovery closes each temporary provider before opening the next, including on failure', async () => {
  const root = new Y.Doc();
  cleanup.push(() => root.destroy());
  for (const uuid of ['broken', 'working', 'last']) root.getMap('list').set(uuid, { uuid, name: uuid });
  const manager = new (WorkspaceProjManager as any)({}, root);
  let active = 0;
  const order: string[] = [];
  vi.spyOn(WorkspaceProj, 'create').mockImplementation(async (uuid) => {
    active++;
    expect(active).toBe(1);
    order.push(uuid);
    await Promise.resolve();
    return {
      republishEncryptedState: async () => { if (uuid === 'broken') throw new Error('broken project'); },
      destroy: async () => { active--; },
    } as any;
  });
  await expect(manager.republishEncryptedState()).rejects.toThrow('broken project');
  expect(order).toEqual(['broken', 'working', 'last']);
  expect(active).toBe(0);
});

test('closing before a bundle is sent requests publication after reopening', async () => {
  await metadataStore();
  const name = `close-${crypto.randomUUID()}`;
  const publish = vi.fn(async () => {});
  const svs = { subscribe: async () => {}, start: async () => {}, stop: async () => {}, pub_yjs_delta: publish };
  const first = new (SvsProvider as any)(new IDBProjDb(name), { can_publish: () => true }, svs);
  await first.start();
  const doc = await first.getDoc('doc');
  doc.getText('text').insert(0, 'unsent');
  await first.destroy();
  expect(publish).not.toHaveBeenCalled();
  const ws = workspace({ name: '/test/workspace' }, {
    canPublish: () => true, hasMlsGroup: () => true, recoverMissingSession: async () => false,
  });
  const reopened = new (SvsProvider as any)(new IDBProjDb(name), {
    can_publish: () => true, on_sync_gap: (gap: unknown) => ws.scheduleSyncRecovery(gap),
  }, svs);
  cleanup.push(() => reopened.destroy());
  vi.spyOn(ws, 'republishEncryptedState').mockImplementation(() => reopened.republishEncryptedState());
  vi.spyOn(ws, 'sosRequest').mockResolvedValue({});
  await reopened.start();
  expect((await reopened.getDoc('doc')).getText('text').toString()).toBe('unsent');
  expect(ws.metadata.syncRepublishPending).toBe(true);
  await ws.recoverSync();
  expect(publish).toHaveBeenCalledTimes(1);
  expect((await reopened.stateGet('unpublished'))?.length).toBe(0);
});

test('checkpoint publication stops when MLS recovery closes the publishing gate', async () => {
  const db = new IDBProjDb(`gate-${crypto.randomUUID()}`);
  const doc = new Y.Doc();
  doc.getText('text').insert(0, 'data');
  await db.updatePutAll(['a', 'b'].map(uuid => ({ uuid, utime: 0, update: Y.encodeStateAsUpdateV2(doc) })));
  let allowed = true;
  const publish = vi.fn(async () => { allowed = false; });
  const provider = new (SvsProvider as any)(db, { can_publish: () => allowed }, { pub_yjs_delta: publish });
  cleanup.push(async () => { await provider.destroy(); doc.destroy(); });
  await expect(provider.republishEncryptedState()).rejects.toThrow('Waiting for current workspace encryption state');
  expect(publish).toHaveBeenCalledTimes(1);
});

test('teardown waits for a timer-fired publication and its durable retry marker', async () => {
  const name = `timer-${crypto.randomUUID()}`;
  const db = new IDBProjDb(name);
  const put = db.statePut.bind(db);
  let release!: () => void;
  let markerStarted = false;
  const barrier = new Promise<void>(resolve => { release = resolve; });
  vi.spyOn(db, 'statePut').mockImplementation(async (key, value) => {
    if (key === 'unpublished') { markerStarted = true; await barrier; }
    return put(key, value);
  });
  const provider = new (SvsProvider as any)(db, { can_publish: () => true }, {
    subscribe: async () => {}, start: async () => {}, stop: async () => {}, pub_yjs_delta: async () => {},
  });
  await provider.start();
  (await provider.getDoc('doc')).getText('text').insert(0, 'pending');
  vi.advanceTimersByTime(400);
  let closed = false;
  const closing = provider.destroy().then(() => { closed = true; });
  for (let i = 0; i < 30 && !markerStarted; i++) await new Promise<void>(resolve => setImmediate(resolve));
  expect(markerStarted).toBe(true);
  expect(closed).toBe(false);
  release();
  await closing;
  const reopened = new IDBProjDb(name);
  cleanup.push(() => reopened.close());
  expect((await reopened.stateGet('unpublished'))?.[0]).toBe(1);
});

test.each(['MLS snapshot', 'completed metadata'])('%s failure keeps the MLS publishing gate closed until durable retry', async (failure) => {
  const store = await metadataStore();
  const meta: any = { name: '/test/owner/workspace', deviceId: 'device', syncRecoveryPending: true };
  const { invite, session, member, stale, next } = await staleInvite(meta);
  meta.mlsRecoverySessionId = session;
  await store.put(meta.name, meta);
  const db = new IDBProjDb(`mls-failure-${crypto.randomUUID()}`);
  cleanup.push(() => db.close());
  await db.statePut('mls/storage/v1', member.exportStorageSnapshot());
  await db.statePut('mls/group-id/v1', stale.groupIdBytes());
  invite.mlsClient = member;
  invite.provider = { statePut: db.statePut.bind(db), stateGet: db.stateGet.bind(db), enqueueMlsDispatch: (run: () => Promise<void>) => run() };
  invite.api = { name: '/test/member', set_encrypt_key: async () => {} };
  const writeMetadata = store.put.getMockImplementation()!;
  const writeState = db.statePut.bind(db);
  if (failure === 'MLS snapshot') {
    invite.provider.statePut = async (key: string, value: Uint8Array) => {
      if (key === 'mls/storage/v1') throw new Error('injected failure');
      return writeState(key, value);
    };
  } else {
    store.put.mockImplementation(async (name, value: any) => {
      if (!value.mlsRecoverySessionId) throw new Error('injected failure');
      return writeMetadata(name, value);
    });
  }
  await expect(invite.applyMlsCommit(next.commit, session)).rejects.toThrow('injected failure');
  expect(invite.canPublish()).toBe(false);
  const restored = await store.load();
  expect(restored.mlsRecoverySessionId).toBe(session);
  store.put.mockImplementation(writeMetadata);
  const restoredClient = await OpenMlsLiteClient.create(new Uint8Array([2]), '/test/member/device');
  restoredClient.importStorageSnapshot((await db.stateGet('mls/storage/v1'))!);
  const restoredGroup = restoredClient.loadGroup((await db.stateGet('mls/group-id/v1'))!);
  const doc = new Y.Doc();
  const restoredInvite = new (WorkspaceInviteManager as any)(invite.api, restored, db, doc);
  restoredInvite.mlsClient = restoredClient;
  restoredInvite.mlsGroup = restoredGroup;
  cleanup.push(() => { doc.destroy(); restoredGroup.free(); restoredClient.free(); });
  await restoredInvite.resumeRestoredMlsState();
  expect(restoredGroup.epoch()).toBe(failure === 'MLS snapshot' ? 1n : 2n);
  expect(restoredInvite.canPublish()).toBe(failure !== 'MLS snapshot');
  invite.provider.statePut = writeState;
  await invite.recoverMissingSession();
  expect(invite.canPublish()).toBe(true);
  expect((await store.load()).mlsRecoverySessionId).toBeUndefined();
});

test('a newer unsent update cannot be cleared by an older checkpoint', async () => {
  await metadataStore();
  const ws = workspace({ name: '/test/workspace', syncRepublishPending: true }, {
    canPublish: () => true, hasMlsGroup: () => true,
  });
  let finish!: () => void;
  vi.spyOn(ws, 'republishEncryptedState').mockImplementation(() => new Promise<void>(resolve => { finish = resolve; }));
  const publishing = ws.publishPendingState();
  await ws.scheduleSyncRecovery({ reason: 'unpublished' });
  finish();
  await publishing;
  expect(ws.metadata.syncRepublishPending).toBe(true);
});

test('the local retry marker is durable before a network send can complete', async () => {
  const name = `send-intent-${crypto.randomUUID()}`;
  let release!: () => void;
  const barrier = new Promise<void>(resolve => { release = resolve; });
  const publish = vi.fn(() => barrier);
  const gap = vi.fn();
  const provider = new (SvsProvider as any)(new IDBProjDb(name), {
    can_publish: () => true, on_sync_gap: gap,
  }, { subscribe: async () => {}, start: async () => {}, stop: async () => {}, pub_yjs_delta: publish });
  await provider.start();
  (await provider.getDoc('doc')).getText('text').insert(0, 'durable');
  vi.advanceTimersByTime(400);
  for (let i = 0; i < 30 && !publish.mock.calls.length; i++) await new Promise<void>(resolve => setImmediate(resolve));
  const persisted = new IDBProjDb(name);
  expect((await persisted.stateGet('unpublished'))?.[0]).toBe(1);
  expect((await persisted.updateGetAll('doc')).length).toBe(1);
  expect(publish).toHaveBeenCalledTimes(1);
  expect(gap).not.toHaveBeenCalled();
  release();
  await provider.destroy();
  await persisted.close();
});

test.each(['gap', 'restored session'])('a transient metadata failure does not cancel %s recovery', async (trigger) => {
  const store = await metadataStore();
  store.put.mockRejectedValueOnce(new Error('metadata unavailable'));
  const ws = workspace({ name: '/test/workspace' }, {
    canPublish: () => true, hasMlsGroup: () => true, recoverMissingSession: async () => false,
  });
  const recover = vi.spyOn(ws, 'recoverSync');
  const publish = vi.spyOn(ws, 'republishEncryptedState').mockResolvedValue(undefined);
  vi.spyOn(ws, 'sosRequest').mockResolvedValue({});
  const scheduling = trigger === 'gap' ? ws.scheduleSyncRecovery({ reason: 'unavailable' }) : ws.onSessionRestored();
  await expect(scheduling).rejects.toThrow('metadata unavailable');
  await vi.advanceTimersByTimeAsync(4999);
  expect(recover).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(1);
  await ws.syncRecoveryTask;
  expect(recover).toHaveBeenCalledTimes(1);
  expect(publish).toHaveBeenCalledTimes(trigger === 'gap' ? 0 : 1);
  expect((await store.load()).syncRecoveryPending).toBe(false);
});

test('failed recovery retries after 30 seconds and stops after success', async () => {
  await metadataStore();
  const ws = workspace({ name: '/test/workspace' }, {
    canPublish: () => true, hasMlsGroup: () => true, recoverMissingSession: async () => false,
  });
  const sos = vi.spyOn(ws, 'sosRequest').mockRejectedValueOnce(new Error('offline')).mockResolvedValue({});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  await ws.scheduleSyncRecovery({ reason: 'unavailable' });
  await vi.advanceTimersByTimeAsync(5000);
  await ws.syncRecoveryTask;
  expect(sos).toHaveBeenCalledTimes(1);
  await vi.advanceTimersByTimeAsync(29999);
  expect(sos).toHaveBeenCalledTimes(1);
  await vi.advanceTimersByTimeAsync(1);
  await ws.syncRecoveryTask;
  expect(sos).toHaveBeenCalledTimes(2);
  expect(vi.getTimerCount()).toBe(0);
});

function closableWorkspace() {
  const close = vi.fn(async () => {});
  return new (Workspace as any)({ name: '/test/workspace' }, { stop: close }, { destroy: close },
    { destroy: close }, { destroy: close }, { hasMlsGroup: () => true, destroy: close });
}

test('closing a workspace cancels its scheduled recovery', async () => {
  await metadataStore();
  const ws = closableWorkspace();
  const recover = vi.spyOn(ws, 'recoverSync');
  await ws.scheduleSyncRecovery({ reason: 'unavailable' });
  await ws.destroy();
  await vi.advanceTimersByTimeAsync(60000);
  expect(recover).not.toHaveBeenCalled();
  expect(vi.getTimerCount()).toBe(0);
});

test('a delayed metadata failure cannot schedule recovery after close', async () => {
  const store = await metadataStore();
  let reject!: (err: Error) => void;
  store.put.mockImplementationOnce(() => new Promise((_resolve, fail) => { reject = fail; }));
  const ws = closableWorkspace();
  const scheduling = expect(ws.scheduleSyncRecovery({ reason: 'unavailable' })).rejects.toThrow('metadata unavailable');
  await ws.destroy();
  reject(new Error('metadata unavailable'));
  await scheduling;
  expect(vi.getTimerCount()).toBe(0);
});

test('switching away from a document flushes edits before reopening it', async () => {
  const db = new IDBProjDb(`switch-${crypto.randomUUID()}`);
  const provider = new (SvsProvider as any)(db, { can_publish: () => true }, {
    subscribe: async () => {}, start: async () => {}, stop: async () => {}, pub_yjs_delta: async () => {},
  });
  cleanup.push(() => provider.destroy());
  await provider.start();
  const doc = await provider.getDoc('file');
  doc.getText('text').insert(0, 'last edit');
  doc.destroy();
  const reopened = await provider.getDoc('file');
  expect(reopened.getText('text').toString()).toBe('last edit');
});

test('project teardown preserves pending file-list metadata', async () => {
  const name = `project-close-${crypto.randomUUID()}`;
  const db = new IDBProjDb(name);
  const provider = new (SvsProvider as any)(db, { can_publish: () => true }, {
    subscribe: async () => {}, start: async () => {}, stop: async () => {}, pub_yjs_delta: async () => {},
  });
  await provider.start();
  const root = await provider.getDoc('root');
  const project = new (WorkspaceProj as any)('id', 'project', root, provider, { group: '/test/workspace' });
  root.getMap('file_list').set('file', { uuid: 'file', path: 'test.txt' });
  await project.destroy();
  const reopened = new IDBProjDb(name);
  const restored = new Y.Doc();
  for (const update of await reopened.updateGetAll('root')) Y.applyUpdateV2(restored, update.update);
  expect(restored.getMap('file_list').get('file')).toEqual({ uuid: 'file', path: 'test.txt' });
  await reopened.close();
  restored.destroy();
});

test('failed workspace startup cancels recovery before stopping the client', async () => {
  await metadataStore();
  const ndn = (await import('@/services/ndn')).default as any;
  const { Toast } = await import('@/utils/toast');
  vi.mocked(Toast.loading).mockReturnValue({ success: async () => {}, error: async () => {} } as any);
  const api: any = { name: '/test/member', group: '/test/workspace', start: async () => {},
    stop: vi.fn(async () => {}), set_encrypt_keys: async () => {}, set_on_refresh_req: async () => {} };
  ndn.api = { connect_testbed: async () => {}, get_workspace: async () => api,
    is_workspace_owner: async () => false, wait_user_key: async () => {} };
  const unsubscribe = vi.fn();
  const provider: any = {
    start: async () => { await api.on_sync_gap({ reason: 'unavailable' }); throw new Error('startup failed'); },
    destroy: vi.fn(async () => {}), onRefreshPing: () => unsubscribe, onRefreshPong: () => unsubscribe,
  };
  vi.spyOn(SvsProvider, 'createPaused').mockResolvedValue(provider);
  vi.spyOn(WorkspaceChat, 'create').mockResolvedValue({ destroy: async () => {} } as any);
  vi.spyOn(WorkspaceProjManager, 'create').mockResolvedValue({ destroy: async () => {} } as any);
  vi.spyOn(WorkspaceInviteManager, 'create').mockResolvedValue({
    canPublish: () => true, hasMlsGroup: () => true, setOnOwnerSessionAdvanced: () => {},
    setOnSessionRestored: () => {}, destroy: async () => {},
  } as any);
  const recover = vi.spyOn(Workspace.prototype as any, 'recoverSync');
  await expect((Workspace as any).create({ name: api.group, deviceId: 'device', isMasterDevice: false,
    owner: false, psk: '01'.repeat(32), dsk: '02'.repeat(32) })).rejects.toThrow('startup failed');
  expect(provider.destroy).toHaveBeenCalledTimes(1);
  expect(api.stop).toHaveBeenCalledTimes(1);
  expect(unsubscribe).toHaveBeenCalledTimes(2);
  expect(api.on_sync_gap).toBeUndefined();
  await vi.advanceTimersByTimeAsync(60000);
  expect(recover).not.toHaveBeenCalled();
  expect(vi.getTimerCount()).toBe(0);
});

test('immediate reopen waits for a send that already left the bundler', async () => {
  const db = new IDBProjDb(`reopen-inflight-${crypto.randomUUID()}`);
  const put = db.statePut.bind(db);
  let release!: () => void;
  let saving = false;
  const barrier = new Promise<void>(resolve => { release = resolve; });
  vi.spyOn(db, 'statePut').mockImplementation(async (key, value) => {
    if (key === 'unpublished') { saving = true; await barrier; }
    return put(key, value);
  });
  const provider = new (SvsProvider as any)(db, { can_publish: () => true }, {
    subscribe: async () => {}, start: async () => {}, stop: async () => {}, pub_yjs_delta: async () => {},
  });
  cleanup.push(() => provider.destroy());
  await provider.start();
  const doc = await provider.getDoc('file');
  doc.getText('text').insert(0, 'in flight');
  vi.advanceTimersByTime(400);
  expect(saving).toBe(true);
  doc.destroy();
  let opened = false;
  const opening = provider.getDoc('file').then((value: Y.Doc) => { opened = true; return value; });
  for (let i = 0; i < 3; i++) await new Promise<void>(resolve => setImmediate(resolve));
  expect(opened).toBe(false);
  release();
  expect((await opening).getText('text').toString()).toBe('in flight');
  await provider.destroy();
  await expect(provider.getDoc('file')).rejects.toThrow('SVS provider is closed');
});

test('teardown drains edits queued while the first bundle is flushing', async () => {
  const name = `closing-edit-${crypto.randomUUID()}`;
  const provider = new (SvsProvider as any)(new IDBProjDb(name), { can_publish: () => true }, {
    subscribe: async () => {}, start: async () => {}, stop: async () => {}, pub_yjs_delta: async () => {},
  });
  await provider.start();
  const doc = await provider.getDoc('file');
  doc.getText('text').insert(0, 'initial');
  const bundler = provider.bundlers.get('file');
  const issue = bundler.issue.bind(bundler);
  vi.spyOn(bundler, 'issue').mockImplementationOnce(async () => {
    await issue();
    doc.getText('text').insert(0, 'late-');
  });
  await provider.destroy();
  const reopened = new IDBProjDb(name);
  const restored = new Y.Doc();
  for (const update of await reopened.updateGetAll('file')) Y.applyUpdateV2(restored, update.update);
  expect(restored.getText('text').toString()).toBe('late-initial');
  restored.destroy();
  await reopened.close();
});

test('a failed local flush still closes every workspace layer and clears the active instance', async () => {
  const db = new IDBProjDb(`failed-close-${crypto.randomUUID()}`);
  vi.spyOn(db, 'statePut').mockRejectedValueOnce(new Error('local storage failed'));
  const provider = new (SvsProvider as any)(db, { can_publish: () => true }, {
    subscribe: async () => {}, start: async () => {}, stop: async () => {}, pub_yjs_delta: async () => {},
  });
  await provider.start();
  (await provider.getDoc('file')).getText('text').insert(0, 'pending');
  const api = { stop: vi.fn(async () => {}) };
  const chat = { destroy: vi.fn(async () => {}) };
  const proj = { destroy: vi.fn(async () => {}) };
  const invite = { destroy: vi.fn(async () => {}) };
  const ws = new (Workspace as any)({}, api, provider, chat, proj, invite);
  globalThis.ActiveWorkspace = ws;
  await expect(ws.destroy()).rejects.toThrow('local storage failed');
  expect(chat.destroy).toHaveBeenCalledTimes(1);
  expect(proj.destroy).toHaveBeenCalledTimes(1);
  expect(invite.destroy).toHaveBeenCalledTimes(1);
  expect(api.stop).toHaveBeenCalledTimes(1);
  expect(globalThis.ActiveWorkspace).toBeNull();
});

test('recovery tries another helper when the first does not return a key', async () => {
  vi.useRealTimers();
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
  let available = false;
  const requestTransportKey = vi.fn(async (helper: string) => {
    if (helper === 'second') available = true;
    return true;
  });
  const ws = workspace({}, { needsSessionRecovery: () => true, canPublish: () => available, requestTransportKey });
  ws.sendRefreshPing = vi.fn(async () => 'request');
  ws.getRefreshResponders = vi.fn(() => ['first', 'second'].map(responder => ({ responder, session_id: 'session', publisher: 'peer' })));
  ws.requestRefresh = vi.fn(async () => 'ok');
  const recovery = ws.sosRequest(6_000, 100);
  await vi.advanceTimersByTimeAsync(2_100);
  expect((await recovery).responder).toBe('second');
  expect(requestTransportKey.mock.calls.map(([helper]) => helper)).toEqual(['first', 'second']);
  expect(ws.requestRefresh).toHaveBeenCalledOnce();
  expect(ws.requestRefresh).toHaveBeenCalledWith('request', 'second');
});

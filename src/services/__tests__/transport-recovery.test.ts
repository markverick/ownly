import 'fake-indexeddb/auto';
import { readFileSync } from 'node:fs';
import { beforeAll, afterEach, expect, test, vi } from 'vitest';
import * as Y from 'yjs';
import { OpenMlsLiteClient } from '../openmls-lite';
import { WorkspaceInviteManager } from '../workspace-invite';
import { IDBProjDb } from '../database/proj_db_browser';
import initMls from '@/wasm/openmls_lite.js';
import { answerTransportRequest, createTransportRequest, encodeTransportRequest, decodeTransportRequest, openTransportResponse } from '../transport-recovery';

vi.mock('@/services/ndn', () => ({ default: {} }));
vi.mock('@/utils/toast', () => ({ Toast: { loading: vi.fn() } }));
vi.mock('@/services/opfs', () => ({}));
const cleanup: (() => unknown)[] = [];
beforeAll(async () => { await initMls({ module_or_path: readFileSync(new URL('../../wasm/openmls_lite_bg.wasm', import.meta.url)) }); });
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); vi.restoreAllMocks(); });
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const session = (g: any) => `${hex(g.groupIdBytes())}:${g.epoch()}`;

async function members() {
  const identities = ['owner', 'stale', 'helper', 'other'].map(name => `/test/${name}/${crypto.randomUUID()}`);
  const clients = await Promise.all(identities.map((identity, i) => OpenMlsLiteClient.create(new Uint8Array([i + 1]), identity)));
  const owner = clients[0].createGroup();
  const first = owner.addMembers([clients[1].keyPackage(), clients[2].keyPackage()]); owner.mergePendingCommit();
  const stale = clients[1].joinFromWelcome(first.welcome);
  const helper = clients[2].joinFromWelcome(first.welcome);
  const next = owner.addMembers([clients[3].keyPackage()]); owner.mergePendingCommit(); helper.applyCommit(next.commit);
  const other = clients[3].joinFromWelcome(next.welcome);
  cleanup.push(() => { for (const g of [owner, stale, helper, other]) g.free(); for (const c of clients) c.free(); });
  return { identities, clients, owner, stale, helper, other, next };
}

test('a surviving member recovers the current key without advancing any MLS group', async () => {
  const { identities, stale, helper } = await members();
  const before = [session(stale), session(helper)];
  const pending = await createTransportRequest(stale, session(helper), identities[1], identities[2]);
  const response = await answerTransportRequest(helper, decodeTransportRequest(encodeTransportRequest(pending)));
  expect((await openTransportResponse(pending, response, stale)).key).toEqual(helper.exportWorkspaceSecret());
  expect([session(stale), session(helper)]).toEqual(before);
});

test('the helper denies a removed device even if another device in its account remains', async () => {
  const { identities, clients, stale, helper, owner } = await members();
  const alternate = await OpenMlsLiteClient.create(new Uint8Array([5]), `/test/stale/${crypto.randomUUID()}`);
  cleanup.push(() => alternate.free());
  const add = owner.addMembers([alternate.keyPackage()]); owner.mergePendingCommit(); helper.applyCommit(add.commit);
  const remove = owner.removeMembers(owner.memberIndexesByIdentity(new TextEncoder().encode(identities[1]))); owner.mergePendingCommit(); helper.applyCommit(remove.commit);
  expect(clients).toHaveLength(4);
  const request = await createTransportRequest(stale, session(helper), identities[1], identities[2]);
  await expect(answerTransportRequest(helper, request.request)).rejects.toThrow('not a current MLS device');
});

test('response authentication binds the exact helper, session and fresh request', async () => {
  const { identities, stale, helper, other } = await members();
  const pending = await createTransportRequest(stale, session(helper), identities[1], identities[2]);
  await expect(answerTransportRequest(other, pending.request)).rejects.toThrow('Wrong recovery helper');
  const response = await answerTransportRequest(helper, pending.request);
  const forged = JSON.parse(new TextDecoder().decode(response)); forged.iv = '00'.repeat(12);
  await expect(openTransportResponse(pending, new TextEncoder().encode(JSON.stringify(forged)), stale)).rejects.toThrow('proof');
  await expect(openTransportResponse({ ...pending, request: { ...pending.request, id: crypto.randomUUID() } }, response, stale)).rejects.toThrow('mismatch');
  vi.spyOn(Date, 'now').mockReturnValue(pending.request.expires + 1);
  await expect(openTransportResponse(pending, response, stale)).rejects.toThrow('mismatch');
});

test('membership advancement while wrapping cannot expose the newer epoch key', async () => {
  const { identities, stale, helper, owner } = await members();
  const pending = await createTransportRequest(stale, session(helper), identities[1], identities[2]);
  const authorizedKey = helper.exportWorkspaceSecret();
  const wrapping = answerTransportRequest(helper, pending.request);
  const commit = owner.removeMembers(owner.memberIndexesByIdentity(new TextEncoder().encode(identities[1]))); owner.mergePendingCommit(); helper.applyCommit(commit.commit);
  const recovered = await openTransportResponse(pending, await wrapping, stale);
  expect(recovered.key).toEqual(authorizedKey);
  expect(recovered.key).not.toEqual(helper.exportWorkspaceSecret());
});

test('manager persists recovered transport state and retains it across native restoration', async () => {
  const { identities, clients, stale, helper, next } = await members();
  const db = new IDBProjDb(`transport-${crypto.randomUUID()}`); cleanup.push(() => db.close());
  globalThis._o = { stats: { put: async (_name: string, meta: any) => db.statePut('meta', new TextEncoder().encode(JSON.stringify(meta))) } } as any;
  const meta: any = { name: '/test/owner/workspace', deviceId: identities[1].split('/').at(-1), mlsKeys: [] };
  const blobs = new Map<string, Uint8Array>();
  let request: any;
  const api = { name: '/test/stale', group: '/test/owner/workspace', set_encrypt_key: vi.fn(async () => {}) };
  const provider = {
    enqueueMlsDispatch: async (fn: any) => fn(),
    publishBlob: async (name: string, data: Uint8Array) => { blobs.set(name, data); return name; },
    consumeBlob: async (name: string) => ({ data: blobs.get(name) }),
    statePut: async (key: string, value: Uint8Array) => db.statePut(key, value),
    svs: { pub_transport_key_request: async (invitee: string, blob_name: string, session_id: string) => { request = { invitee, blob_name, session_id }; } },
  };
  const doc = new Y.Doc(); cleanup.push(() => doc.destroy());
  const mgr = new (WorkspaceInviteManager as any)(api, meta, provider, doc); mgr.mlsGroup = stale; mgr.mlsClient = clients[1];
  const restored = vi.fn(async () => {}); mgr.setOnSessionRestored(restored);
  expect(await mgr.requestTransportKey(identities[2], session(helper), '/test/helper')).toBe(true);
  const response = await answerTransportRequest(helper, decodeTransportRequest(blobs.get(request.blob_name)!)); blobs.set('response', response);
  await mgr.onTransportKeyResponses([{ invitee: identities[1], blob_name: 'response', session_id: session(helper), publisher: '/test/helper' }]);
  expect(mgr.canPublish()).toBe(true); expect(mgr.canAssistRecovery()).toBe(true); expect(restored).toHaveBeenCalledOnce();
  const persisted = JSON.parse(new TextDecoder().decode((await db.stateGet('meta'))!));
  expect(persisted.mlsTransportSessionId).toBe(session(helper));
  const restarted = new (WorkspaceInviteManager as any)(api, persisted, provider, doc); restarted.mlsGroup = stale; restarted.mlsClient = clients[1];
  await restarted.rotateWorkspaceMlsKey();
  expect(api.set_encrypt_key).toHaveBeenLastCalledWith(session(helper), helper.exportWorkspaceSecret());
  expect(session(stale)).not.toBe(session(helper));
  stale.applyCommit(next.commit); await restarted.rotateWorkspaceMlsKey();
  expect(restarted.canAssistRecovery()).toBe(true); expect(persisted.mlsTransportSessionId).toBeUndefined();
});

test('concurrent recoveries through different helpers do not create competing epochs', async () => {
  const identities = Array.from({ length: 6 }, (_, i) => `/test/member${i}/${crypto.randomUUID()}`);
  const clients = await Promise.all(identities.map((id, i) => OpenMlsLiteClient.create(new Uint8Array([i]), id)));
  const owner = clients[0].createGroup();
  const initial = owner.addMembers(clients.slice(1, 5).map(c => c.keyPackage())); owner.mergePendingCommit();
  const peers = clients.slice(1, 5).map(c => c.joinFromWelcome(initial.welcome));
  cleanup.push(() => { owner.free(); for (const p of peers) p.free(); for (const c of clients) c.free(); });
  const next = owner.addMembers([clients[5].keyPackage()]); owner.mergePendingCommit();
  peers[2].applyCommit(next.commit); peers[3].applyCommit(next.commit);
  const before = peers.map(session);
  const recovered = await Promise.all([0, 1].map(async i => {
    const request = await createTransportRequest(peers[i], session(peers[i + 2]), identities[i + 1], identities[i + 3]);
    return openTransportResponse(request, await answerTransportRequest(peers[i + 2], request.request), peers[i]);
  }));
  expect(recovered[0]).toEqual(recovered[1]);
  expect(recovered[0].key).toEqual(owner.exportWorkspaceSecret());
  expect(peers.map(session)).toEqual(before);
});

test('a delayed recovery response cannot roll back a native MLS session that caught up', async () => {
 const transport=await import('../transport-recovery');
 const ids=Array.from({length:4},()=>crypto.randomUUID());
 const [owner,member,helper,other]=await Promise.all(['owner','member','helper','other'].map((n,i)=>OpenMlsLiteClient.create(new Uint8Array([i+1]),`/test/${n}/${ids[i]}`)));
 const root=owner.createGroup();const first=root.addMembers([member.keyPackage(),helper.keyPackage()]);root.mergePendingCommit();
 const native=member.joinFromWelcome(first.welcome),helperGroup=helper.joinFromWelcome(first.welcome);
 const epoch2=root.addMembers([other.keyPackage()]);root.mergePendingCommit();helperGroup.applyCommit(epoch2.commit);
 const session=(g:any)=>Buffer.from(g.groupIdBytes()).toString('hex')+':'+g.epoch();const session2=session(root);
 const db=new IDBProjDb('audit-response-rollback-'+crypto.randomUUID());cleanup.push(()=>db.close());
 globalThis._o={stats:{put:async(_name:string,value:any)=>db.statePut('meta',new TextEncoder().encode(JSON.stringify(value)))}} as any;
 const blobs=new Map<string,Uint8Array>();let sent:any;
 const api:any={name:'/test/member',set_encrypt_key:vi.fn(async()=>{})};
 const provider:any={enqueueMlsDispatch:async(fn:any)=>fn(),statePut:db.statePut.bind(db),stateGet:db.stateGet.bind(db),publishBlob:async(n:string,b:Uint8Array)=>{blobs.set(n,b);return n},consumeBlob:async(n:string)=>({data:blobs.get(n)}),svs:{pub_transport_key_request:async(invitee:string,blob_name:string,session_id:string)=>{sent={invitee,blob_name,session_id}}}};
 const doc=new Y.Doc();const meta:any={name:'/test/owner/workspace',deviceId:ids[1],mlsKeys:[]};
 const mgr=new (WorkspaceInviteManager as any)(api,meta,provider,doc);mgr.mlsGroup=native;mgr.mlsClient=member;
 expect(await mgr.requestTransportKey(`/test/helper/${ids[2]}`,session2,'/test/helper')).toBe(true);
 const response=await transport.answerTransportRequest(helperGroup,transport.decodeTransportRequest(blobs.get(sent.blob_name)!));blobs.set('response',response);
 await mgr.applyMlsCommit(epoch2.commit,session2);
 const epoch3=root.removeMembers(root.memberIndexesByIdentity(new TextEncoder().encode(`/test/other/${ids[3]}`)));root.mergePendingCommit();helperGroup.applyCommit(epoch3.commit);
 const session3=session(root);await mgr.applyMlsCommit(epoch3.commit,session3);
 expect(mgr.currentSessionId()).toBe(session3);
 await mgr.onTransportKeyResponses([{invitee:`/test/member/${ids[1]}`,blob_name:'response',session_id:session2,publisher:'/test/helper'}]);

 expect(mgr.currentSessionId()).toBe(session3);
 expect(api.set_encrypt_key).toHaveBeenLastCalledWith(session3, root.exportWorkspaceSecret());
 doc.destroy();native.free();helperGroup.free();root.free();owner.free();member.free();helper.free();other.free();
});

test('manually initiated partial transport install must schedule recovery after restart', async () => {
 const transport=await import('../transport-recovery');
 const ids=Array.from({length:4},()=>crypto.randomUUID());
 const [owner,member,helper,other]=await Promise.all(['owner','member','helper','other'].map((n,i)=>OpenMlsLiteClient.create(new Uint8Array([i+1]),`/test/${n}/${ids[i]}`)));
 const root=owner.createGroup();const first=root.addMembers([member.keyPackage(),helper.keyPackage()]);root.mergePendingCommit();
 const native=member.joinFromWelcome(first.welcome),helperGroup=helper.joinFromWelcome(first.welcome);
 const next=root.addMembers([other.keyPackage()]);root.mergePendingCommit();helperGroup.applyCommit(next.commit);
 const session=Buffer.from(root.groupIdBytes()).toString('hex')+':'+root.epoch();
 const db=new IDBProjDb('audit-manual-partial-'+crypto.randomUUID());cleanup.push(()=>db.close());
 globalThis._o={stats:{put:async(_n:string,m:any)=>db.statePut('meta',new TextEncoder().encode(JSON.stringify(m)))}} as any;
 const blobs=new Map<string,Uint8Array>();let sent:any;
 const api:any={name:'/test/member',on_sync_gap:vi.fn(async()=>{}),set_encrypt_key:vi.fn(async()=>{})};
 const provider:any={enqueueMlsDispatch:async(fn:any)=>fn(),statePut:db.statePut.bind(db),stateGet:db.stateGet.bind(db),publishBlob:async(n:string,b:Uint8Array)=>{blobs.set(n,b);return n},consumeBlob:async(n:string)=>({data:blobs.get(n)}),svs:{pub_transport_key_request:async(i:string,b:string,s:string)=>{sent={invitee:i,blob_name:b,session_id:s}}}};
 const doc=new Y.Doc();const meta:any={name:'/test/owner/workspace',deviceId:ids[1],mlsKeys:[]};const manager=new (WorkspaceInviteManager as any)(api,meta,provider,doc);manager.mlsGroup=native;manager.mlsClient=member;
 await manager.requestTransportKey(`/test/helper/${ids[2]}`,session,'/test/helper');
 const response=await transport.answerTransportRequest(helperGroup,transport.decodeTransportRequest(blobs.get(sent.blob_name)!));blobs.set('response',response);
 api.set_encrypt_key.mockRejectedValueOnce(new Error('injected runtime install failure'));vi.spyOn(console,'warn').mockImplementation(()=>{});
 await manager.onTransportKeyResponses([{invitee:`/test/member/${ids[1]}`,blob_name:'response',session_id:session,publisher:'/test/helper'}]);
 const stored=JSON.parse(new TextDecoder().decode((await db.stateGet('meta'))!));
 const restarted=new (WorkspaceInviteManager as any)(api,stored,provider,doc);restarted.mlsGroup=native;restarted.mlsClient=member;
 await restarted.rotateWorkspaceMlsKey();
 const schedulesAtStartup=!!(stored.syncRecoveryPending||stored.syncRepublishPending);

 expect(schedulesAtStartup).toBe(true);expect(restarted.canPublish()).toBe(false);
 await restarted.recoverMissingSession();expect(restarted.canPublish()).toBe(true);
 doc.destroy();native.free();helperGroup.free();root.free();owner.free();member.free();helper.free();other.free();
});

test('a transport-only owner cannot remove devices from stale native state', async () => {
  const { identities, stale, helper } = await members();
  const doc = new Y.Doc(); cleanup.push(() => doc.destroy());
  const meta = {
    owner: true, deviceId: identities[1].split('/').at(-1), mlsTransportSessionId: session(helper),
    mlsKeys: [{ sessionId: session(helper), mlsKey: hex(helper.exportWorkspaceSecret()) }],
    mlsTransportMembers: helper.recoveryMembers().map(member => ({ identity: member.identity, signingKey: hex(member.signingKey) })),
  };
  const manager = new (WorkspaceInviteManager as any)({ name: '/test/stale' }, meta, {}, doc); manager.mlsGroup = stale;
  const epoch = stale.epoch();
  expect(manager.canAssistRecovery()).toBe(true);
  await expect(manager.removeOwnerDevice(crypto.randomUUID())).rejects.toThrow('MLS state must be current');
  await expect(manager.addOwnerRecoveryFromKeyPackage(new Uint8Array([1]))).rejects.toThrow('MLS state must be current');
  expect(stale.epoch()).toBe(epoch);
});

test('older helper cannot lower a known newer recovery target', async () => {
 const transport=await import('../transport-recovery');
 const ids=Array.from({length:4},()=>crypto.randomUUID());
 const [owner,member,helper,other]=await Promise.all(['owner','member','helper','other'].map((n,i)=>OpenMlsLiteClient.create(new Uint8Array([i+1]),`/test/${n}/${ids[i]}`)));
 const root=owner.createGroup();const first=root.addMembers([member.keyPackage(),helper.keyPackage()]);root.mergePendingCommit();
 const native=member.joinFromWelcome(first.welcome),helperGroup=helper.joinFromWelcome(first.welcome);
 const next=root.addMembers([other.keyPackage()]);root.mergePendingCommit();helperGroup.applyCommit(next.commit);
 const session=(g:any)=>Buffer.from(g.groupIdBytes()).toString('hex')+':'+g.epoch();const oldHelperSession=session(helperGroup);
 const removal=root.removeMembers(root.memberIndexesByIdentity(new TextEncoder().encode(`/test/other/${ids[3]}`)));root.mergePendingCommit();const trustedNewSession=session(root);
 const db=new IDBProjDb('audit-watermark-'+crypto.randomUUID());cleanup.push(()=>db.close());
 globalThis._o={stats:{put:async(_n:string,m:any)=>db.statePut('meta',new TextEncoder().encode(JSON.stringify(m)))}} as any;
 const blobs=new Map<string,Uint8Array>();let sent:any;
 const api:any={name:'/test/member',on_sync_gap:vi.fn(async()=>{}),set_encrypt_key:vi.fn(async()=>{})};
 const provider:any={enqueueMlsDispatch:async(fn:any)=>fn(),statePut:db.statePut.bind(db),stateGet:db.stateGet.bind(db),publishBlob:async(n:string,b:Uint8Array)=>{blobs.set(n,b);return n},consumeBlob:async(n:string)=>({data:blobs.get(n)}),svs:{pub_transport_key_request:async(i:string,b:string,s:string)=>{sent={invitee:i,blob_name:b,session_id:s}}}};
 const doc=new Y.Doc();const meta:any={name:'/test/owner/workspace',deviceId:ids[1],mlsKeys:[],mlsRecoverySessionId:trustedNewSession,syncRecoveryPending:true};const manager=new (WorkspaceInviteManager as any)(api,meta,provider,doc);manager.mlsGroup=native;manager.mlsClient=member;
 const requested=await manager.requestTransportKey(`/test/helper/${ids[2]}`,oldHelperSession,'/test/helper');
 if(requested&&sent){const response=await transport.answerTransportRequest(helperGroup,transport.decodeTransportRequest(blobs.get(sent.blob_name)!));blobs.set('response',response);await manager.onTransportKeyResponses([{invitee:`/test/member/${ids[1]}`,blob_name:'response',session_id:oldHelperSession,publisher:'/test/helper'}]);}

 expect(manager.canPublish()).toBe(false);expect(meta.mlsRecoverySessionId).toBe(trustedNewSession);
 helperGroup.applyCommit(removal.commit);
 const recover = async (target: string) => {
   expect(await manager.requestTransportKey(`/test/helper/${ids[2]}`, target, '/test/helper')).toBe(true);
   const response = await transport.answerTransportRequest(helperGroup, transport.decodeTransportRequest(blobs.get(sent.blob_name)!));
   blobs.set('response', response);
   await manager.onTransportKeyResponses([{ invitee: `/test/member/${ids[1]}`, blob_name: 'response', session_id: target, publisher: '/test/helper' }]);
 };
 await recover(trustedNewSession);
 expect(manager.canPublish()).toBe(true);
 const highHint = trustedNewSession.replace(/:[0-9]+$/, ':999');
 expect(await manager.requestTransportKey(`/test/helper/${ids[2]}`, highHint, '/test/helper')).toBe(true);
 expect(meta.mlsRecoverySessionId).toBeUndefined();
 expect(manager.canPublish()).toBe(false);
 await recover(trustedNewSession);
 expect(manager.canPublish()).toBe(true);
 expect(meta.mlsTransportRecoverySessionId).toBeUndefined();
 doc.destroy();native.free();helperGroup.free();root.free();owner.free();member.free();helper.free();other.free();
});

test('recovered peers help later devices without applying missing commits and still reject removed devices', async () => {
  const identities = ['owner', 'first', 'late', 'helper', 'extra'].map(name => `/test/${name}/${crypto.randomUUID()}`);
  const clients = await Promise.all(identities.map((id, i) => OpenMlsLiteClient.create(new Uint8Array([i]), id)));
  const owner = clients[0].createGroup();
  const initial = owner.addMembers(clients.slice(1, 4).map(client => client.keyPackage())); owner.mergePendingCommit();
  const first = clients[1].joinFromWelcome(initial.welcome), late = clients[2].joinFromWelcome(initial.welcome), helper = clients[3].joinFromWelcome(initial.welcome);
  cleanup.push(() => { for (const group of [owner, first, late, helper]) group.free(); for (const client of clients) client.free(); });
  const oldEpoch = first.epoch();
  const next = owner.addMembers([clients[4].keyPackage()]); owner.mergePendingCommit(); helper.applyCommit(next.commit);
  const firstRequest = await createTransportRequest(first, session(helper), identities[1], identities[3]);
  const recovered = await openTransportResponse(firstRequest, await answerTransportRequest(helper, firstRequest.request), first);
  const state = { session: session(helper), key: recovered.key, members: recovered.members! };
  const lateRequest = await createTransportRequest(late, state.session, identities[2], identities[1]);
  const forwarded = await openTransportResponse(lateRequest, await answerTransportRequest(first, lateRequest.request, state), late);
  expect(forwarded.key).toEqual(helper.exportWorkspaceSecret());
  expect(first.epoch()).toBe(oldEpoch); expect(late.epoch()).toBe(oldEpoch);
  const impostor = await OpenMlsLiteClient.create(new Uint8Array([9]), `/test/late/${crypto.randomUUID()}`);
  const impostorGroup = impostor.createGroup(); cleanup.push(() => { impostorGroup.free(); impostor.free(); });
  const forgedRequest = await createTransportRequest(impostorGroup, state.session, identities[2], identities[1]);
  await expect(answerTransportRequest(first, forgedRequest.request, state)).rejects.toThrow('not a current MLS device');

  const removal = owner.removeMembers(owner.memberIndexesByIdentity(new TextEncoder().encode(identities[2]))); owner.mergePendingCommit(); helper.applyCommit(removal.commit);
  const renewedRequest = await createTransportRequest(first, session(helper), identities[1], identities[3]);
  const renewed = await openTransportResponse(renewedRequest, await answerTransportRequest(helper, renewedRequest.request), first);
  const rejected = await createTransportRequest(late, session(helper), identities[2], identities[1]);
  await expect(answerTransportRequest(first, rejected.request, { session: session(helper), key: renewed.key, members: renewed.members! })).rejects.toThrow('not a current MLS device');
});

test('key-only responses from earlier recovery helpers do not authorize forwarding', async () => {
  const { identities, stale, helper } = await members();
  const pending = await createTransportRequest(stale, session(helper), identities[1], identities[2]);
  const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
  vi.spyOn(crypto.subtle, 'encrypt').mockImplementationOnce((algorithm, key) => encrypt(algorithm, key, new Uint8Array(helper.exportWorkspaceSecret())));
  const recovered = await openTransportResponse(pending, await answerTransportRequest(helper, pending.request), stale);
  expect(recovered.key).toEqual(helper.exportWorkspaceSecret());
  expect(recovered.members).toBeUndefined();
});

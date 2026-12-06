/** Ownly recovery coordinator. Requires Node.js 24 or later. */
import { createServer } from 'node:http';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import initMls from '../wasm/openmls_lite.js';
import { SqliteRecoveryStore } from './recovery-store';
import { RecoveryCoordinator, RecoveryConflict } from '../services/recovery/coordinator';
import { authorityParts, encode } from '../services/recovery/protocol';

type ServiceConfig = { authority: string; privateKey: JsonWebKey };

async function main(): Promise<void> {
  const [command, configPath, argument] = process.argv.slice(2);
  if (command === 'init' && configPath && argument) {
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ]);
    const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey));
    const url = new URL(argument);
    url.hash = encodeURIComponent(encode(publicKey));
    authorityParts(url.toString());
    const config: ServiceConfig = {
      authority: url.toString(),
      privateKey: await crypto.subtle.exportKey('jwk', keys.privateKey),
    };
    await writeFile(configPath, JSON.stringify(config), { mode: 0o600, flag: 'wx' });
    console.log(config.authority);
    return;
  }
  if (command !== 'serve' || !configPath || !argument)
    throw new Error(
      'Usage: recovery init <config.json> <https://endpoint> | recovery serve <config.json> <database.sqlite>',
    );
  const config = JSON.parse(await readFile(configPath, 'utf8')) as ServiceConfig;
  const key = await crypto.subtle.importKey(
    'jwk',
    config.privateKey,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const publicJwk = { ...config.privateKey };
  delete publicJwk.d;
  delete publicJwk.key_ops;
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    publicJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify'],
  );
  if (
    encode(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey))) !==
    encode(authorityParts(config.authority).publicKey)
  )
    throw new Error('Coordinator key does not match its pinned authority');
  await initMls();
  const store = new SqliteRecoveryStore(argument);
  const coordinator = new RecoveryCoordinator(store, config.authority, key);
  const origins = new Set((process.env.OWNLY_RECOVERY_ORIGINS ?? '').split(',').filter(Boolean));
  const maxBytes = Number(process.env.OWNLY_RECOVERY_MAX_BYTES ?? 64 * 1024 * 1024);
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1024)
    throw new Error('Invalid request size limit');
  const endpoint = new URL(config.authority).pathname.replace(/\/$/, '');
  const server = createServer(async (request, response) => {
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('Content-Type', 'application/json');
    if (request.headers.origin) {
      if (!origins.has(request.headers.origin)) {
        response.writeHead(403).end();
        return;
      }
      response.setHeader('Access-Control-Allow-Origin', request.headers.origin);
      response.setHeader('Vary', 'Origin');
      response.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
      response.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    }
    if (request.method === 'OPTIONS') {
      response.writeHead(204).end();
      return;
    }
    if (
      request.method !== 'POST' ||
      ![`${endpoint}/query`, `${endpoint}/submit`].includes(request.url ?? '')
    ) {
      response.writeHead(404).end();
      return;
    }
    try {
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of request) {
        const bytes = Buffer.from(chunk);
        size += bytes.byteLength;
        if (size > maxBytes) {
          response.writeHead(413).end();
          return;
        }
        chunks.push(bytes);
      }
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const result =
        request.url === `${endpoint}/query`
          ? await coordinator.query(body)
          : await coordinator.submit(body);
      response.end(JSON.stringify(result));
    } catch (error) {
      response.writeHead(error instanceof RecoveryConflict ? 409 : 400);
      response.end(
        JSON.stringify({
          error: error instanceof Error ? error.message : 'Invalid recovery request',
        }),
      );
    }
  });
  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  server.listen(
    Number(process.env.OWNLY_RECOVERY_PORT ?? 8081),
    process.env.OWNLY_RECOVERY_HOST ?? '127.0.0.1',
  );
  server.once('error', (error) => {
    store.close();
    console.error(error);
    process.exitCode = 1;
  });
  let stopping = false;
  const stop = () => {
    if (stopping) return;
    stopping = true;
    server.close(() => {
      store.close();
    });
  };
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
}
if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  void main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
}

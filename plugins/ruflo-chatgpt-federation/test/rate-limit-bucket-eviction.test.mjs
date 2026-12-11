/**
 * Spec for the limiter's bucket map.
 *
 * Filling the map past ten thousand keys must not wipe a peer that already
 * exhausted its minute. Evicting the oldest keys keeps that peer limited;
 * deleting the whole map does not. Header-only aborts are enough to create
 * keys: the limiter records the peer before it reads the body.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateSecretKey } from 'nostr-tools/pure';
import { createPublisherService } from '../src/server.mjs';

const PER_MINUTE = 60;
const MAP_LIMIT = 10000;

function signingKeyPath() {
  const dir = mkdtempSync(join(tmpdir(), 'cgf-evict-'));
  const keyPath = join(dir, 'signing-key');
  writeFileSync(keyPath, Buffer.from(generateSecretKey()).toString('hex'), { mode: 0o600 });
  return keyPath;
}

function loopback(n) {
  return `127.${(n >> 16) & 0xff}.${(n >> 8) & 0xff}.${n & 0xff}`;
}

function abortMcp(port, localAddress) {
  return new Promise((resolve) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      localAddress,
      method: 'POST',
      path: '/mcp',
      headers: { 'content-type': 'application/json', 'content-length': 32 },
    });
    req.on('error', () => resolve());
    req.on('response', (res) => { res.resume(); });
    req.flushHeaders();
    setImmediate(() => setImmediate(() => { req.destroy(); resolve(); }));
  });
}

function postIdentity(port, localAddress) {
  const body = JSON.stringify({
    jsonrpc: '2.0', id: 1, method: 'tools/call',
    params: { name: 'federation_identity', arguments: {} },
  });
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      localAddress,
      method: 'POST',
      path: '/mcp',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'content-length': Buffer.byteLength(body),
      },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

async function stayInThisMinute(budgetMs) {
  const remain = 60000 - (Date.now() % 60000);
  if (remain < budgetMs) await new Promise((r) => setTimeout(r, remain + 30));
}

test('growing the limiter map past ten thousand keys does not reset a peer that is already over its cap', { timeout: 120_000 }, async () => {
  delete process.env.CGF_OAUTH_REQUIRED;
  delete process.env.CGF_EXPECTED_PUBKEY;
  delete process.env.CGF_CALLER_TOKEN;
  await stayInThisMinute(20_000);
  const svc = createPublisherService({ relay: 'ws://127.0.0.1:9', keyPath: signingKeyPath() });
  const port = await svc.listen(0);
  const log = console.log;
  console.log = () => {};
  const victim = '127.42.1.1';
  try {
    // Older than the victim, so dropping the oldest insertion leaves the victim in place.
    for (let n = 1; n <= 9900; n += 1) await abortMcp(port, loopback(n));

    const burned = [];
    for (let n = 0; n < PER_MINUTE + 1; n += 1) burned.push(await postIdentity(port, victim));
    assert.equal(burned[PER_MINUTE].status, 429);
    assert.match(burned[PER_MINUTE].body, /rate limited/);

    // Crosses the ten-thousand-key clear. One hundred newer keys are not enough
    // to evict a victim that has thousands of older neighbours.
    for (let n = 9901; n <= 10100; n += 1) await abortMcp(port, loopback(n));

    const again = await postIdentity(port, victim);
    assert.equal(again.status, 429, 'a full-map delete let a spent peer start a new minute early');
    assert.match(again.body, /rate limited/);
  } finally {
    console.log = log;
    svc.server.close();
  }
});

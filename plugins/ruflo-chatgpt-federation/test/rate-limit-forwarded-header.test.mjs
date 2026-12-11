/**
 * Spec for the public connector's per-minute cap.
 *
 * These assertions fail while POST /mcp treats a caller-supplied
 * X-Forwarded-For list as the client identity. They pass once that header
 * cannot change which bucket a TCP peer consumes, and a peer that has used
 * its sixty calls is refused before another relay socket is opened.
 *
 * The same gate sits in front of federation_identity, channel_sync, and
 * channel_publish. All three are exercised here.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { WebSocketServer } from 'ws';
import { generateSecretKey } from 'nostr-tools/pure';
import { createPublisherService } from '../src/server.mjs';

const PER_MINUTE = 60;
const CALLER_TOKEN = 'test-caller-token';

function signingKeyPath() {
  const dir = mkdtempSync(join(tmpdir(), 'cgf-rl-'));
  const keyPath = join(dir, 'signing-key');
  writeFileSync(keyPath, Buffer.from(generateSecretKey()).toString('hex'), { mode: 0o600 });
  return keyPath;
}

function listenRelay() {
  const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
  let connections = 0;
  wss.on('connection', (ws) => {
    connections += 1;
    ws.on('message', (raw) => {
      let m;
      try { m = JSON.parse(raw.toString()); } catch { return; }
      if (m[0] === 'AUTH' && m[1] && m[1].id) {
        ws.send(JSON.stringify(['OK', m[1].id, true, '']));
      } else if (m[0] === 'REQ') {
        ws.send(JSON.stringify(['EOSE', m[1]]));
      } else if (m[0] === 'EVENT') {
        ws.send(JSON.stringify(['OK', m[1].id, true, '']));
      }
    });
    ws.send(JSON.stringify(['AUTH', 'challenge']));
  });
  return {
    url: () => `ws://127.0.0.1:${wss.address().port}`,
    get connections() { return connections; },
    close: () => new Promise((resolve) => wss.close(() => resolve())),
    ready: new Promise((resolve) => wss.on('listening', resolve)),
  };
}

function postMcp(port, { localAddress, forwardedFor, tool, token }) {
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: {
      name: tool,
      arguments: tool === 'channel_publish'
        ? { channel: 'pub:announce', msgType: 'Status', payload: { note: 'probe' } }
        : tool === 'channel_sync'
          ? { channel: 'pub:announce', limit: 1 }
          : {},
    },
  });
  const headers = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'content-length': Buffer.byteLength(body),
  };
  if (forwardedFor !== undefined) headers['x-forwarded-for'] = forwardedFor;
  if (token !== undefined) headers['x-caller-token'] = token;
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: 'POST',
      path: '/mcp',
      localAddress,
      headers,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

test('a forwarded-header list cannot raise one peer past sixty MCP calls or open a sixty-first relay socket', async () => {
  delete process.env.CGF_OAUTH_REQUIRED;
  delete process.env.CGF_EXPECTED_PUBKEY;
  process.env.CGF_CALLER_TOKEN = CALLER_TOKEN;
  const relay = listenRelay();
  await relay.ready;
  const svc = createPublisherService({ relay: relay.url(), keyPath: signingKeyPath() });
  const port = await svc.listen(0);
  const peer = '127.0.0.4';
  try {
    const plain = [];
    for (let n = 0; n < PER_MINUTE + 1; n += 1) {
      plain.push(await postMcp(port, { localAddress: peer, tool: 'federation_identity' }));
    }
    assert.deepEqual(plain.slice(0, PER_MINUTE).map((r) => r.status), Array(PER_MINUTE).fill(200));
    assert.equal(plain[PER_MINUTE].status, 429);
    assert.match(plain[PER_MINUTE].body, /rate limited/);
    assert.equal(relay.connections, 0, 'identity reads must not dial the relay');

    const syncPeer = '127.0.0.5';
    const before = relay.connections;
    const synced = [];
    for (let n = 1; n <= PER_MINUTE + 1; n += 1) {
      // Both hops change. Selecting either client-supplied address still
      // yields a fresh bucket; only the socket address is stable.
      const forwardedFor = `198.51.100.${n}, 203.0.113.${n}`;
      synced.push(await postMcp(port, { localAddress: syncPeer, tool: 'channel_sync', forwardedFor }));
    }
    assert.deepEqual(synced.slice(0, PER_MINUTE).map((r) => r.status), Array(PER_MINUTE).fill(200));
    assert.equal(synced[PER_MINUTE].status, 429);
    assert.match(synced[PER_MINUTE].body, /rate limited/);
    assert.equal(relay.connections - before, PER_MINUTE,
      'the refused channel_sync must not open a relay socket');

    const publish = await postMcp(port, {
      localAddress: syncPeer,
      tool: 'channel_publish',
      token: CALLER_TOKEN,
      forwardedFor: '192.0.2.61, 192.0.2.62',
    });
    assert.equal(publish.status, 429);
    assert.match(publish.body, /rate limited/);
    assert.equal(relay.connections - before, PER_MINUTE,
      'the refused channel_publish must not open a relay socket');

    const identity = await postMcp(port, {
      localAddress: syncPeer,
      tool: 'federation_identity',
      forwardedFor: '192.0.2.63, 192.0.2.64',
    });
    assert.equal(identity.status, 429);
    assert.match(identity.body, /rate limited/);
  } finally {
    svc.server.close();
    await relay.close();
    delete process.env.CGF_CALLER_TOKEN;
  }
});

/**
 * Spec for in-flight relay reads.
 *
 * Distinct peers can each pass the per-address minute counter and still
 * pin one socket apiece inside channel_sync. The process must refuse the
 * sixty-first simultaneous read before it dials the relay. Sixty is the
 * same ceiling as the per-address minute cap.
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

const MAX_INFLIGHT_RELAY_READS = 60;

function signingKeyPath() {
  const dir = mkdtempSync(join(tmpdir(), 'cgf-cap-'));
  const keyPath = join(dir, 'signing-key');
  writeFileSync(keyPath, Buffer.from(generateSecretKey()).toString('hex'), { mode: 0o600 });
  return keyPath;
}

function loopback(n) {
  return `127.${(n >> 16) & 0xff}.${(n >> 8) & 0xff}.${n & 0xff}`;
}

function holdingRelay() {
  const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
  const sockets = [];
  let opened = 0;
  let maxOpened = 0;
  wss.on('connection', (ws) => {
    opened += 1;
    maxOpened = Math.max(maxOpened, opened);
    sockets.push(ws);
    ws.on('close', () => { opened -= 1; });
    ws.on('message', (raw) => {
      let m;
      try { m = JSON.parse(raw.toString()); } catch { return; }
      if (m[0] === 'AUTH' && m[1] && m[1].id) {
        ws.send(JSON.stringify(['OK', m[1].id, true, '']));
      } else if (m[0] === 'REQ') {
        ws._sub = m[1];
      }
    });
    ws.send(JSON.stringify(['AUTH', 'hold']));
  });
  return {
    url: () => `ws://127.0.0.1:${wss.address().port}`,
    get maxOpened() { return maxOpened; },
    release() {
      for (const ws of sockets) {
        if (ws._sub !== undefined) {
          try { ws.send(JSON.stringify(['EOSE', ws._sub])); } catch { /* closed */ }
        }
      }
    },
    close() {
      for (const ws of sockets) { try { ws.close(); } catch { /* already gone */ } }
      return new Promise((resolve) => wss.close(() => resolve()));
    },
    ready: new Promise((resolve) => wss.on('listening', resolve)),
  };
}

function postSync(port, localAddress) {
  const body = JSON.stringify({
    jsonrpc: '2.0', id: 1, method: 'tools/call',
    params: { name: 'channel_sync', arguments: { channel: 'pub:announce', limit: 1 } },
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
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    req.on('error', reject);
    req.end(body);
  });
}

test('sixty-first simultaneous channel_sync does not open another relay socket', { timeout: 30_000 }, async () => {
  delete process.env.CGF_OAUTH_REQUIRED;
  delete process.env.CGF_EXPECTED_PUBKEY;
  delete process.env.CGF_CALLER_TOKEN;
  const relay = holdingRelay();
  await relay.ready;
  const svc = createPublisherService({ relay: relay.url(), keyPath: signingKeyPath() });
  const port = await svc.listen(0);
  const attempts = MAX_INFLIGHT_RELAY_READS + 1;
  const pending = [];
  try {
    for (let n = 1; n <= attempts; n += 1) pending.push(postSync(port, loopback(n)).then((status) => status, () => 0));
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline && relay.maxOpened <= MAX_INFLIGHT_RELAY_READS) {
      const done = await Promise.race([
        Promise.all(pending).then(() => true),
        new Promise((r) => setTimeout(() => r(false), 30)),
      ]);
      if (done) break;
    }
    const peak = relay.maxOpened;
    relay.release();
    await Promise.all(pending);
    assert.equal(peak, MAX_INFLIGHT_RELAY_READS,
      `in-flight channel_sync relay sockets peaked at ${peak}`);
  } finally {
    relay.release();
    svc.server.close();
    await relay.close();
  }
});

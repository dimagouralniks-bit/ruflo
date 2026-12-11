/**
 * Bounds for channel_sync relay reads.
 *
 * These tests are the spec for the missing caps. They fail while a caller can
 * hand channel_sync an unbounded look-back and limit, and while the connector
 * will buffer every event the relay sends — including one frame larger than
 * the cap — on the socket connectAuthed opens for both reads and publishes.
 *
 * Ceilings a fix must meet (stricter is fine):
 *   limit            <= 100
 *   look-back        <= 3600 seconds
 *   websocket frame  <= 256 KiB, and the cap must be enabled (0 means none)
 *   bytes retained   <= 512 KiB, and the socket must stop accepting further events
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { WebSocketServer, WebSocket } from 'ws';
import { generateSecretKey, finalizeEvent } from 'nostr-tools/pure';
import { loadSigner } from '../src/signing-key.mjs';
import { connectAuthed, readChannel } from '../src/publisher.mjs';
import { createPublisherService } from '../src/server.mjs';

const MAX_LIMIT = 100;
const MAX_SINCE_SECONDS = 3600;
const MAX_FRAME_BYTES = 256 * 1024;
const MAX_READ_BYTES = 512 * 1024;
const HUGE_LIMIT = 1_000_000_000;
const HUGE_SINCE = 10 * 365 * 24 * 3600;
const NOTE_CHARS = 20 * 1024;
const FLOOD_EVENTS = 40;
// 512 KiB holds 25 of these notes. Two extra events cover one in-flight frame
// and the event that crosses the budget. Forty means the client never stopped.
const MAX_EVENTS_ACCEPTED = 28;

const dir = mkdtempSync(join(tmpdir(), 'cgf-bounds-'));
const keyPath = join(dir, 'signing-key');
writeFileSync(keyPath, Buffer.from(generateSecretKey()).toString('hex'), { mode: 0o600 });
const memberSk = generateSecretKey();

function swarmEvent(note) {
  return finalizeEvent({
    kind: 1,
    created_at: Math.floor(Date.now() / 1000),
    tags: [['t', 'ruflo-swarm'], ['c', 'pub:announce'], ['k', 'Status']],
    content: JSON.stringify({ note }),
  }, memberSk);
}

function openRelay() {
  const wss = new WebSocketServer({ port: 0 });
  const clients = new Set();
  let onReq = () => {};
  wss.on('connection', (ws) => {
    clients.add(ws);
    ws.on('close', () => clients.delete(ws));
    ws.send(JSON.stringify(['AUTH', 'challenge-bounds']));
    ws.on('message', (raw) => {
      let m;
      try { m = JSON.parse(raw.toString()); } catch { return; }
      if (m[0] === 'AUTH' && m[1] && typeof m[1] === 'object') {
        ws.send(JSON.stringify(['OK', m[1].id, true, '']));
      } else if (m[0] === 'REQ') {
        onReq(ws, m[2]);
      }
    });
  });
  return {
    url: () => `ws://127.0.0.1:${wss.address().port}`,
    set onReq(fn) { onReq = fn; },
    close: () => {
      for (const ws of clients) { try { ws.terminate(); } catch { /* already gone */ } }
      return new Promise((resolve) => wss.close(() => resolve()));
    },
  };
}

function assertBoundedFilter(filter) {
  assert.ok(filter && typeof filter === 'object', 'relay REQ had no filter');
  assert.equal(typeof filter.limit, 'number');
  assert.ok(Number.isFinite(filter.limit) && filter.limit >= 1 && filter.limit <= MAX_LIMIT,
    `relay filter limit ${filter.limit} is above ${MAX_LIMIT}`);
  const oldest = Math.floor(Date.now() / 1000) - MAX_SINCE_SECONDS - 5;
  assert.equal(typeof filter.since, 'number');
  assert.ok(Number.isFinite(filter.since) && filter.since >= oldest,
    `relay filter since ${filter.since} looks back more than ${MAX_SINCE_SECONDS}s`);
}

async function drip(ws, events) {
  let sent = 0;
  for (const ev of events) {
    if (ws.readyState !== WebSocket.OPEN) break;
    ws.send(JSON.stringify(['EVENT', 'cgf-read', ev]));
    sent += 1;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(['EOSE', 'cgf-read']));
  return sent;
}

function retainedNoteBytes(messages) {
  return (messages || []).reduce((n, m) => n + Buffer.byteLength(String(m?.note || '')), 0);
}

test('connectAuthed caps frames on the socket used for reads and publishes', async () => {
  const relay = openRelay();
  try {
    const ws = await connectAuthed(relay.url(), loadSigner(keyPath));
    // ws 8.21.3 stores the client maxPayload on the receiver. 0 disables the check.
    const cap = ws._receiver && ws._receiver._maxPayload;
    assert.equal(typeof cap, 'number');
    assert.ok(cap > 0 && cap <= MAX_FRAME_BYTES, `maxPayload is ${cap}, want 1..${MAX_FRAME_BYTES}`);
    ws.close();
  } finally { await relay.close(); }
});

test('readChannel clamps limit and look-back in the relay filter', async () => {
  const relay = openRelay();
  let filter;
  relay.onReq = (ws, f) => { filter = f; ws.send(JSON.stringify(['EOSE', 'cgf-read'])); };
  try {
    await readChannel(relay.url(), loadSigner(keyPath), {
      channel: 'pub:announce', sinceSeconds: HUGE_SINCE, limit: HUGE_LIMIT,
    });
    assertBoundedFilter(filter);
  } finally { await relay.close(); }
});

test('readChannel stops reading once the byte budget is reached', async () => {
  const relay = openRelay();
  const events = Array.from({ length: FLOOD_EVENTS }, () => swarmEvent('b'.repeat(NOTE_CHARS)));
  let sent = 0;
  relay.onReq = async (ws) => { sent = await drip(ws, events); };
  try {
    let msgs = [];
    try {
      msgs = await readChannel(relay.url(), loadSigner(keyPath), {
        channel: 'pub:announce', sinceSeconds: 60, limit: MAX_LIMIT,
      });
    } catch { msgs = []; }
    assert.ok(sent <= MAX_EVENTS_ACCEPTED,
      `client accepted ${sent} relay events after the byte budget`);
    assert.ok(retainedNoteBytes(msgs) <= MAX_READ_BYTES + NOTE_CHARS,
      `retained ${retainedNoteBytes(msgs)} note bytes`);
  } finally { await relay.close(); }
});

test('readChannel does not retain one oversized relay frame', { timeout: 20_000 }, async () => {
  const relay = openRelay();
  const marker = 'OVERSIZE-FRAME:';
  const big = swarmEvent(marker + 'o'.repeat(MAX_FRAME_BYTES));
  relay.onReq = (ws) => {
    ws.send(JSON.stringify(['EVENT', 'cgf-read', big]));
    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(['EOSE', 'cgf-read']));
  };
  try {
    let msgs = [];
    try {
      msgs = await readChannel(relay.url(), loadSigner(keyPath), {
        channel: 'pub:announce', sinceSeconds: 60, limit: 10,
      });
    } catch { msgs = []; }
    assert.equal(JSON.stringify(msgs).includes(marker), false,
      'oversized relay frame was buffered into the read result');
  } finally { await relay.close(); }
});

async function rpc(port, body) {
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify(body),
  });
  const raw = await res.text();
  const line = raw.split('\n').find((l) => l.startsWith('data: '));
  const out = JSON.parse(line ? line.slice(6) : raw);
  out._status = res.status;
  out._rawBytes = Buffer.byteLength(raw);
  return out;
}

test('unauthenticated channel_sync clamps tool arguments and stops at the same budget', async () => {
  const prevOauth = process.env.CGF_OAUTH_REQUIRED;
  const prevPin = process.env.CGF_EXPECTED_PUBKEY;
  delete process.env.CGF_OAUTH_REQUIRED;
  delete process.env.CGF_EXPECTED_PUBKEY;
  const relay = openRelay();
  const events = Array.from({ length: FLOOD_EVENTS }, () => swarmEvent('h'.repeat(NOTE_CHARS)));
  let filter;
  let sent = 0;
  relay.onReq = async (ws, f) => { filter = f; sent = await drip(ws, events); };
  const svc = createPublisherService({ relay: relay.url(), keyPath });
  const port = await svc.listen(0);
  try {
    const out = await rpc(port, {
      jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: {
        name: 'channel_sync',
        arguments: { channel: 'pub:announce', sinceSeconds: HUGE_SINCE, limit: HUGE_LIMIT },
      },
    });
    assert.notEqual(out._status, 401, 'default deploy accepts this read without a caller token');
    assertBoundedFilter(filter);
    assert.ok(sent <= MAX_EVENTS_ACCEPTED,
      `HTTP channel_sync accepted ${sent} relay events after the byte budget`);
    assert.ok(out._rawBytes <= MAX_READ_BYTES + 64 * 1024,
      `HTTP body retained ${out._rawBytes} bytes`);
  } finally {
    svc.server.close();
    await relay.close();
    if (prevOauth === undefined) delete process.env.CGF_OAUTH_REQUIRED;
    else process.env.CGF_OAUTH_REQUIRED = prevOauth;
    if (prevPin === undefined) delete process.env.CGF_EXPECTED_PUBKEY;
    else process.env.CGF_EXPECTED_PUBKEY = prevPin;
  }
});

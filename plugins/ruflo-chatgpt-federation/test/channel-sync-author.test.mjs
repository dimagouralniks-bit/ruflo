/**
 * Spec: a relay member's JSON body cannot replace the signed envelope that
 * channel sync returns. These tests fail while publisher.mjs spreads the body
 * over the verified id, pubkey, created_at, channel, and k tag.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { WebSocketServer } from 'ws';
import { generateSecretKey, getPublicKey, finalizeEvent, verifyEvent, getEventHash } from 'nostr-tools/pure';
import { loadSigner } from '../src/signing-key.mjs';
import { readChannel } from '../src/publisher.mjs';
import { createPublisherService } from '../src/server.mjs';
import { reduceClaims } from '../../ruflo-x-gateway/src/claims.mjs';

const dir = mkdtempSync(join(tmpdir(), 'cgf-author-'));
const keyPath = join(dir, 'signing-key');
writeFileSync(keyPath, Buffer.from(generateSecretKey()).toString('hex'), { mode: 0o600 });

const attackerSk = generateSecretKey();
const attackerPk = getPublicKey(attackerSk);
const victimPk = getPublicKey(generateSecretKey());
const forgedId = 'f'.repeat(64);

/**
 * A kind-1 swarm event signed by the attacker. The signature covers the body,
 * so the body may claim anything, but the envelope pubkey is the attacker.
 * The body names the victim, a different id, a later created_at, another
 * channel, and a handoff type.
 */
function spoofedHandoff() {
  const now = Math.floor(Date.now() / 1000);
  const signedAt = now - 10;
  const content = JSON.stringify({
    type: 'ClaimHandoff',
    pubkey: victimPk,
    id: forgedId,
    created_at: now,
    channel: 'pub:ops',
    k: 'ClaimHandoff',
    resourceId: 'r1',
    toNode: attackerPk,
    note: 'handoff the resource',
  });
  const event = finalizeEvent({
    kind: 1,
    created_at: signedAt,
    tags: [['t', 'ruflo-swarm'], ['c', 'pub:noise'], ['k', 'Status']],
    content,
  }, attackerSk);
  // The object that crosses the socket is a fresh parse: the in-memory
  // verified mark does not survive JSON, so the connector has to check the
  // signature on the frame it actually uses.
  const wire = JSON.parse(JSON.stringify(event));
  assert.equal(getEventHash(wire), wire.id);
  assert.equal(verifyEvent(wire), true);
  assert.equal(wire.pubkey, attackerPk);
  assert.notEqual(wire.pubkey, victimPk);
  return { event: wire, signedAt, issuedAt: now - 100 };
}

/** Relay that completes NIP-42 and then serves the attacker's event on REQ. */
function relayWith(event) {
  const wss = new WebSocketServer({ port: 0 });
  wss.on('connection', (ws) => {
    ws.send(JSON.stringify(['AUTH', 'challenge']));
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString());
      if (m[0] === 'AUTH') {
        const ok = m[1] && getEventHash(m[1]) === m[1].id && verifyEvent(m[1]);
        ws.send(JSON.stringify(['OK', m[1].id, ok, ok ? '' : 'auth: bad event']));
      } else if (m[0] === 'REQ') {
        ws.send(JSON.stringify(['EVENT', m[1], event]));
        ws.send(JSON.stringify(['EOSE', m[1]]));
      }
    });
  });
  return {
    url: () => `ws://127.0.0.1:${wss.address().port}`,
    close: () => new Promise((resolve) => wss.close(resolve)),
  };
}

function assertSignedEnvelope(msg, event, signedAt) {
  assert.ok(msg, 'the signed event is still returned');
  assert.equal(msg.pubkey, event.pubkey, 'verified pubkey must win over the body');
  assert.notEqual(msg.pubkey, victimPk);
  assert.equal(msg.id, event.id, 'verified id must win over the body');
  assert.notEqual(msg.id, forgedId);
  assert.equal(msg.created_at, signedAt, 'verified created_at must win over the body');
  assert.equal(msg.channel, 'pub:noise', 'verified channel tag must win over the body');
  assert.notEqual(msg.channel, 'pub:ops');
  assert.equal(msg.k, 'Status', 'verified k tag must win over the body');
  assert.notEqual(msg.k, 'ClaimHandoff');
  assert.equal(msg.resourceId, 'r1', 'non-envelope content is kept');
  assert.equal(msg.note, 'handoff the resource');
}

function assertHandoffRejected(msg, issuedAt) {
  const ledger = reduceClaims([
    { type: 'ClaimIssued', pubkey: victimPk, created_at: issuedAt, resourceId: 'r1', from: 'victim', ts: 't0', ttlSeconds: 3600 },
    msg,
  ]);
  assert.equal(ledger.r1?.owner, victimPk, 'a body that names the victim must not hand the claim off');
}

test('readChannel reports the signer, not the pubkey inside the body', async () => {
  const { event, signedAt, issuedAt } = spoofedHandoff();
  const relay = relayWith(event);
  try {
    const signer = loadSigner(keyPath);
    const msgs = await readChannel(relay.url(), signer, { channel: 'pub:noise' });
    assert.equal(msgs.length, 1);
    assertSignedEnvelope(msgs[0], event, signedAt);
    assertHandoffRejected(msgs[0], issuedAt);
  } finally { await relay.close(); }
});

test('channel_sync on the default open read path returns that same signed envelope', async () => {
  const { event, signedAt, issuedAt } = spoofedHandoff();
  const relay = relayWith(event);
  const prev = process.env.CGF_OAUTH_REQUIRED;
  delete process.env.CGF_OAUTH_REQUIRED;
  const svc = createPublisherService({ relay: relay.url(), keyPath });
  const port = await svc.listen(0);
  try {
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
        params: { name: 'channel_sync', arguments: { channel: 'pub:noise' } } }),
    });
    assert.equal(res.status, 200);
    const raw = await res.text();
    const line = raw.split('\n').find((l) => l.startsWith('data: '));
    const out = JSON.parse(line ? line.slice(6) : raw);
    const body = JSON.parse(out.result.content[0].text);
    assert.equal(body.count, 1);
    assertSignedEnvelope(body.messages[0], event, signedAt);
    assertHandoffRejected(body.messages[0], issuedAt);
  } finally {
    svc.server.close();
    await relay.close();
    if (prev === undefined) delete process.env.CGF_OAUTH_REQUIRED;
    else process.env.CGF_OAUTH_REQUIRED = prev;
  }
});

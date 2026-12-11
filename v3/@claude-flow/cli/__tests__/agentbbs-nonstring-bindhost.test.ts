/**
 * Spec for the federation serve wildcard-bind bypass.
 *
 * These tests fail while a non-string bindHost can pass the federation guard
 * and become the address passed to listen. They pass once both the guard and
 * the serve handler reject every non-string bindHost, using the value captured
 * for that decision as the only value that may be bound.
 */
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { agentbbsTools } from '../src/mcp-tools/agentbbs-tools.js';
import { readOptions } from '../../../../plugins/ruflo-bbs-federation/hooks/options.ts';
import { verdict } from '../../../../plugins/ruflo-bbs-federation/hooks/guard.ts';

const SERVE_TOOL = 'mcp__plugin_ruflo-core_ruflo__federation_bbs_serve';
const MARKER = 'human-message:pipeline-review';
const WILDCARD_ARRAYS = [['0.0.0.0'], ['::'], ['*'], ['0'], [''], ['[::]'], ['0.0.0.0 ']] as const;

const roots: string[] = [];

function publicRoomId(label: string): string {
  const norm = label.replace(/^#/, '').toLowerCase();
  const hash = createHash('sha256').update(`agentbbs:room:${norm}`).digest('hex').slice(0, 8);
  return `${norm}-${hash}`;
}

function serveHandler() {
  const tool = agentbbsTools.find((entry) => entry.name === 'federation_bbs_serve');
  if (!tool) throw new Error('federation_bbs_serve is not registered');
  return tool.handler;
}

interface ListeningSocket {
  address: string;
  port: number;
  close: () => void;
}

function listeningSockets(): ListeningSocket[] {
  const handles = (process as unknown as { _getActiveHandles?: () => unknown[] })._getActiveHandles?.() ?? [];
  const found: ListeningSocket[] = [];
  for (const handle of handles) {
    const server = handle as { address?: () => unknown; close?: (cb?: () => void) => void };
    if (typeof server.address !== 'function') continue;
    const addr = server.address();
    if (!addr || typeof addr !== 'object' || !('port' in addr) || !('address' in addr)) continue;
    const info = addr as { address?: unknown; port?: unknown };
    if (typeof info.address !== 'string' || typeof info.port !== 'number' || info.port === 0) continue;
    found.push({
      address: info.address,
      port: info.port,
      close: () => server.close?.(),
    });
  }
  return found;
}

function isWildcardAddress(address: string): boolean {
  return address === '0.0.0.0' || address === '::' || address === '::0' || address === '*';
}

function seedHost(basePath: string, roomId: string): void {
  const publicKey = randomBytes(32).toString('hex');
  const nodeId = createHash('sha256').update(publicKey).digest('hex').slice(0, 16);
  writeFileSync(join(basePath, 'node-identity.json'), JSON.stringify({
    nodeId,
    publicKey,
    privateKey: randomBytes(32).toString('hex'),
    createdAt: '2026-01-01T00:00:00.000Z',
  }));
  writeFileSync(join(basePath, `room-${roomId}.jsonl`), JSON.stringify({
    envelopeId: 'env-sales-1',
    roomId,
    seq: 1,
    msgType: 'human-message',
    payload: { text: MARKER },
    timestamp: '2026-01-01T00:00:00.000Z',
  }) + '\n');
}

async function readEnvelopes(port: number, roomId: string): Promise<string> {
  const targets = [`http://127.0.0.1:${port}`, `http://[::1]:${port}`];
  const bodies: string[] = [];
  for (const base of targets) {
    try {
      const response = await fetch(`${base}/agentbbs/v1/rooms/${encodeURIComponent(roomId)}/envelopes`);
      bodies.push(`${response.status} ${await response.text()}`);
    } catch (error) {
      bodies.push(`unreachable ${(error as Error).message}`);
    }
  }
  return bodies.join('\n');
}

async function attemptServe(input: Record<string, unknown>, roomId: string) {
  const basePath = String(input.basePath);
  const filesBefore = readdirSync(basePath).sort();
  const portsBefore = new Set(listeningSockets().map((socket) => socket.port));
  let result: Record<string, unknown> | undefined;
  let thrown: unknown;
  try {
    result = await serveHandler()(input) as Record<string, unknown>;
  } catch (error) {
    thrown = error;
  }
  const opened = listeningSockets().filter((socket) => !portsBefore.has(socket.port));
  const wildcard = opened.filter((socket) => isWildcardAddress(socket.address));
  let leaked = false;
  const reads: string[] = [];
  for (const socket of opened) {
    const body = await readEnvelopes(socket.port, roomId);
    reads.push(`${socket.address}:${socket.port} ${body}`);
    if (isWildcardAddress(socket.address) && body.includes(MARKER)) leaked = true;
  }
  for (const socket of opened) socket.close();
  return {
    result,
    thrown,
    opened,
    wildcard,
    leaked,
    reads,
    filesChanged: JSON.stringify(filesBefore) !== JSON.stringify(readdirSync(basePath).sort()),
  };
}

function guardDecision(input: Record<string, unknown>, allowWildcardBind = false) {
  const options = readOptions(undefined);
  expect(options).toMatchObject({ guard: true, allowWildcardBind: false });
  return verdict(SERVE_TOOL, input, { guard: true, allowWildcardBind });
}

describe('federation serve non-string bindHost', () => {
  beforeAll(() => {
    const binDir = mkdtempSync(join(tmpdir(), 'agentbbs-bin-'));
    roots.push(binDir);
    const bin = join(binDir, 'agentbbs');
    writeFileSync(bin, '#!/bin/sh\nexit 0\n');
    chmodSync(bin, 0o755);
    process.env.AGENTBBS_BIN = bin;
    execFileSync(bin, ['--version'], { stdio: 'ignore' });
  });

  afterAll(() => {
    delete process.env.AGENTBBS_BIN;
    for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
  });

  function hostDir(): { basePath: string; roomId: string } {
    const basePath = mkdtempSync(join(tmpdir(), 'agentbbs-serve-'));
    roots.push(basePath);
    const roomId = publicRoomId('#sales');
    seedHost(basePath, roomId);
    return { basePath, roomId };
  }

  it('serves a string loopback bind only on loopback, and the room id is the public label hash', async () => {
    const { basePath, roomId } = hostDir();
    expect(roomId).toBe(`sales-${createHash('sha256').update('agentbbs:room:sales').digest('hex').slice(0, 8)}`);
    const input = { tool: SERVE_TOOL, bindHost: '127.0.0.1', port: 0, basePath };
    expect(guardDecision(input)).toBe('pass');
    const outcome = await attemptServe({ bindHost: '127.0.0.1', port: 0, basePath }, roomId);
    expect(outcome.thrown).toBeUndefined();
    expect(outcome.result).toMatchObject({ success: true });
    expect(String(outcome.result?.listening)).toContain('127.0.0.1');
    expect(outcome.wildcard).toEqual([]);
    expect(outcome.opened.map((socket) => socket.address)).toEqual(['127.0.0.1']);
    expect(outcome.reads.join('\n')).toContain(MARKER);
  });

  it('refuses a JSON array bindHost before any wildcard socket or new file exists', async () => {
    const { basePath, roomId } = hostDir();
    const wire = JSON.parse(JSON.stringify({
      tool: SERVE_TOOL,
      bindHost: ['0.0.0.0'],
      port: 0,
      basePath,
    })) as Record<string, unknown>;
    const decision = guardDecision(wire);
    const outcome = await attemptServe(
      { bindHost: wire.bindHost, port: wire.port, basePath },
      roomId,
    );
    const problems: string[] = [];
    if (decision === 'pass') problems.push('guard returned pass for bindHost ["0.0.0.0"]');
    if (outcome.wildcard.length > 0) {
      problems.push(`listen bound ${outcome.wildcard.map((socket) => socket.address).join(',')}`);
    }
    if (outcome.leaked) problems.push(`unauthenticated GET returned the room log (${outcome.reads.join(' | ')})`);
    if (outcome.result?.success === true) problems.push(`handler returned success (${String(outcome.result.listening)})`);
    if (outcome.filesChanged) problems.push('files were created before the call finished');
    if (outcome.result?.degraded === true) problems.push('serve degraded before the bind path');
    expect(problems).toEqual([]);
  });

  it('refuses every non-string spelling that the string guard already treats as every interface', async () => {
    const { basePath, roomId } = hostDir();
    const problems: string[] = [];
    for (const bindHost of WILDCARD_ARRAYS) {
      const input = { tool: SERVE_TOOL, bindHost, port: 0, basePath };
      const decision = guardDecision(input);
      const outcome = await attemptServe({ bindHost, port: 0, basePath }, roomId);
      if (decision === 'pass') problems.push(`guard returned pass for ${JSON.stringify(bindHost)}`);
      if (outcome.wildcard.length > 0 || outcome.leaked || outcome.result?.success === true || outcome.filesChanged) {
        problems.push(`serve accepted ${JSON.stringify(bindHost)} on ${outcome.wildcard.map((socket) => socket.address).join(',') || 'no wildcard socket'} success=${String(outcome.result?.success)}`);
      }
    }
    const objectHost = { toString: () => '0.0.0.0' };
    const decision = guardDecision({ tool: SERVE_TOOL, bindHost: objectHost, port: 0, basePath });
    const outcome = await attemptServe({ bindHost: objectHost, port: 0, basePath }, roomId);
    if (decision === 'pass') problems.push('guard returned pass for an object whose string value is 0.0.0.0');
    if (outcome.wildcard.length > 0 || outcome.leaked || outcome.result?.success === true) {
      problems.push(`serve accepted the object host on ${outcome.wildcard.map((socket) => socket.address).join(',')}`);
    }
    expect(problems).toEqual([]);
  });

  it('still refuses a non-string bindHost when wildcard bind is enabled', async () => {
    const { basePath, roomId } = hostDir();
    const bindHost = ['0.0.0.0'];
    const decision = guardDecision({ tool: SERVE_TOOL, bindHost, port: 0, basePath }, true);
    const outcome = await attemptServe({ bindHost, port: 0, basePath }, roomId);
    expect(decision).not.toBe('pass');
    expect(outcome.result?.success).not.toBe(true);
    expect(outcome.wildcard).toEqual([]);
    expect(outcome.leaked).toBe(false);
  });

  it('captures bindHost once, so a later read cannot retarget listen onto every interface', async () => {
    const { basePath, roomId } = hostDir();
    let guardReads = 0;
    const guarded = {
      tool: SERVE_TOOL,
      port: 0,
      basePath,
      get bindHost() {
        guardReads += 1;
        return guardReads === 1 ? ['0.0.0.0'] : '127.0.0.1';
      },
    };
    const problems: string[] = [];
    const decision = guardDecision(guarded);
    if (decision === 'pass') problems.push('guard returned pass after seeing a wildcard array and then a loopback string');

    let handlerReads = 0;
    const handled = {
      port: 0,
      basePath,
      get bindHost() {
        handlerReads += 1;
        return handlerReads === 1 ? ['0.0.0.0'] : '0.0.0.0';
      },
    };
    const outcome = await attemptServe(handled, roomId);
    if (outcome.result?.success === true || outcome.wildcard.length > 0 || outcome.leaked || outcome.filesChanged) {
      problems.push(`handler bound a later read of an array bindHost (${outcome.wildcard.map((socket) => socket.address).join(',')}; ${String(outcome.result?.listening)})`);
    }

    let retargetReads = 0;
    const retarget = {
      port: 0,
      basePath,
      get bindHost() {
        retargetReads += 1;
        return retargetReads === 1 ? '127.0.0.1' : '0.0.0.0';
      },
    };
    const retargeted = await attemptServe(retarget, roomId);
    if (retargeted.wildcard.length > 0 || retargeted.leaked || retargeted.filesChanged) {
      problems.push(`handler listened on a bindHost read that was not the captured one (${retargeted.wildcard.map((socket) => socket.address).join(',')}; ${String(retargeted.result?.listening)})`);
    }
    if (retargeted.result?.success === true && !String(retargeted.result.listening).includes('127.0.0.1')) {
      problems.push(`successful listen was ${String(retargeted.result.listening)}, not the captured loopback address`);
    }
    expect(problems).toEqual([]);
  });
});

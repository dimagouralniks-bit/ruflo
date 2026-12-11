/**
 * Formula cooking must not compile caller-supplied variable names into
 * regular expressions.
 *
 * These tests fail while names such as "(a+)+" are interpolated into
 * `new RegExp` and matched against formula text. They pass when every cook
 * path either rejects a non-identifier name or substitutes the exact
 * "{{name}}" / "${name}" token literally, and ordinary identifiers still
 * substitute.
 *
 * The attack length is inside FormulaCookInputSchema (name <= 50, formula
 * <= 50000). On the vulnerable engine it takes seconds and grows about 4x
 * for every two extra characters, so the matcher does not return inside the
 * budget below. A fixed literal replace of the same input returns immediately.
 */
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { cookFormula } from '../src/wasm-loader.js';
import { createGasTownBridgePlugin } from '../src/index.js';

const RUNNER = fileURLToPath(new URL('./formula-cook-redos.runner.ts', import.meta.url));
const BUDGET_MS = 250;
const KILL_AFTER_MS = 2000;

const CASES = [
  'loader-brace',
  'loader-dollar',
  'loader-batch',
  'mcp-cook',
  'mcp-batch',
  'executor-cook',
] as const;

interface CaseResult {
  ms: number;
  rejected: boolean;
  error?: string;
}

function runCase(caseName: string): Promise<CaseResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', RUNNER, caseName], {
      cwd: fileURLToPath(new URL('..', import.meta.url)),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      stdout += chunk;
    });
    const killer = setTimeout(() => {
      child.kill('SIGKILL');
    }, KILL_AFTER_MS);
    child.on('error', (error) => {
      clearTimeout(killer);
      reject(error);
    });
    child.on('close', (code, signal) => {
      clearTimeout(killer);
      const line = stdout.trim().split('\n').find((entry) => entry.includes('"result":"RESULT"') || entry.includes('"result": "RESULT"'));
      if (!line) {
        reject(new Error(`${caseName} did not finish (code=${code} signal=${signal})`));
        return;
      }
      const parsed = JSON.parse(line) as CaseResult & { result: string };
      if (parsed.error) {
        reject(new Error(`${caseName}: ${parsed.error}`));
        return;
      }
      if (code !== 0) {
        reject(new Error(`${caseName} exited ${code}`));
        return;
      }
      resolve(parsed);
    });
  });
}

describe('formula cook variable names are not regular expressions', () => {
  for (const caseName of CASES) {
    it(`${caseName} returns within ${BUDGET_MS}ms for a nested-quantifier name`, async () => {
      const result = await runCase(caseName);
      expect(result.ms).toBeGreaterThanOrEqual(0);
      expect(result.ms).toBeLessThan(BUDGET_MS);
    }, KILL_AFTER_MS + 5000);
  }

  it('still substitutes identifier names in {{name}} and ${name}', async () => {
    const cooked = await cookFormula(
      {
        name: 'x',
        description: 'Do {{feature}} via ${feature}',
        type: 'workflow',
        version: 1,
      },
      { feature: 'auth' },
    );
    expect(cooked.description).toBe('Do auth via auth');
  });

  it('still substitutes identifier names through gt_formula_cook', async () => {
    const bin = mkdtempSync(join(tmpdir(), 'gt-fake-'));
    for (const name of ['gt', 'bd']) {
      const path = join(bin, name);
      writeFileSync(path, '#!/bin/sh\necho 0.0.0-test\n');
      chmodSync(path, 0o755);
    }
    const previousPath = process.env.PATH;
    process.env.PATH = `${bin}:${previousPath ?? ''}`;
    try {
      const store = new Map<string, unknown>();
      const ctx = {
        get: <T>(key: string) => store.get(key) as T,
        set: <T>(key: string, value: T) => {
          store.set(key, value);
        },
        has: (key: string) => store.has(key),
      };
      const plugin = createGasTownBridgePlugin({ logger: { level: 'error', structured: false } });
      const init = await plugin.initialize(ctx);
      expect(init.success).toBe(true);
      const tool = plugin.getMCPTools().find((entry) => entry.name === 'gt_formula_cook');
      expect(tool).toBeDefined();
      const result = await tool!.handler(
        {
          formula: 'name = "x"\ndescription = "Do {{feature}} via ${feature}"\ntype = "workflow"\nversion = 1\n',
          vars: { feature: 'auth' },
          is_content: true,
        },
        ctx,
      );
      const body = JSON.parse(result.content[0].text) as { success: boolean; cooked: { description: string } };
      expect(body.success).toBe(true);
      expect(body.cooked.description).toBe('Do auth via auth');

      const executor = plugin.getFormulaExecutor();
      expect(executor).toBeTruthy();
      const cooked = await executor!.cook(
        'name = "x"\ndescription = "Do {{feature}} via ${feature}"\ntype = "workflow"\nversion = 1\n',
        { feature: 'auth' },
      );
      expect(cooked.description).toBe('Do auth via auth');
    } finally {
      process.env.PATH = previousPath;
    }
  });
});

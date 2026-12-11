/**
 * Child entry for formula-cook ReDoS cases.
 * Prints one RESULT line and exits. The parent kills the process if cooking
 * does not return; a synchronous regular-expression match cannot be cancelled
 * in-process.
 */
import { mkdtempSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { cookFormula, cookBatch } from '../src/wasm-loader.js';
import { createGasTownBridgePlugin } from '../src/index.js';

const NESTED_NAME = '(a+)+';
const ATTACK_LENGTH = 30;

type Kind = 'brace' | 'dollar';

function attackText(kind: Kind): string {
  const open = kind === 'dollar' ? '${' : '{{';
  return open + 'a'.repeat(ATTACK_LENGTH) + '!';
}

function formulaObject(description: string) {
  return {
    name: 'x',
    description,
    type: 'workflow' as const,
    version: 1,
  };
}

function tomlFormula(description: string): string {
  return `name = "x"\ndescription = "${description}"\ntype = "workflow"\nversion = 1\n`;
}

function installFakeCli(): void {
  const bin = mkdtempSync(join(tmpdir(), 'gt-fake-'));
  for (const name of ['gt', 'bd']) {
    const path = join(bin, name);
    writeFileSync(path, '#!/bin/sh\necho 0.0.0-test\n');
    chmodSync(path, 0o755);
  }
  process.env.PATH = `${bin}:${process.env.PATH ?? ''}`;
}

function pluginContext() {
  const store = new Map<string, unknown>();
  return {
    get: <T>(key: string) => store.get(key) as T,
    set: <T>(key: string, value: T) => {
      store.set(key, value);
    },
    has: (key: string) => store.has(key),
  };
}

async function withPlugin<T>(fn: (plugin: ReturnType<typeof createGasTownBridgePlugin>, ctx: ReturnType<typeof pluginContext>) => Promise<T>): Promise<T> {
  installFakeCli();
  const ctx = pluginContext();
  const plugin = createGasTownBridgePlugin({ logger: { level: 'error', structured: false } });
  const init = await plugin.initialize(ctx);
  if (!init.success) {
    throw new Error(`plugin initialize failed: ${init.error ?? 'unknown'}`);
  }
  if (!plugin.isWasmReady()) {
    throw new Error('plugin reported wasm not ready; cook would skip the adapter');
  }
  return fn(plugin, ctx);
}

async function run(caseName: string): Promise<void> {
  const started = performance.now();
  switch (caseName) {
    case 'loader-brace':
      await cookFormula(formulaObject(attackText('brace')), { [NESTED_NAME]: 'v' });
      break;
    case 'loader-dollar':
      await cookFormula(formulaObject(attackText('dollar')), { [NESTED_NAME]: 'v' });
      break;
    case 'loader-batch':
      await cookBatch(
        [formulaObject(attackText('brace'))],
        [{ [NESTED_NAME]: 'v' }],
      );
      break;
    case 'mcp-cook':
      await withPlugin(async (plugin, ctx) => {
        const tool = plugin.getMCPTools().find((entry) => entry.name === 'gt_formula_cook');
        if (!tool) throw new Error('gt_formula_cook is not registered');
        const startedCook = performance.now();
        const result = await tool.handler(
          { formula: tomlFormula(attackText('brace')), vars: { [NESTED_NAME]: 'v' }, is_content: true },
          ctx,
        );
        const text = result.content[0]?.text ?? '';
        if (text.includes('WASM not initialized') || text.includes('not initialized')) {
          throw new Error(`cook tool did not reach substitution: ${text.slice(0, 200)}`);
        }
        console.log(JSON.stringify({
          result: 'RESULT',
          caseName,
          ms: Math.round(performance.now() - startedCook),
          rejected: text.includes('"success": false') || text.includes('"success":false'),
        }));
        return;
      });
      return;
    case 'mcp-batch':
      await withPlugin(async (plugin, ctx) => {
        const tool = plugin.getMCPTools().find((entry) => entry.name === 'gt_wasm_cook_batch');
        if (!tool) throw new Error('gt_wasm_cook_batch is not registered');
        const startedCook = performance.now();
        const result = await tool.handler(
          {
            formulas: [{ name: 'x', content: tomlFormula(attackText('dollar')) }],
            vars: [{ [NESTED_NAME]: 'v' }],
          },
          ctx,
        );
        const text = result.content[0]?.text ?? '';
        if (text.includes('WASM not initialized') || text.includes('not initialized')) {
          throw new Error(`batch tool did not reach substitution: ${text.slice(0, 200)}`);
        }
        console.log(JSON.stringify({
          result: 'RESULT',
          caseName,
          ms: Math.round(performance.now() - startedCook),
          rejected: text.includes('"success": false') || text.includes('"success":false'),
        }));
        return;
      });
      return;
    case 'executor-cook':
      await withPlugin(async (plugin) => {
        const executor = plugin.getFormulaExecutor();
        if (!executor) throw new Error('formula executor was not created');
        const startedCook = performance.now();
        try {
          await executor.cook(tomlFormula(attackText('brace')), { [NESTED_NAME]: 'v' });
          console.log(JSON.stringify({
            result: 'RESULT',
            caseName,
            ms: Math.round(performance.now() - startedCook),
            rejected: false,
          }));
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          if (message.includes('not initialized')) {
            throw error;
          }
          console.log(JSON.stringify({
            result: 'RESULT',
            caseName,
            ms: Math.round(performance.now() - startedCook),
            rejected: true,
          }));
        }
      });
      return;
    default:
      throw new Error(`unknown case ${caseName}`);
  }

  console.log(JSON.stringify({
    result: 'RESULT',
    caseName,
    ms: Math.round(performance.now() - started),
    rejected: false,
  }));
}

const caseName = process.argv[2];
if (!caseName) {
  throw new Error('case name required');
}

run(caseName)
  .then(() => process.exit(0))
  .catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    console.log(JSON.stringify({ result: 'RESULT', caseName, ms: -1, rejected: false, error: message }));
    process.exit(1);
  });

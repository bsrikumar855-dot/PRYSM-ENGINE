// `prysm proxy ...` hands the process to the proxy entry point with the subcommand word removed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';

const CLI = resolve(import.meta.dirname, '../../src/cli/bin.ts');
const PROXY = resolve(import.meta.dirname, '../../src/proxy/bin.ts');
const run = (args: string[]) => spawnSync(process.execPath, args, { encoding: 'utf8', input: '', timeout: 30_000 });

test('prysm proxy behaves like the proxy entry point for bad arguments', () => {
  for (const args of [[], ['--policy', 'p', '--db', 'd'], ['--nope', '--', 'server'], ['--', 'server']]) {
    const viaCli = run([CLI, 'proxy', ...args]);
    const direct = run(['--no-warnings=ExperimentalWarning', PROXY, ...args]);
    assert.equal(viaCli.status, 2, JSON.stringify(args));
    assert.match(viaCli.stderr, /^prysm-proxy: /);
    assert.deepEqual([viaCli.status, viaCli.stderr, viaCli.stdout], [direct.status, direct.stderr, direct.stdout]);
  }
});

test('proxy is a subcommand only in first position, and help lists it', () => {
  const late = run([CLI, 'events', 'proxy']);
  assert.equal(late.status, 2);
  assert.ok(!late.stderr.includes('prysm-proxy'));
  assert.match(run([CLI, 'help']).stdout, /\n {2}proxy --policy <file>/);
});

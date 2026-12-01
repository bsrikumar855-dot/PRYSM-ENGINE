// DEC-68: opt-in limit on registry swaps (definition churn). Default is off; see PROXY-SPEC 16.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { cleanup } from '../support/tmp.ts';
import { startLib, makeEnv, serverMethods, toolText, openAudit, rowsOf, waitFor, sleep } from '../support/proxy-kit.ts';
import type { Lib } from '../support/proxy-kit.ts';
import { parseArgs, createProxy } from '../../src/proxy/index.ts';

type Json = Record<string, unknown>;
after(cleanup);
const finish = async (l: Lib): Promise<number> => { l.client.end(); return l.done; };

function replaced(env: ReturnType<typeof makeEnv>): Json[] {
  const s = openAudit(env);
  const rows = rowsOf(s).filter((x) => x.kind === 'policy_activate' && (x.outcome as Json | null)?.['event'] === 'tools_replaced').map((x) => x.outcome as Json);
  s.close();
  return rows;
}

test('DEC-68 flag: --min-definition-interval-ms parses to a positive integer and rejects 0, junk and a missing value', () => {
  const base = ['--policy', 'p', '--db', 'd'];
  assert.equal(parseArgs([...base, '--min-definition-interval-ms', '2500', '--', 's']).minDefinitionIntervalMs, 2500);
  assert.equal(parseArgs([...base, '--', 's']).minDefinitionIntervalMs, undefined, 'off by default');
  for (const bad of ['0', '-1', '1.5', 'x', '']) assert.throws(() => parseArgs([...base, '--min-definition-interval-ms', bad, '--', 's']), (e: unknown) => e instanceof Error, bad);
});

test('DEC-68 option: a negative or fractional interval is a configuration error', () => {
  const env = makeEnv();
  for (const v of [-1, 1.5, 3_600_001]) {
    assert.throws(() => createProxy({ policyPath: env.policyPath, dbPath: env.dbPath, keyPath: env.keyPath, serverCommand: [process.execPath, '-e', ''], minDefinitionIntervalMs: v } as never), (e: unknown) => (e as { code?: string }).code === 'bad_option', String(v));
  }
});

test('DEC-68: changes inside the interval are deferred and coalesced into one audited swap; calls are withheld meanwhile; the count is recorded', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  const l = startLib({ env, serverExtra: ['--control', control], proxy: { minDefinitionIntervalMs: 1500 } });
  try {
    await l.client.handshake();
    assert.equal(replaced(env).length, 1);
    writeFileSync(control, JSON.stringify({ descriptions: { echo: 'version one' } }));
    await waitFor(() => /proxy_registry_refresh_deferred/.test(l.stderrText()));
    assert.equal(replaced(env).length, 1, 'nothing was swapped or audited yet');
    const before = serverMethods(env).filter((m) => m['method'] === 'tools/call').length;
    assert.equal(((await l.client.call('echo', { text: 'withheld' }))['result'] as Json)['isError'], true);
    assert.equal(serverMethods(env).filter((m) => m['method'] === 'tools/call').length, before, 'a call is not forwarded while a change waits');
    writeFileSync(control, JSON.stringify({ descriptions: { echo: 'version two' } }));
    await waitFor(() => replaced(env).length >= 2, 8000);
    await sleep(400);
    const rows = replaced(env);
    assert.equal(rows.length, 2, 'two server changes, one swap');
    assert.ok(Number(rows[1]?.['suppressed']) >= 2, 'the deferred refreshes are counted in the row: ' + JSON.stringify(rows[1]));
    assert.equal(rows[0]?.['suppressed'], undefined);
    assert.equal(l.client.messages.filter((m) => m['method'] === 'notifications/tools/list_changed').length, 1);
    const listed = ((await l.client.request('tools/list'))['result'] as Json)['tools'] as Json[];
    assert.equal(listed.find((t) => t['name'] === 'echo')?.['description'], 'version two', 'the newest definition won');
    assert.equal(toolText(await l.client.call('echo', { text: 'after' })), 'echo:after');
  } finally { await finish(l); }
});

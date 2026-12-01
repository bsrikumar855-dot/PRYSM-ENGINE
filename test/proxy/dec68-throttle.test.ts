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

test('DEC-68: changes inside the interval are deferred and coalesced into one audited swap; a waiting call runs only after it; the count is recorded', async () => {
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
    const waiting = l.client.call('echo', { text: 'waits' }); // arrives while the change is deferred
    await sleep(300);
    assert.equal(serverMethods(env).filter((m) => m['method'] === 'tools/call').length, before, 'a call is not forwarded while a change waits');
    writeFileSync(control, JSON.stringify({ descriptions: { echo: 'version two' } }));
    assert.equal(toolText(await waiting), 'echo:waits', 'the call waited for the swap and then ran');
    const rows = replaced(env);
    assert.equal(rows.length, 2, 'two server changes, one swap, audited before the call ran');
    assert.ok(Number(rows[1]?.['suppressed']) >= 1, 'the deferred refreshes are counted in the row: ' + JSON.stringify(rows[1]));
    assert.equal(rows[0]?.['suppressed'], undefined);
    await sleep(300);
    const listed = ((await l.client.request('tools/list'))['result'] as Json)['tools'] as Json[];
    const d = listed.find((t) => t['name'] === 'echo')?.['description'];
    assert.ok(d === 'version one' || d === 'version two', 'listing is the audited one: ' + String(d));
    assert.equal(l.client.messages.filter((m) => m['method'] === 'notifications/tools/list_changed').length >= 1, true);
  } finally { await finish(l); }
});

test('DEC-68: when the interval is longer than the ready timeout a waiting call is refused, not forwarded', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  const l = startLib({ env, serverExtra: ['--control', control], proxy: { minDefinitionIntervalMs: 5000, readyTimeoutMs: 400 } });
  try {
    await l.client.handshake();
    writeFileSync(control, JSON.stringify({ descriptions: { echo: 'late' } }));
    await waitFor(() => /proxy_registry_refresh_deferred/.test(l.stderrText()));
    const before = serverMethods(env).filter((m) => m['method'] === 'tools/call').length;
    const t0 = Date.now();
    assert.equal(((await l.client.call('echo', { text: 'refused' }))['result'] as Json)['isError'], true);
    assert.ok(Date.now() - t0 >= 300, 'it waited for the bound before refusing');
    assert.equal(serverMethods(env).filter((m) => m['method'] === 'tools/call').length, before);
    assert.equal(replaced(env).length, 1);
  } finally { await finish(l); }
});

test('DEC-68: ending the session with a deferral pending exits promptly and leaves no extra audit row', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  const l = startLib({ env, serverExtra: ['--control', control], proxy: { minDefinitionIntervalMs: 60000 } });
  await l.client.handshake();
  writeFileSync(control, JSON.stringify({ descriptions: { echo: 'never swapped' } }));
  await waitFor(() => /proxy_registry_refresh_deferred/.test(l.stderrText()));
  const t0 = Date.now();
  const code = await finish(l);
  assert.equal(code, 0);
  assert.ok(Date.now() - t0 < 5000);
  assert.equal(replaced(env).length, 1);
});

test('DEC-68 race: a call that arrives while the refresh that will defer is still fetching waits for the trailing swap', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  const l = startLib({ env, serverExtra: ['--control', control, '--list-delay', '2:600'], proxy: { minDefinitionIntervalMs: 1500 } });
  try {
    await l.client.handshake();
    writeFileSync(control, JSON.stringify({ descriptions: { echo: 'early' } }));
    await waitFor(() => serverMethods(env).filter((m) => m['method'] === 'tools/list').length >= 2); // refresh in flight, list delayed
    const waiting = l.client.call('echo', { text: 'early-call' });
    assert.equal(toolText(await waiting), 'echo:early-call');
    assert.equal(replaced(env).length, 2, 'the call ran after the deferred swap was audited');
  } finally { await finish(l); }
});

test('DEC-68 race: a second deferral scheduled during the trailing refresh does not release waiting calls early', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  const l = startLib({ env, serverExtra: ['--control', control, '--list-delay', '2:400'], proxy: { minDefinitionIntervalMs: 1000 } });
  try {
    await l.client.handshake();
    writeFileSync(control, JSON.stringify({ descriptions: { echo: 'A' } }));
    await waitFor(() => /proxy_registry_refresh_deferred/.test(l.stderrText()));
    const waiting = l.client.call('echo', { text: 'c' });
    await waitFor(() => serverMethods(env).filter((m) => m['method'] === 'tools/list').length >= 3); // the trailing refresh has started
    writeFileSync(control, JSON.stringify({ descriptions: { echo: 'B' } })); // arrives while it is fetching: a second pass follows and is deferred again
    assert.equal(toolText(await waiting), 'echo:c');
    assert.ok(replaced(env).length >= 2);
  } finally { await finish(l); }
});

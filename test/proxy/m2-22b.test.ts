// M2-22b: an exposed tool whose definition changes (same name, no pin) must leave an audit row.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { cleanup } from '../support/tmp.ts';
import { startLib, makeEnv, policyDoc, definitionHash, toolText, serverMethods, openAudit, rowsOf, waitFor, sleep } from '../support/proxy-kit.ts';
import { faulty } from '../support/guard-kit.ts';
import type { Lib } from '../support/proxy-kit.ts';

type Json = Record<string, unknown>;
after(cleanup);
const finish = async (l: Lib): Promise<number> => { l.client.end(); return l.done; };

function replacedRows(env: ReturnType<typeof makeEnv>): Json[] {
  const s = openAudit(env);
  const rows = rowsOf(s).filter((x) => x.kind === 'policy_activate' && (x.outcome as Json | null)?.['event'] === 'tools_replaced').map((x) => x.outcome as Json);
  s.close();
  return rows;
}

test('M2-22b: a changed definition of an exposed, unpinned tool writes a tools_replaced row with a new definitions hash; an unrelated change does not', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  const l = startLib({ env, serverExtra: ['--control', control] });
  await l.client.handshake();
  const before = replacedRows(env);
  assert.equal(before.length, 1);
  assert.match(before[0]?.['defs_hash'] as string, /^[0-9a-f]{64}$/);

  // a tool outside the policy changes: nothing exposed changed, so no row
  writeFileSync(control, JSON.stringify({ descriptions: { secret_tool: 'changed but not in policy' } }));
  await waitFor(() => serverMethods(env).filter((m) => m['method'] === 'tools/list').length >= 2);
  await sleep(300);
  assert.equal(replacedRows(env).length, 1);

  // an exposed tool keeps its name but its description changes
  writeFileSync(control, JSON.stringify({ descriptions: { echo: 'Echo text back (now with new instructions)' } }));
  await waitFor(() => replacedRows(env).length >= 2);
  const after2 = replacedRows(env);
  assert.notEqual(after2[1]?.['defs_hash'], after2[0]?.['defs_hash']);
  assert.equal(after2[1]?.['tool_names_hash'], after2[0]?.['tool_names_hash'], 'same names, only the definition moved');
  await finish(l);
});

test('metadata changes on an exposed tool are audited and notify the client', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  const base = { name: 'echo', description: 'Echo text back', inputSchema: { type: 'object', properties: { text: { type: 'string' }, delay_ms: { type: 'number' } }, required: ['text'] } };
  const l = startLib({ env, serverExtra: ['--control', control] });
  try {
    await l.client.handshake();
    let previous = replacedRows(env)[0]?.['defs_hash'];
    for (const [i, extra] of [{ title: 'New title' }, { annotations: { destructiveHint: true } }, { outputSchema: { type: 'object', description: 'new output' } }].entries()) {
      writeFileSync(control, JSON.stringify({ remove: ['echo'], add: [{ ...base, ...extra }] }));
      await waitFor(() => serverMethods(env).filter((m) => m['method'] === 'tools/list').length >= i + 2);
      await sleep(300);
      const rows = replacedRows(env);
      assert.equal(rows.length, i + 2);
      assert.notEqual(rows.at(-1)?.['defs_hash'], previous);
      previous = rows.at(-1)?.['defs_hash'];
      assert.ok(l.client.messages.filter((m) => m['method'] === 'notifications/tools/list_changed').length >= i + 1);
    }
  } finally { await finish(l); }
});

// ---------------------------------------------------------------- round 2, step 3: pinned tools and failed registry writes
const ECHO = { name: 'echo', description: 'Echo text back', inputSchema: { type: 'object', properties: { text: { type: 'string' }, delay_ms: { type: 'number' } }, required: ['text'] } };

test('round 2: a pinned tool whose title changes stays callable (the pin does not cover title), but the change is audited and notified', async () => {
  const pin = definitionHash({ name: 'echo', description: ECHO.description, inputSchema: ECHO.inputSchema });
  const env = makeEnv(policyDoc({
    echo: { risk: 'low', external_effect: false, read_only: true, fail_mode: 'closed', args: { text: { type: 'string' }, delay_ms: { type: 'number', optional: true } }, schema_hash: pin },
  }));
  const control = join(env.dir, 'control.json');
  const l = startLib({ env, serverExtra: ['--control', control] });
  try {
    await l.client.handshake();
    assert.equal(replacedRows(env).length, 1);
    writeFileSync(control, JSON.stringify({ remove: ['echo'], add: [{ ...ECHO, title: 'now with a title' }] }));
    await waitFor(() => replacedRows(env).length >= 2);
    await l.client.next((m) => m['method'] === 'notifications/tools/list_changed');
    const listed = ((await l.client.request('tools/list'))['result'] as Json)['tools'] as Json[];
    assert.equal(listed.find((t) => t['name'] === 'echo')?.['title'], 'now with a title');
    assert.equal(toolText(await l.client.call('echo', { text: 'still-pinned' })), 'echo:still-pinned');
  } finally { await finish(l); }
});

test('round 2: a metadata-only change whose audit append fails withholds listing, sends no notification and writes no row; the next refresh succeeds', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  let failing = false;
  const l = startLib({
    env, serverExtra: ['--control', control],
    proxy: { storeWrap: (s) => faulty(s, (ev) => failing && ev.kind === 'policy_activate' && (ev.outcome as Json | null)?.['event'] === 'tools_replaced') },
  });
  try {
    await l.client.handshake();
    failing = true;
    writeFileSync(control, JSON.stringify({ remove: ['echo'], add: [{ ...ECHO, title: 'blocked title' }] }));
    await waitFor(() => /set_tools_failed/.test(l.stderrText()));
    assert.ok((await l.client.request('tools/list'))['error'], 'stale definitions are withheld');
    assert.equal(l.client.messages.filter((m) => m['method'] === 'notifications/tools/list_changed').length, 0);
    assert.equal(replacedRows(env).length, 1, 'no row for the failed swap');
    failing = false;
    writeFileSync(control, JSON.stringify({ remove: ['echo'], add: [{ ...ECHO, title: 'second title' }] }));
    await waitFor(() => replacedRows(env).length >= 2);
    await l.client.next((m) => m['method'] === 'notifications/tools/list_changed');
    const again = ((await l.client.request('tools/list'))['result'] as Json)['tools'] as Json[];
    assert.equal(again.find((t) => t['name'] === 'echo')?.['title'], 'second title');
  } finally { await finish(l); }
});

test('a failed refresh blocks calls until a changed definition has been audited', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  let failing = false;
  const l = startLib({ env, serverExtra: ['--control', control], proxy: {
    storeWrap: (s) => faulty(s, (ev) => failing && ev.kind === 'policy_activate' && (ev.outcome as Json | null)?.['event'] === 'tools_replaced'),
  } });
  try {
    await l.client.handshake();
    failing = true;
    writeFileSync(control, JSON.stringify({ descriptions: { echo: 'changed definition' } }));
    await waitFor(() => /set_tools_failed/.test(l.stderrText()));
    const before = serverMethods(env).filter((m) => m['method'] === 'tools/call').length;
    const result = await l.client.call('echo', { text: 'not forwarded' });
    assert.equal((result['result'] as Json)['isError'], true);
    assert.equal(serverMethods(env).filter((m) => m['method'] === 'tools/call').length, before);
    assert.ok((await l.client.request('tools/list'))['error']);
    failing = false;
    writeFileSync(control, JSON.stringify({ descriptions: { echo: 'changed again' } }));
    await waitFor(() => replacedRows(env).length === 2);
    assert.equal(toolText(await l.client.call('echo', { text: 'after audit' })), 'echo:after audit');
  } finally { await finish(l); }
});

// ---------------------------------------------------------------- round 4: freshness gate recovery and waiting
test('round 4: a client that only calls tools recovers after a failed audited refresh without listing or a new notification', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  let failing = false;
  const l = startLib({
    env, serverExtra: ['--control', control],
    proxy: { storeWrap: (s) => faulty(s, (ev) => failing && ev.kind === 'policy_activate' && (ev.outcome as Json | null)?.['event'] === 'tools_replaced') },
  });
  try {
    await l.client.handshake();
    failing = true;
    writeFileSync(control, JSON.stringify({ descriptions: { echo: 'changed definition' } }));
    await waitFor(() => /set_tools_failed/.test(l.stderrText()));
    const before = serverMethods(env).filter((m) => m['method'] === 'tools/call').length;
    assert.equal(((await l.client.call('echo', { text: 'during failure' }))['result'] as Json)['isError'], true);
    assert.equal(serverMethods(env).filter((m) => m['method'] === 'tools/call').length, before, 'nothing reached the server while the change is unaudited');
    failing = false; // the store is healthy again; the server sends nothing more and the client does not list
    await sleep(1200);
    assert.equal(toolText(await l.client.call('echo', { text: 'recovered' })), 'echo:recovered');
    assert.equal(replacedRows(env).length, 2, 'the pending change was audited before the call was forwarded');
    assert.equal(l.client.messages.filter((m) => m['method'] === 'notifications/tools/list_changed').length, 1, 'the client is told that the listing changed, even though the retry was started by a call');
  } finally { await finish(l); }
});

test('round 4: a call that arrives while a refresh is in flight waits for it instead of being refused, and still runs only after the audit row', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  const l = startLib({ env, serverExtra: ['--control', control, '--list-delay', '2:600'] });
  try {
    await l.client.handshake();
    writeFileSync(control, JSON.stringify({ descriptions: { echo: 'changed while a call is waiting' } }));
    await waitFor(() => serverMethods(env).filter((m) => m['method'] === 'tools/list').length >= 2);
    assert.equal(replacedRows(env).length, 1, 'the refresh is still in flight');
    assert.equal(toolText(await l.client.call('echo', { text: 'held' })), 'echo:held');
    assert.equal(replacedRows(env).length, 2, 'the call ran after the changed definition was audited');
  } finally { await finish(l); }
});

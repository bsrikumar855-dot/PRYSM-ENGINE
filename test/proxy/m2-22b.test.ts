// M2-22b: an exposed tool whose definition changes (same name, no pin) must leave an audit row.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { cleanup } from '../support/tmp.ts';
import { startLib, makeEnv, serverMethods, openAudit, rowsOf, waitFor, sleep } from '../support/proxy-kit.ts';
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

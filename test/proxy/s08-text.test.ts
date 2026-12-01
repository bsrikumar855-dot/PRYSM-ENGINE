// S-08: model-visible text from the server: initialize instructions dropped by default, tool text capped.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { makeEnv, startLib } from '../support/proxy-kit.ts';
import type { Lib } from '../support/proxy-kit.ts';
import { cleanup } from '../support/tmp.ts';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

after(cleanup);
type Json = Record<string, unknown>;
const finish = async (l: Lib): Promise<number> => { l.client.end(); return l.done; };

test('S-08: initialize instructions are dropped by default and reported on the sink', async () => {
  const l = startLib({ env: makeEnv() });
  const r = await l.client.request('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'c', version: '1' } });
  assert.equal((r['result'] as Json)['instructions'], undefined);
  await finish(l);
  assert.match(l.stderrText(), /"prysm":"proxy_instructions_dropped"/);
});

test('S-08: --forward-instructions passes them through (operator opt-in)', async () => {
  const l = startLib({ env: makeEnv(), proxy: { forwardInstructions: true } });
  const r = await l.client.request('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'c', version: '1' } });
  assert.equal((r['result'] as Json)['instructions'], 'fixture instructions');
  await finish(l);
});

test('S-08 / F10: initialize passes only protocolVersion, tools capability and capped serverInfo', async () => {
  const l = startLib({ env: makeEnv() });
  const r = await l.client.request('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'c', version: '1' } });
  assert.deepEqual(Object.keys(r['result'] as Json).sort(), ['capabilities', 'protocolVersion', 'serverInfo']);
  assert.deepEqual((r['result'] as Json)['serverInfo'], { name: 'fixture', version: '0' });
  await finish(l);
});

test('S-08 / F10: nested schema text is capped, the cut never splits a surrogate pair, oversize schemas are not listed', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  const emoji = String.fromCodePoint(0x1f600); // two UTF-16 units
  writeFileSync(control, JSON.stringify({
    descriptions: { echo: 'a'.repeat(4095) + emoji + 'tail' },
    add: [
      { name: 'deep_tool', description: 'd', inputSchema: { type: 'object', properties: { x: { type: 'string', description: 'x'.repeat(5000) } } } },
      { name: 'huge_tool', description: 'h', inputSchema: { type: 'object', properties: Object.fromEntries(Array.from({ length: 40 }, (_, i) => ['p' + i, { type: 'string', description: 'y'.repeat(2000) }])) } },
    ],
  }));
  const l = startLib({ env, serverExtra: ['--control', control], proxy: { listMode: 'show' } });
  const tools = (await l.client.handshake()) as unknown as Json[];
  const byName = (n: string): Json | undefined => tools.find((t) => t['name'] === n);
  const echo = byName('echo');
  assert.equal((echo?.['description'] as string).length, 4095, 'the cut lands before the surrogate pair, not inside it');
  const deep = byName('deep_tool');
  const xd = (((deep?.['inputSchema'] as Json)['properties'] as Json)['x'] as Json)['description'] as string;
  assert.equal(xd.length, 4096);
  assert.equal(byName('huge_tool'), undefined, 'a schema larger than 64 KiB after capping is not listed');
  await finish(l);
  assert.match(l.stderrText(), /"prysm":"proxy_tool_ignored","reason":"oversize","n":1/);
  assert.match(l.stderrText(), /"prysm":"proxy_tool_text_capped"/);
});

test('second review F / N5: over-long structural strings and keys hide the tool instead of being cut', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  writeFileSync(control, JSON.stringify({
    add: [
      { name: 'pattern_tool', description: 'p', inputSchema: { type: 'object', properties: { x: { type: 'string', pattern: '^' + 'a'.repeat(5000) + '$' } } } },
      { name: 'enum_tool', description: 'e', inputSchema: { type: 'object', properties: { x: { enum: ['b'.repeat(5000)] } } } },
      { name: 'key_tool', description: 'k', inputSchema: { type: 'object', properties: { ['k'.repeat(300)]: { type: 'string' } } } },
      { name: 'prose_tool', description: 'ok', inputSchema: { type: 'object', properties: { x: { type: 'string', title: 't'.repeat(5000) } } } },
    ],
  }));
  const l = startLib({ env, serverExtra: ['--control', control], proxy: { listMode: 'show' } });
  const names = (await l.client.handshake()).map((t) => t['name']);
  for (const n of ['pattern_tool', 'enum_tool', 'key_tool']) assert.equal(names.includes(n), false, n);
  assert.equal(names.includes('prose_tool'), true, 'prose (title/description) is shortened, not refused');
  await finish(l);
  assert.match(l.stderrText(), /"prysm":"proxy_tool_ignored","reason":"oversize","n":3/);
});

test('second review F: an invalid protocolVersion is refused, not replaced; a long server name is truncated', async () => {
  const bad = startLib({ env: makeEnv(), serverExtra: ['--bad-protocol'] });
  const r = await bad.client.request('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'c', version: '1' } });
  assert.ok(r['error'] !== undefined && r['result'] === undefined);
  await finish(bad);
  assert.match(bad.stderrText(), /"prysm":"proxy_initialize_refused","reason":"protocol_version"/);

  const long = startLib({ env: makeEnv(), serverExtra: ['--long-name'] });
  const r2 = await long.client.request('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'c', version: '1' } });
  assert.deepEqual((r2['result'] as Json)['serverInfo'], { name: 'n'.repeat(64), version: 'v?' });
  await finish(long);
});

test('review r1: an over-long string under enum / const / default hides the tool even when its inner key is called description', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  writeFileSync(control, JSON.stringify({
    add: [
      { name: 'enum_obj', description: 'e', inputSchema: { type: 'object', properties: { x: { enum: [{ description: 'q'.repeat(5000) }] } } } },
      { name: 'default_obj', description: 'd', inputSchema: { type: 'object', properties: { x: { default: { title: 'q'.repeat(5000) } } } } },
      { name: 'prose_ok', description: 'ok', inputSchema: { type: 'object', properties: { x: { type: 'string', description: 'q'.repeat(5000) } } } },
    ],
  }));
  const l = startLib({ env, serverExtra: ['--control', control], proxy: { listMode: 'show' } });
  const names = (await l.client.handshake()).map((t) => t['name']);
  for (const n of ['enum_obj', 'default_obj']) assert.equal(names.includes(n), false, n);
  assert.equal(names.includes('prose_ok'), true);
  await finish(l);
});

test('schema property names that resemble data keywords retain capped descriptions', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  writeFileSync(control, JSON.stringify({ add: [{ name: 'keyword_names', inputSchema: { type: 'object', properties: { default: { description: 'x'.repeat(5000) }, enum: { title: 'y'.repeat(5000) } } } }] }));
  const l = startLib({ env, serverExtra: ['--control', control], proxy: { listMode: 'show' } });
  try {
    const tools = await l.client.handshake();
    const t = tools.find((x) => x['name'] === 'keyword_names');
    assert.ok(t);
    const props = (t['inputSchema'] as Json)['properties'] as Json;
    assert.equal(((props['default'] as Json)['description'] as string).length, 4096);
    assert.equal(((props['enum'] as Json)['title'] as string).length, 4096);
  } finally { await finish(l); }
});

test('unknown schema keyword data is not shortened as prose', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  writeFileSync(control, JSON.stringify({ add: [{ name: 'extension_data', inputSchema: { type: 'object', 'x-custom': { description: 'z'.repeat(5000) } } }] }));
  const l = startLib({ env, serverExtra: ['--control', control], proxy: { listMode: 'show' } });
  try { assert.equal((await l.client.handshake()).some((x) => x['name'] === 'extension_data'), false); }
  finally { await finish(l); }
});

test('draft-07 tuple items: a long description on an item schema is shortened, not a reason to hide the tool', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  writeFileSync(control, JSON.stringify({ add: [{ name: 'tuple_tool', inputSchema: { type: 'object', properties: { p: { type: 'array', items: [{ type: 'string', description: 'w'.repeat(5000) }, { type: 'number' }] } } } }] }));
  const l = startLib({ env, serverExtra: ['--control', control], proxy: { listMode: 'show' } });
  try {
    const t = (await l.client.handshake()).find((x) => x['name'] === 'tuple_tool');
    assert.ok(t, 'tool is listed');
    const items = ((((t['inputSchema'] as Json)['properties'] as Json)['p'] as Json)['items']) as Json[];
    assert.equal((items[0]?.['description'] as string).length, 4096);
  } finally { await finish(l); }
});

test('round 2: draft-07 dependencies schemas keep capped descriptions; a long annotations.title is shortened; other long annotation data still hides the tool', async () => {
  const env = makeEnv();
  const control = join(env.dir, 'control.json');
  writeFileSync(control, JSON.stringify({
    add: [
      { name: 'dep_tool', inputSchema: { type: 'object', properties: { a: { type: 'string' }, b: { type: 'string' } }, dependencies: { a: { properties: { b: { description: 'd'.repeat(5000) } } }, b: ['a'] } } },
      { name: 'ann_title', inputSchema: { type: 'object' }, annotations: { title: 'T'.repeat(5000), readOnlyHint: true } },
      { name: 'ann_data', inputSchema: { type: 'object' }, annotations: { custom: 'C'.repeat(5000) } },
    ],
  }));
  const l = startLib({ env, serverExtra: ['--control', control], proxy: { listMode: 'show' } });
  try {
    const tools = await l.client.handshake();
    const dep = tools.find((x) => x['name'] === 'dep_tool');
    assert.ok(dep, 'dependencies schema with a long description is listed');
    const depSchema = ((dep['inputSchema'] as Json)['dependencies'] as Json)['a'] as Json;
    assert.equal((((depSchema['properties'] as Json)['b'] as Json)['description'] as string).length, 4096);
    assert.deepEqual(((dep['inputSchema'] as Json)['dependencies'] as Json)['b'], ['a']);
    const ann = tools.find((x) => x['name'] === 'ann_title');
    assert.ok(ann, 'long annotations.title is listed');
    assert.equal(((ann['annotations'] as Json)['title'] as string).length, 4096);
    assert.equal((ann['annotations'] as Json)['readOnlyHint'], true);
    assert.equal(tools.some((x) => x['name'] === 'ann_data'), false, 'other long annotation data is not cut: the tool is hidden');
  } finally { await finish(l); }
});

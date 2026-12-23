// Packs the package, installs the tarball into an empty directory and drives the installed command:
// `prysm help` through npm's bin shim, one MCP round trip through `prysm proxy`, then `prysm verify-chain`.
// Run with `npm run smoke:package` (npm sets npm_execpath, so no shell is needed on any OS).
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';

type Json = Record<string, unknown>;

const npmCli = process.env['npm_execpath'];
assert.ok(npmCli, 'run this through `npm run smoke:package`');
const repo = resolve(import.meta.dirname, '..');
const work = mkdtempSync(join(tmpdir(), 'prysm-package-'));

function node(args: string[], cwd: string): string {
  const r = spawnSync(process.execPath, args, { cwd, encoding: 'utf8', timeout: 180_000 });
  assert.equal(r.status, 0, `node ${args.join(' ')} failed:\n${r.stdout}\n${r.stderr}`);
  return r.stdout;
}

try {
  // 1. pack (runs prepack, so dist/ is built from the current sources)
  node([npmCli, 'pack', '--pack-destination', work], repo);
  const tarball = readdirSync(work).find((f) => f.endsWith('.tgz'));
  assert.ok(tarball, 'npm pack wrote no tarball');

  // 2. install into an empty project
  const app = join(work, 'app');
  mkdirSync(app);
  writeFileSync(join(app, 'package.json'), '{"private":true}\n');
  node([npmCli, 'install', '--no-audit', '--no-fund', join(work, tarball)], app);
  const installed = join(app, 'node_modules', 'prysm-engine');
  assert.deepEqual(readdirSync(installed).sort(), ['LICENSE', 'README.md', 'dist', 'package.json']);
  assert.deepEqual(readdirSync(join(app, 'node_modules')).filter((n) => !n.startsWith('.')), ['prysm-engine']);
  console.log('ok: installed, package holds only dist, README.md, LICENSE and package.json; no dependencies');

  // 3. `prysm help` through the shim npm created (a symlink, or prysm.cmd on Windows)
  assert.match(node([npmCli, 'exec', '--no', '--offline', '--', 'prysm', 'help'], app), /usage: prysm/);
  console.log('ok: prysm help');

  // 4. one round trip through the installed proxy, with the default key file checks
  const bin = join(installed, (JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8')) as { bin: { prysm: string } }).bin.prysm);
  const policy = join(work, 'policy.json');
  writeFileSync(policy, JSON.stringify({
    policy_schema_version: 1,
    name: 'package-smoke',
    mode: 'enforce',
    tools: {
      echo: { risk: 'low', external_effect: false, read_only: true, fail_mode: 'closed', args: { text: { type: 'string' } } },
      send_email: { risk: 'high', external_effect: true, read_only: false, fail_mode: 'closed', args: { to: { type: 'string' } } },
    },
    rules: [{ id: 'p.echo', effect: 'permit', reason_code: 'r_echo', match: { tools: ['echo'] } }],
  }));
  const db = join(work, 'audit.db');
  const server = [process.execPath, '--no-warnings=ExperimentalWarning', join(repo, 'test', 'support', 'mcp-server.ts'), '--dir', work];
  const proxy = spawn(process.execPath, [bin, 'proxy', '--policy', policy, '--db', db, '--', ...server], { cwd: app, stdio: ['pipe', 'pipe', 'pipe'] });
  let stderr = '';
  proxy.stderr.on('data', (d: Buffer) => { stderr += d.toString(); });
  const exited = new Promise<number | null>((done) => { proxy.on('exit', done); });
  const replies = new Map<unknown, (m: Json) => void>();
  createInterface({ input: proxy.stdout }).on('line', (line) => {
    const m = JSON.parse(line) as Json;
    replies.get(m['id'])?.(m);
  });
  const send = (m: Json): void => { proxy.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n'); };
  const request = (id: number, method: string, params: Json): Promise<Json> => new Promise((done, fail) => {
    const t = setTimeout(() => { fail(new Error(`no reply to ${method} (id ${id}); proxy stderr:\n${stderr}`)); }, 30_000);
    replies.set(id, (m) => { clearTimeout(t); done(m); });
    send({ id, method, params });
  });

  try {
    await request(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'smoke', version: '0' } });
    send({ method: 'notifications/initialized' });
    const list = (await request(2, 'tools/list', {}))['result'] as { tools: { name: string }[] };
    assert.ok(list.tools.some((t) => t.name === 'echo'), 'echo not listed');

    const allowed = (await request(3, 'tools/call', { name: 'echo', arguments: { text: 'hello' } }))['result'] as Json;
    assert.notEqual(allowed['isError'], true, `permitted call was refused: ${JSON.stringify(allowed)}`);
    assert.match(JSON.stringify(allowed['content']), /hello/);

    const blocked = (await request(4, 'tools/call', { name: 'send_email', arguments: { to: 'x@example.com' } }))['result'] as Json;
    assert.equal(blocked['isError'], true, 'call without a permit rule was not blocked');
  } finally {
    proxy.stdin.end();
  }
  assert.equal(await exited, 0, `proxy exit code; stderr:\n${stderr}`);
  const calls = readFileSync(join(work, 'calls.jsonl'), 'utf8').split('\n').filter((l) => l !== '').map((l) => (JSON.parse(l) as { tool: string }).tool);
  assert.deepEqual(calls, ['echo'], 'only the permitted call may reach the server');
  console.log('ok: proxy round trip (echo permitted, send_email blocked before the server)');

  assert.ok(existsSync(db), 'audit database missing');
  node([bin, 'verify-chain', '--db', db], app);
  console.log('ok: audit chain verifies');
} finally {
  rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}

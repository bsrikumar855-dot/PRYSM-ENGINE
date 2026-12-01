// DEC-53 as revised after the second review (N2 / C): the key-file principal comes from the process token, not the
// environment; M2-22a: OTHERDOM\<same name> is never taken for the current user on Windows.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { userInfo } from 'node:os';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { existsSync, unlinkSync } from 'node:fs';
import { openStore, currentAclUser, parseWhoami } from '../../src/store/index.ts';
import { tmpDir, cleanup, dbPath } from '../support/tmp.ts';

after(cleanup);

const aclOut = (kp: string, lines: string[]) =>
  [kp + ' ' + lines[0], ...lines.slice(1).map((l) => '                 ' + l), '', 'Successfully processed 1 files; Failed processing 0 files', ''].join('\r\n');

test('parseWhoami accepts exactly one "domain\\user","SID" line', () => {
  assert.deepEqual(parseWhoami('"host\\alice","S-1-5-21-1-2-3-1001"\r\n'), { name: 'host\\alice', sid: 'S-1-5-21-1-2-3-1001' });
  assert.deepEqual(parseWhoami('"azuread\\alice smith","S-1-12-1-11-22-33-44"'), { name: 'azuread\\alice smith', sid: 'S-1-12-1-11-22-33-44' });
  for (const bad of ['', 'alice', '"alice","S-1-5-21-1"', '"host\\alice","not-a-sid"', '"host\\alice","S-1-5-21-1"\n"x\\y","S-1-5-1"', '"a\\b\\c","S-1-5-1"']) {
    assert.equal(parseWhoami(bad), null, JSON.stringify(bad));
  }
});

test('Windows: the principal is the token user and does not follow USERDOMAIN or USERNAME', { skip: process.platform !== 'win32' }, () => {
  const fromToken = parseWhoami(spawnSync((process.env['SystemRoot'] ?? 'C:\\Windows') + '\\System32\\whoami.exe', ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8' }).stdout);
  assert.ok(fromToken !== null);
  const saved = { d: process.env['USERDOMAIN'], n: process.env['USERNAME'] };
  try {
    process.env['USERDOMAIN'] = 'OTHERDOM';
    process.env['USERNAME'] = 'mallory';
    assert.equal(currentAclUser(), fromToken.name);
    delete process.env['USERDOMAIN'];
    assert.equal(currentAclUser(), fromToken.name, 'no silent fallback to a bare name');
  } finally {
    if (saved.d === undefined) delete process.env['USERDOMAIN']; else process.env['USERDOMAIN'] = saved.d;
    if (saved.n === undefined) delete process.env['USERNAME']; else process.env['USERNAME'] = saved.n;
  }
});

test('Windows / M2-22a: a key whose only entry is OTHERDOM\\<same user name> is unprotected', { skip: process.platform !== 'win32' }, () => {
  const me = currentAclUser() as string;
  const bare = me.slice(me.indexOf('\\') + 1);
  assert.equal(bare.toLowerCase(), userInfo().username.toLowerCase());
  const keyPath = dbPath(tmpDir(), 'k.key');
  const other = openStore({ path: dbPath(tmpDir()), keyPath, aclReader: (kp) => aclOut(kp, ['OTHERDOM\\' + bare + ':(R,W)']) });
  assert.equal(other.keyProtection(), 'unprotected');
  other.close();
  const mine = openStore({ path: dbPath(tmpDir()), keyPath, aclReader: (kp) => aclOut(kp, [me.toUpperCase() + ':(R,W)']) });
  assert.equal(mine.keyProtection(), 'acl');
  mine.close();
});

test('Windows: the key the store creates can be deleted by its owner (DELETE is granted next to read and write)', { skip: process.platform !== 'win32' }, () => {
  const dir = tmpDir();
  const kp = join(dir, 'own.key');
  const s = openStore({ path: dbPath(dir), keyPath: kp });
  assert.equal(s.keyProtection(), 'acl');
  s.close();
  const out = spawnSync(join(process.env['SystemRoot'] ?? 'C:/Windows', 'System32', 'icacls.exe'), [kp], { encoding: 'utf8' }).stdout;
  assert.match(out, /\(R,W,D\)/, 'the owner entry carries D, so removing the key does not depend on rights over the parent directory');
});

test('Windows: one failed token lookup is not remembered for the life of the process', { skip: process.platform !== 'win32' }, () => {
  const mod = new URL('../../src/store/index.ts', import.meta.url).href;
  const realRoot = process.env['SystemRoot'] ?? 'C:/Windows';
  const script = `
    const { currentAclUser } = await import(${JSON.stringify(mod)});
    const good = process.env['SystemRoot'];
    process.env['SystemRoot'] = 'Z:' + String.fromCharCode(92) + 'nowhere';
    const first = currentAclUser();
    process.env['SystemRoot'] = good;
    const second = currentAclUser();
    console.log(JSON.stringify({ first, secondOk: typeof second === 'string' && second.includes(String.fromCharCode(92)) }));
  `;
  const r = spawnSync(process.execPath, ['--no-warnings', '--input-type=module', '-e', script], { encoding: 'utf8', env: { ...process.env, SystemRoot: realRoot } });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout.trim()), { first: null, secondOk: true });
});

test('Windows: on a directory where the owner has Modify but not delete-child, the created key can still be removed by its owner (DEC-59)', { skip: process.platform !== 'win32' }, () => {
  const sys32 = join(process.env['SystemRoot'] ?? 'C:/Windows', 'System32');
  const who = parseWhoami(spawnSync(join(sys32, 'whoami.exe'), ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8' }).stdout);
  assert.ok(who !== null);
  const dir = tmpDir();
  const icacls = (args: string[]): void => { assert.equal(spawnSync(join(sys32, 'icacls.exe'), args, { encoding: 'utf8' }).status, 0, args.join(' ')); };
  // only the owner, Modify (no Full control, so no delete-child): inheritance removed, inherited entries gone
  icacls([dir, '/inheritance:r', '/grant:r', '*' + who.sid + ':(OI)(CI)(M)']);
  try {
    const kp = join(dir, 'restricted.key');
    const s = openStore({ path: dbPath(dir), keyPath: kp });
    assert.equal(s.keyProtection(), 'acl');
    s.close();
    assert.ok(existsSync(kp));
    unlinkSync(kp); // EPERM with a (R,W) grant, see DEC-59
    assert.equal(existsSync(kp), false);
  } finally {
    icacls([dir, '/grant:r', '*' + who.sid + ':(OI)(CI)(F)']); // so cleanup() can remove the directory
  }
});

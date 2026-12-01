import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { rmSync } from 'node:fs';
import { openStore, StoreError } from '../../src/store/index.ts';
import { tmpDir, dbPath, cleanup } from '../support/tmp.ts';

after(cleanup);
const key = (n: number): Buffer => { const b = Buffer.alloc(32); b.writeUInt32BE(n, 28); return b; };
const a = key(50323), b = key(54260);
const digest = (x: Buffer): string => createHash('sha256').update(x).digest('hex');
const mismatch = (e: unknown): boolean => e instanceof StoreError && e.code === 'key_mismatch';
function sql(path: string, statement: string): void { const db = new DatabaseSync(path); try { db.exec(statement); } finally { db.close(); } }

test('colliding short key ids are refused on writable and supplied-key read-only opens', () => {
  assert.equal(digest(a).slice(0, 8), digest(b).slice(0, 8));
  assert.notEqual(digest(a), digest(b));
  const path = dbPath(tmpDir());
  openStore({ path, hmacKey: a }).close();
  assert.throws(() => openStore({ path, hmacKey: b }).close(), mismatch);
  assert.throws(() => openStore({ path, hmacKey: b, readOnly: true }).close(), mismatch);
  openStore({ path, hmacKey: a, readOnly: true }).close();
});

test('legacy short-only store migrates after successful writable key check', () => {
  const path = dbPath(tmpDir());
  openStore({ path, hmacKey: a }).close();
  sql(path, "DELETE FROM meta WHERE key='key_id_full'");
  openStore({ path, hmacKey: a }).close();
  assert.throws(() => openStore({ path, hmacKey: b }).close(), mismatch);
});

test('existing store missing key identity never silently generates a replacement key', () => {
  const path = dbPath(tmpDir());
  openStore({ path }).close();
  sql(path, "DELETE FROM meta WHERE key='key_id'");
  rmSync(path + '.key');
  assert.throws(() => openStore({ path }).close(), mismatch);
});

test('read-only supplied key is checked before keyed operations', () => {
  const path = dbPath(tmpDir());
  openStore({ path, hmacKey: a }).close();
  assert.throws(() => openStore({ path, hmacKey: Buffer.alloc(32, 9), readOnly: true }).close(), mismatch);
});

test('round 4: a refused open of a legacy store leaves its identity rows untouched (the upgrade is part of the open transaction); a tampered full id locks the store out instead of being replaced', () => {
  const path = dbPath(tmpDir());
  openStore({ path, hmacKey: a }).close();
  sql(path, "DELETE FROM meta WHERE key='key_id_full'");
  const metaOf = (): string => {
    const db = new DatabaseSync(path, { readOnly: true });
    try { return JSON.stringify(db.prepare("SELECT key, value FROM meta WHERE key LIKE 'key_id%' ORDER BY key").all()); } finally { db.close(); }
  };
  const legacy = metaOf();
  assert.doesNotMatch(legacy, /key_id_full/);
  assert.throws(() => openStore({ path, hmacKey: Buffer.alloc(32, 7) }).close(), mismatch);
  assert.equal(metaOf(), legacy, 'no full id was written by the refused open');
  openStore({ path, hmacKey: a }).close();
  assert.match(metaOf(), /key_id_full/);
  sql(path, "UPDATE meta SET value='not-a-digest' WHERE key='key_id_full'");
  assert.throws(() => openStore({ path, hmacKey: a }).close(), mismatch);
  assert.match(metaOf(), /not-a-digest/, 'the tampered value is not repaired silently');
});

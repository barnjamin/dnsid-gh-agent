import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { generateNoteKey, loadEd25519NoteSigner } from '../src/keys.mjs';
import {
  EMPTY_ROOT_HASH,
  buildInclusionProof,
  decodeEntryBundle,
  encodeEntryBundle,
  formatTileNumber,
  leafHash,
  merkleRoot,
  verifyInclusionProof,
} from '../src/merkle.mjs';
import { appendEntryToDir, initLogDir, verifyLogDir } from '../src/store.mjs';

test('empty root hash and tile number formatting match c2sp.org/tlog-tiles', () => {
  assert.equal(EMPTY_ROOT_HASH.toString('base64'), '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=');
  assert.equal(formatTileNumber(0), '000');
  assert.equal(formatTileNumber(67), '067');
  assert.equal(formatTileNumber(999), '999');
  assert.equal(formatTileNumber(1000), 'x001/000');
  assert.equal(formatTileNumber(1234067), 'x001/x234/067');
});

test('entry bundle round-trip encoding', () => {
  const entries = [Buffer.from('{"a":1}'), Buffer.from('hello'), Buffer.alloc(0)];
  const encoded = encodeEntryBundle(entries);
  const decoded = decodeEntryBundle(encoded);
  assert.equal(decoded.length, 3);
  for (let i = 0; i < entries.length; i++) {
    assert.deepEqual(decoded[i], entries[i]);
  }
});

test('inclusion proofs verify across uneven and power-of-2 tree sizes', () => {
  const sizes = [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 255, 256, 257];
  for (const n of sizes) {
    const leaves = Array.from({ length: n }, (_, i) => leafHash(Buffer.from(`leaf-${i}`)));
    const root = merkleRoot(leaves);
    const sampleIndexes = n <= 17 ? [...Array(n).keys()] : [0, 1, 127, 128, 254, 255, n - 1].filter((i) => i < n);
    for (const idx of sampleIndexes) {
      const proof = buildInclusionProof(leaves, idx);
      assert.equal(verifyInclusionProof(n, root, idx, leaves[idx], proof), true);
      assert.equal(verifyInclusionProof(n, root, idx, leafHash(Buffer.from('wrong')), proof), false);
    }
  }
});

test('multi-level tiles across 256-entry boundary and superseded partial cleanup', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dnsid-tlog-merkle-'));
  try {
    const origin = 'pages.dnsid-gh.com/tlog';
    const logGen = generateNoteKey(origin);
    const witGen = generateNoteKey(`witness.${origin}`);
    const logSigner = loadEd25519NoteSigner(logGen.skey, origin);
    const witnessSigner = loadEd25519NoteSigner(witGen.skey, `witness.${origin}`);

    initLogDir({
      dir: tmp,
      logPrefix: 'https://pages.dnsid-gh.com/tlog',
      scope: 'public',
      logSigner,
      witnessSigner,
      timestampSec: 1780000000,
    });

    for (let i = 0; i < 258; i++) {
      await appendEntryToDir({
        dir: tmp,
        entryBytes: Buffer.from(`entry-${i}`),
        logSigner,
        witnessSigner,
        timestampSec: 1780000000 + i,
        allowRaw: true,
      });
    }

    // Level 0 full tile 000 + partial 001.p/2; Level 1 partial 000.p/1
    assert.ok(fs.existsSync(path.join(tmp, 'tile/0/000')));
    assert.ok(!fs.existsSync(path.join(tmp, 'tile/0/000.p')));
    assert.ok(fs.existsSync(path.join(tmp, 'tile/0/001.p/2')));
    assert.ok(!fs.existsSync(path.join(tmp, 'tile/0/001.p/1')));
    assert.ok(fs.existsSync(path.join(tmp, 'tile/1/000.p/1')));
    assert.ok(fs.existsSync(path.join(tmp, 'tile/entries/000')));
    assert.ok(fs.existsSync(path.join(tmp, 'tile/entries/001.p/2')));

    const verified = await verifyLogDir(tmp, { nowSec: 1780001000 });
    assert.equal(verified.treeSize, 258);

    // Tampering with level-1 tile fails verification
    const l1Path = path.join(tmp, 'tile/1/000.p/1');
    const orig = fs.readFileSync(l1Path);
    const bad = Buffer.from(orig);
    bad[0] ^= 0xff;
    fs.writeFileSync(l1Path, bad);
    await assert.rejects(() => verifyLogDir(tmp, { nowSec: 1780001000 }), /parent tile|hash tile|root/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

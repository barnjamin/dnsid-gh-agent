import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  generateStreamID,
  prepareEvent,
  signPreparedEvent,
} from '../src/dnsid.mjs';
import {
  generateNoteKey,
  loadEd25519NoteSigner,
  loadPrivateKey,
} from '../src/keys.mjs';
import {
  appendEntryToDir,
  cosignCheckpointInDir,
  initLogDir,
  verifyLogDir,
} from '../src/store.mjs';

function makePrivateJwk(type = 'ed25519', kid = undefined) {
  const pair =
    type === 'ed25519'
      ? crypto.generateKeyPairSync('ed25519')
      : crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = pair.privateKey.export({ format: 'jwk' });
  jwk.use = 'sig';
  jwk.alg = type === 'ed25519' ? 'EdDSA' : 'ES256';
  if (kid) jwk.kid = kid;
  return loadPrivateKey(JSON.stringify(jwk));
}

test('full DNSid lifecycle: ISSUANCE -> DELEGATION -> KEY_ROTATION (ES256) -> RETIREMENT', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dnsid-tlog-life-'));
  try {
    const origin = 'pages.dnsid-gh.com/tlog';
    const logPrefix = 'https://pages.dnsid-gh.com/tlog';
    const opKey1 = makePrivateJwk('ed25519', 'op-1');
    const opKey2 = makePrivateJwk('p256', 'op-2-es256');
    const entityKey = makePrivateJwk('ed25519', 'ek-1');
    const witGen = generateNoteKey(`witness.${origin}`);

    // Operational key signs the tlog checkpoints
    const logSigner = loadEd25519NoteSigner(
      JSON.stringify({ ...opKey1.privateKey.export({ format: 'jwk' }), kid: opKey1.kid, alg: 'EdDSA', use: 'sig' }),
      origin
    );
    const witnessSigner = loadEd25519NoteSigner(witGen.skey, `witness.${origin}`);

    // Reject overlapping log + witness key
    assert.throws(
      () =>
        initLogDir({
          dir: tmp,
          logPrefix,
          scope: 'public',
          logSigner,
          witnessSigner: logSigner,
          timestampSec: 1780000000,
        }),
      /distinct/
    );

    // Reject public scope without witness
    assert.throws(
      () => initLogDir({ dir: tmp, logPrefix, scope: 'public', logSigner, timestampSec: 1780000000 }),
      /witness/
    );

    initLogDir({
      dir: tmp,
      logPrefix,
      scope: 'public',
      logSigner,
      witnessSigner,
      timestampSec: 1780000000,
    });

    const streamId = generateStreamID();
    const ref = { scope: 'public', logPrefix, streamId };

    // 1. ISSUANCE (bilateral: ae + op)
    const issuance = {
      expectedFqdn: 'pages.dnsid-gh.com', expectedGovernanceId: 'dnsid-gh.com',
      entityKey: entityKey.publicJwk, operationalKey: opKey1.publicJwk,
    };
    const issPrep = prepareEvent({
      type: 'ISSUANCE',
      ref,
      fqdn: 'pages.dnsid-gh.com',
      ts: 1780000010,
      gi: 'dnsid-gh.com',
      ek: entityKey.publicJwk,
      ku: opKey1.publicJwk,
    });
    const issHalf = await signPreparedEvent(issPrep.signedBytes, 'ae', entityKey, issuance);
    assert.deepEqual(issHalf.missingRoles, ['op']);
    const issFull = await signPreparedEvent(issHalf.bytes, 'op', opKey1, issuance);
    assert.deepEqual(issFull.missingRoles, []);

    const r0 = await appendEntryToDir({
      dir: tmp,
      entryBytes: issFull.bytes,
      logSigner,
      witnessSigner,
      timestampSec: 1780000015,
    });
    assert.equal(r0.index, 0);
    assert.equal(r0.validation.head.status, 'ACTIVE');

    // Duplicate logical ISSUANCE rejected
    await assert.rejects(
      () =>
        appendEntryToDir({
          dir: tmp,
          entryBytes: issFull.bytes,
          logSigner,
          witnessSigner,
          timestampSec: 1780000016,
        }),
      /duplicate logical event/
    );

    // 2. DELEGATION (entity signed)
    const head0 = r0.validation.head;
    const delPrep = prepareEvent({
      type: 'DELEGATION',
      ref,
      fqdn: 'pages.dnsid-gh.com',
      ts: 1780000020,
      chain: {
        sequence: head0.nextSeq,
        previousEventId: head0.lastEventId,
        previousStateHash: head0.stateHash,
      },
      delegatee: 'worker.dnsid-gh.com',
      scope: 'read:profile',
      expiry: 1790000000,
    });
    const delFull = await signPreparedEvent(delPrep.signedBytes, 'ae', entityKey);
    const r1 = await appendEntryToDir({
      dir: tmp,
      entryBytes: delFull.bytes,
      logSigner,
      witnessSigner,
      timestampSec: 1780000025,
    });
    assert.equal(r1.index, 1);

    // 3. KEY_ROTATION to P-256 ES256 key (prev_op + new_op)
    const head1 = r1.validation.head;
    const rotPrep = prepareEvent({
      type: 'KEY_ROTATION',
      ref,
      fqdn: 'pages.dnsid-gh.com',
      ts: 1780000030,
      chain: {
        sequence: head1.nextSeq,
        previousEventId: head1.lastEventId,
        previousStateHash: head1.stateHash,
      },
      prevThumb: head1.operationalThumb,
      newKu: opKey2.publicJwk,
    });
    const rotHalf = await signPreparedEvent(rotPrep.signedBytes, 'prev_op', opKey1);
    const rotFull = await signPreparedEvent(rotHalf.bytes, 'new_op', opKey2, { previousOperationalKey: opKey1.publicJwk });
    const r2 = await appendEntryToDir({
      dir: tmp,
      entryBytes: rotFull.bytes,
      logSigner,
      witnessSigner,
      timestampSec: 1780000035,
    });
    assert.equal(r2.index, 2);
    assert.equal(r2.validation.head.operationalThumb, opKey2.thumbprint);

    // Timestamp regression rejected
    const head2 = r2.validation.head;
    const badTs = await signPreparedEvent(
      prepareEvent({
        type: 'RETIREMENT',
        ref,
        fqdn: 'pages.dnsid-gh.com',
        ts: 1780000029,
        chain: {
          sequence: head2.nextSeq,
          previousEventId: head2.lastEventId,
          previousStateHash: head2.stateHash,
        },
      }).signedBytes,
      'ae',
      entityKey
    );
    await assert.rejects(
      () =>
        appendEntryToDir({
          dir: tmp,
          entryBytes: badTs.bytes,
          logSigner,
          witnessSigner,
          timestampSec: 1780000040,
        }),
      /timestamp regressed/
    );

    // 4. RETIREMENT (terminal)
    const retFull = await signPreparedEvent(
      prepareEvent({
        type: 'RETIREMENT',
        ref,
        fqdn: 'pages.dnsid-gh.com',
        ts: 1780000040,
        chain: {
          sequence: head2.nextSeq,
          previousEventId: head2.lastEventId,
          previousStateHash: head2.stateHash,
        },
      }).signedBytes,
      'ae',
      entityKey
    );
    const r3 = await appendEntryToDir({
      dir: tmp,
      entryBytes: retFull.bytes,
      logSigner,
      witnessSigner,
      timestampSec: 1780000045,
    });
    assert.equal(r3.index, 3);
    assert.equal(r3.validation.head.status, 'RETIRED');

    // Event after terminal state rejected
    const head3 = r3.validation.head;
    const postTerminal = await signPreparedEvent(
      prepareEvent({
        type: 'REVOCATION',
        ref,
        fqdn: 'pages.dnsid-gh.com',
        ts: 1780000050,
        chain: {
          sequence: head3.nextSeq,
          previousEventId: head3.lastEventId,
          previousStateHash: head3.stateHash,
        },
        reason: 'cessationOfOperation',
      }).signedBytes,
      'ae',
      entityKey
    );
    await assert.rejects(
      () =>
        appendEntryToDir({
          dir: tmp,
          entryBytes: postTerminal.bytes,
          logSigner,
          witnessSigner,
          timestampSec: 1780000055,
        }),
      /terminal/
    );

    // Verify freshness & cosign refresh
    await assert.rejects(
      () => verifyLogDir(tmp, { nowSec: 1780005000, maxAgeSec: 600 }),
      /stale checkpoint/
    );
    await cosignCheckpointInDir({ dir: tmp, witnessSigner, timestampSec: 1780004900 });
    const verified = await verifyLogDir(tmp, { nowSec: 1780005000, maxAgeSec: 600 });
    assert.equal(verified.treeSize, 4);
    assert.equal(verified.streams.length, 1);
    assert.equal(verified.streams[0].status, 'RETIRED');
    assert.equal(verified.streams[0].events.length, 4);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { jwkThumbprint } from '../src/keys.mjs';

const CLI = path.resolve(import.meta.dirname, '..', 'tlog');

function runTlog(args, cwd, env = {}) {
  return execFileSync(process.execPath, [CLI, ...args], {
    cwd,
    env: { ...process.env, ...env },
    encoding: 'utf8',
  });
}

test('end-to-end CLI workflow with git commits and external keys', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'dnsid-cli-work-'));
  const repoDir = path.join(work, 'repo');
  const keysDir = path.join(work, 'keys');
  try {
    fs.mkdirSync(path.join(repoDir, 'docs/.well-known'), { recursive: true });
    fs.mkdirSync(keysDir, { recursive: true });

    // Create operational Ed25519 key (matching docs/.well-known/jwks.json) + entity key
    const opPair = crypto.generateKeyPairSync('ed25519');
    const opPrivJwk = { ...opPair.privateKey.export({ format: 'jwk' }), use: 'sig', alg: 'EdDSA' };
    opPrivJwk.kid = jwkThumbprint(opPrivJwk);
    const { d: _d1, ...opPubJwk } = opPrivJwk;

    const entityPair = crypto.generateKeyPairSync('ed25519');
    const entityPrivJwk = { ...entityPair.privateKey.export({ format: 'jwk' }), use: 'sig', alg: 'EdDSA' };
    entityPrivJwk.kid = jwkThumbprint(entityPrivJwk);
    const { d: _d2, ...entityPubJwk } = entityPrivJwk;

    const op2Pair = crypto.generateKeyPairSync('ed25519');
    const op2PrivJwk = { ...op2Pair.privateKey.export({ format: 'jwk' }), use: 'sig', alg: 'EdDSA' };
    op2PrivJwk.kid = jwkThumbprint(op2PrivJwk);

    fs.writeFileSync(path.join(repoDir, 'docs/CNAME'), 'pages.dnsid-gh.com\n');
    fs.writeFileSync(path.join(repoDir, 'docs/.nojekyll'), '');
    fs.writeFileSync(path.join(repoDir, 'docs/.well-known/jwks.json'), JSON.stringify({ keys: [opPubJwk] }, null, 2));

    const opKeyFile = path.join(keysDir, 'op.jwk.json');
    const opKeyPem = path.join(keysDir, 'op.pem');
    const entityKeyFile = path.join(keysDir, 'entity.jwk.json');
    const entityPubFile = path.join(keysDir, 'entity.pub.json');
    const op2KeyFile = path.join(keysDir, 'op2.jwk.json');
    const witnessKeyFile = path.join(keysDir, 'witness.key');

    fs.writeFileSync(opKeyFile, JSON.stringify(opPrivJwk), { mode: 0o600 });
    fs.writeFileSync(opKeyPem, opPair.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
    fs.writeFileSync(entityKeyFile, JSON.stringify(entityPrivJwk), { mode: 0o600 });
    fs.writeFileSync(entityPubFile, JSON.stringify(entityPubJwk));
    fs.writeFileSync(op2KeyFile, JSON.stringify(op2PrivJwk), { mode: 0o600 });

    // Initialize git repo
    execFileSync('git', ['init'], { cwd: repoDir });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repoDir });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repoDir });
    execFileSync('git', ['add', 'docs'], { cwd: repoDir });
    execFileSync('git', ['commit', '-m', 'Initial site'], { cwd: repoDir });

    // Refuse keygen inside repo
    assert.throws(() => runTlog(['keygen', '--out', path.join(repoDir, 'docs/bad.key')], repoDir));

    // Derive vkey without private key
    const vkeyOut = runTlog(['vkey'], repoDir).trim();
    assert.ok(vkeyOut.startsWith('pages.dnsid-gh.com/tlog+'));

    // Generate witness key outside repo
    const kgOut = runTlog(['keygen', '--out', witnessKeyFile, '--role', 'witness'], repoDir);
    assert.match(kgOut, /witness\.pages\.dnsid-gh\.com\/tlog\+/);

    // Init log using PEM operational key + witness key, committing directly
    runTlog(['init', '--log-key', opKeyPem, '--witness-key', witnessKeyFile, '--ts', '1780000000', '--commit'], repoDir);
    assert.ok(fs.existsSync(path.join(repoDir, 'docs/tlog/checkpoint')));
    assert.ok(fs.existsSync(path.join(repoDir, 'docs/tlog/dnsid-policy')));
    assert.ok(fs.existsSync(path.join(repoDir, 'docs/tlog/dnsid-trust-profile')));

    // Prepare ISSUANCE, sign separately with entity & operational keys, append & commit
    const issFile = path.join(work, 'issuance.json');
    runTlog(['prepare', 'issuance', '--gi', 'dnsid-gh.com', '--ek', entityPubFile, '--ts', '1780000010', '--out', issFile], repoDir);
    runTlog(['sign', '--in', issFile, '--role', 'ae', '--key', entityKeyFile, '--gi', 'dnsid-gh.com'], repoDir);
    runTlog(['sign', '--in', issFile, '--role', 'op', '--key', opKeyFile, '--gi', 'dnsid-gh.com', '--ek', entityPubFile], repoDir);
    const app0 = runTlog(
      ['append', '--in', issFile, '--log-key', opKeyFile, '--witness-key', witnessKeyFile, '--ts', '1780000015', '--commit'],
      repoDir
    );
    assert.match(app0, /appended entry index 0 \(tree size 1\)/);

    // Prepare KEY_ROTATION auto-deriving chain from docs/tlog/, sign inline, append & commit
    const rotFile = path.join(work, 'rotation.json');
    runTlog(
      [
        'prepare',
        'key-rotation',
        '--prev-op-key',
        opKeyFile,
        '--new-op-key',
        op2KeyFile,
        '--ts',
        '1780000020',
        '--out',
        rotFile,
      ],
      repoDir
    );
    const app1 = runTlog(
      ['append', '--in', rotFile, '--log-key', opKeyFile, '--witness-key', witnessKeyFile, '--ts', '1780000025', '--commit'],
      repoDir
    );
    assert.match(app1, /appended entry index 1 \(tree size 2\)/);

    // Refresh witness cosignature & commit
    runTlog(['cosign', '--witness-key', witnessKeyFile, '--ts', '1780000100', '--commit'], repoDir);

    // Verify & inspect
    const verOut = runTlog(['verify', '--now', '1780000200', '--max-age', '300'], repoDir);
    assert.match(verOut, /^OK pages\.dnsid-gh\.com\/tlog \(scope=public, size=2,/);
    const insp = JSON.parse(runTlog(['inspect', '--json'], repoDir));
    assert.equal(insp.tree_size, 2);
    assert.equal(insp.streams.length, 1);
    assert.equal(insp.streams[0].status, 'ACTIVE');
    assert.equal(insp.streams[0].events.length, 2);

    // Confirm git log captured all commits cleanly
    const logLines = execFileSync('git', ['log', '--oneline'], { cwd: repoDir, encoding: 'utf8' })
      .trim()
      .split('\n');
    assert.equal(logLines.length, 5);
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
});

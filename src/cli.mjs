import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { createC2spTlogVerificationRegistry } from '@dnsid-ai/log-c2sp-tlog';
import { createNodeIdentityVerifier } from '@dnsid-ai/sdk/node';
import path from 'node:path';
import {
  generateStreamID,
  normalizeFQDN,
  parseReference,
  prepareEvent,
  signPreparedEvent,
  validateLogPrefix,
} from './dnsid.mjs';
import {
  NOTE_ALG_ED25519,
  base64UrlDecode,
  formatNoteVerifierKey,
  loadEd25519NoteSigner,
  loadPrivateKey,
  loadPublicJWKFile,
  writeNoteKeyFile,
} from './keys.mjs';
import {
  appendEntryToDir,
  cosignCheckpointInDir,
  initLogDir,
  readLogMetadata,
  verifyLogDir,
} from './store.mjs';

function defaultDomain(cwd = process.cwd()) {
  const cname = path.join(cwd, 'docs', 'CNAME');
  if (fs.existsSync(cname)) {
    const val = fs.readFileSync(cname, 'utf8').trim();
    if (val) return val;
  }
  return 'agent.dnsid-gh.com';
}

function parseFlags(args) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      positionals.push(...args.slice(i + 1));
      break;
    }
    if (/^--witness-(url|vkey)(=|$)/.test(arg)) {
      const [key] = arg.slice(2).split('=');
      const value = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : args[++i];
      if (!value || value.startsWith('--') || /\s/.test(value)) throw new Error('invalid --' + key);
      (flags[key] ??= []).push(value);
    } else if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq >= 0) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = args[i + 1];
        if (next === undefined || next.startsWith('--')) {
          flags[key] = true;
        } else {
          flags[key] = next;
          i++;
        }
      }
    } else {
      positionals.push(arg);
    }
  }
  return { flags, positionals };
}

function readInputBytes(fileFlag) {
  if (!fileFlag || fileFlag === '-') {
    return fs.readFileSync(0);
  }
  return fs.readFileSync(fileFlag);
}

function writeOutput(outFlag, bytes) {
  if (!outFlag || outFlag === '-') {
    process.stdout.write(bytes);
    return;
  }
  fs.mkdirSync(path.dirname(path.resolve(outFlag)), { recursive: true });
  fs.writeFileSync(outFlag, bytes);
}

function isInsideDir(targetPath, dirPath) {
  // Resolve symlinks even when the output directory does not exist yet.
  function resolveExisting(p) {
    if (fs.existsSync(p)) return fs.realpathSync(p);
    return path.join(resolveExisting(path.dirname(p)), path.basename(p));
  }
  const rel = path.relative(resolveExisting(path.resolve(dirPath)), resolveExisting(path.resolve(targetPath)));
  return rel === '' || (rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel));
}

function gitCommitDir(dir, message, cwd = process.cwd()) {
  execFileSync('git', ['add', '--', dir], { cwd, stdio: 'inherit' });
  const status = execFileSync('git', ['diff', '--cached', '--name-only', '--', dir], { cwd, encoding: 'utf8' }).trim();
  if (!status) {
    return false;
  }
  execFileSync('git', ['commit', '-m', message, '--', dir], { cwd, stdio: 'inherit' });
  return true;
}

function loadOptionalExpectedOpJwk(jwksPath, kid = null) {
  if (!jwksPath || !fs.existsSync(jwksPath)) return null;
  return loadPublicJWKFile(jwksPath, kid);
}

function resolveLogKeySource(flags) {
  return flags['log-key'] || flags['op-key'] || process.env.DNSID_OP_KEY || null;
}

function resolveWitnessKeySource(flags) {
  return flags['witness-key'] || process.env.TLOG_WITNESS_KEY || null;
}

function cmdVKey(flags, cwd) {
  const domain = flags.domain || defaultDomain(cwd);
  const logPrefix = flags.prefix || `https://${domain}/tlog`;
  const origin = flags.origin || validateLogPrefix(logPrefix, flags.scope || 'public');
  const jwksPath = flags.jwks || path.join(cwd, 'docs', '.well-known', 'jwks.json');
  const jwk = loadPublicJWKFile(jwksPath, flags.kid || null);
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') {
    throw new Error('vkey: C2SP tlog checkpoint key requires an Ed25519 key in jwks.json');
  }
  const rawPub = base64UrlDecode(jwk.x);
  const vkey = formatNoteVerifierKey(origin, rawPub, NOTE_ALG_ED25519);
  process.stdout.write(vkey + '\n');
}

function cmdKeygen(flags, cwd) {
  const out = flags.out;
  if (!out) {
    throw new Error('keygen: --out <path> is required (keep private keys outside this repository)');
  }
  const docsDir = path.join(cwd, 'docs');
  if (isInsideDir(out, docsDir)) {
    throw new Error('keygen: refusing to write a private key inside docs/');
  }
  if (!flags['allow-in-repo'] && isInsideDir(out, cwd)) {
    throw new Error('keygen: refusing to write a private key inside the repository (store outside repo, e.g. ~/.config/dnsid-tlog/)');
  }
  const domain = flags.domain || defaultDomain(cwd);
  const logPrefix = flags.prefix || `https://${domain}/tlog`;
  const origin = validateLogPrefix(logPrefix, flags.scope || 'public');
  const role = flags.role || 'witness';
  const name = flags.name || (role === 'witness' ? `witness.${origin}` : origin);
  const generated = writeNoteKeyFile(out, name);
  console.log(`wrote private key: ${path.resolve(out)} (mode 0600)`);
  console.log(`name: ${generated.name}`);
  if (role === 'witness') {
    console.log(`witness vkey (cosignature/v1): ${generated.cosigVKey}`);
  } else {
    console.log(`log vkey (signed-note): ${generated.logVKey}`);
  }
}

async function cmdInit(flags, cwd) {
  const domain = flags.domain || defaultDomain(cwd);
  const scope = flags.scope || 'public';
  const logPrefix = flags.prefix || `https://${domain}/tlog`;
  const dir = flags.dir || path.join(cwd, 'docs', 'tlog');
  const jwksPath = flags.jwks || path.join(cwd, 'docs', '.well-known', 'jwks.json');
  const origin = validateLogPrefix(logPrefix, scope);

  const logKeySource = resolveLogKeySource(flags);
  if (!logKeySource) {
    throw new Error('init: --log-key <dnsid-operational-private-key> (or DNSID_OP_KEY) is required');
  }
  const expectedOpJwk = loadOptionalExpectedOpJwk(jwksPath, flags.kid || null);
  const logSigner = loadEd25519NoteSigner(logKeySource, origin, {
    kid: flags.kid || null,
    expectedPublicJwk: expectedOpJwk,
  });

  if (expectedOpJwk && !flags['allow-key-mismatch']) {
    const expectedPub = base64UrlDecode(expectedOpJwk.x);
    if (!logSigner.rawPub.equals(expectedPub)) {
      throw new Error(
        `init: log key public key does not match ${jwksPath} (pass --allow-key-mismatch to override)`
      );
    }
  }

  let witnessSigner = null;
  const witnessKeySource = resolveWitnessKeySource(flags);
  const witnessName = flags['witness-name'] || `witness.${origin}`;
  if (witnessKeySource) {
    if (!fs.existsSync(witnessKeySource) && flags['generate-witness']) {
      if (isInsideDir(witnessKeySource, cwd)) {
        throw new Error('init: refusing to generate witness private key inside the repository');
      }
      writeNoteKeyFile(witnessKeySource, witnessName);
    }
    witnessSigner = loadEd25519NoteSigner(witnessKeySource, witnessName);
  }

  const ts = flags.ts !== undefined ? Number(flags.ts) : Math.floor(Date.now() / 1000);
  const result = await initLogDir({
    dir,
    logPrefix,
    scope,
    logSigner,
    witnessSigner,
    witnessLabel: flags['witness-label'] || 'self',
    witnessUrls: flags['witness-url'],
    witnessKeys: flags['witness-vkey'],
    threshold: flags.threshold === undefined ? null : Number(flags.threshold),
    timestampSec: ts,
    force: Boolean(flags.force),
  });

  console.log(`initialized DNSid c2sp-tlog at ${dir}`);
  console.log(`origin: ${result.origin}`);
  console.log(`scope: ${result.scope}`);
  console.log(`log vkey: ${logSigner.logVKey}`);
  if (witnessSigner) {
    console.log(`witness vkey: ${witnessSigner.cosigVKey}`);
  }
  if (flags.commit) {
    gitCommitDir(dir, flags.message || `Initialize DNSid c2sp-tlog at ${result.origin}`, cwd);
  }
}

async function cmdPrepare(positionals, flags, cwd) {
  const kindArg = (positionals[0] || '').toLowerCase();
  const typeMap = {
    issuance: 'ISSUANCE',
    'key-rotation': 'KEY_ROTATION',
    rotation: 'KEY_ROTATION',
    revocation: 'REVOCATION',
    retirement: 'RETIREMENT',
    delegation: 'DELEGATION',
    migration: 'MIGRATION',
  };
  const type = typeMap[kindArg];
  if (!type) {
    throw new Error(`prepare: expected event type (issuance, key-rotation, revocation, retirement, delegation, migration)`);
  }

  const dir = flags.dir || path.join(cwd, 'docs', 'tlog');
  const domain = normalizeFQDN(flags.fqdn || flags.domain || defaultDomain(cwd));
  let scope = flags.scope || null;
  let logPrefix = flags.prefix || null;
  let existingStreams = [];

  if (fs.existsSync(path.join(dir, 'checkpoint'))) {
    const verified = await verifyLogDir(dir, { nowSec: Math.floor(Date.now() / 1000) + 3600 });
    scope = scope || verified.scope;
    logPrefix = logPrefix || verified.logPrefix;
    existingStreams = verified.streams;
  } else {
    scope = scope || 'public';
    logPrefix = logPrefix || `https://${defaultDomain(cwd)}/tlog`;
  }

  let ref;
  if (flags.lr) {
    ref = parseReference(flags.lr);
  } else if (type === 'ISSUANCE') {
    const streamId = flags['stream-id'] || generateStreamID();
    ref = { scope, logPrefix, streamId };
  } else {
    const matching = existingStreams.filter((s) => s.fqdn === domain && !s.terminal);
    if (matching.length === 1) {
      ref = matching[0].ref;
    } else if (matching.length === 0) {
      throw new Error(`prepare: no active stream found for ${domain} in ${dir}; pass --lr`);
    } else {
      throw new Error(`prepare: multiple active streams found for ${domain}; specify --lr`);
    }
  }

  const currentStream = existingStreams.find((s) => s.lr === (ref.lr || `c2sp-tlog:${ref.scope}:${ref.logPrefix}#${ref.streamId}`));
  let chain = null;
  if (type !== 'ISSUANCE' && !(type === 'MIGRATION' && !currentStream)) {
    if (flags.seq !== undefined) {
      chain = {
        sequence: Number(flags.seq),
        previousEventId: flags['prev-event-id'],
        previousStateHash: flags['prev-state-hash'],
      };
    } else if (currentStream) {
      chain = {
        sequence: currentStream.nextSeq,
        previousEventId: currentStream.lastEventId,
        previousStateHash: currentStream.stateHash,
      };
    } else {
      throw new Error(`prepare: cannot derive chain metadata for ${type} without existing stream or --seq/--prev-event-id/--prev-state-hash`);
    }
  }

  const ts = flags.ts !== undefined ? Number(flags.ts) : Math.floor(Date.now() / 1000);
  const jwksPath = flags.jwks || path.join(cwd, 'docs', '.well-known', 'jwks.json');

  const opts = { type, ref, fqdn: domain, ts, chain };
  if (type === 'ISSUANCE') {
    opts.gi = flags.gi || flags['governance-id'];
    if (!opts.gi) throw new Error('prepare issuance: --gi <governance-id> is required');
    if (flags.ek) {
      opts.ek = loadPublicJWKFile(flags.ek, flags['entity-kid'] || null);
    } else if (flags['entity-key'] || process.env.DNSID_ENTITY_KEY) {
      opts.ek = loadPrivateKey(flags['entity-key'] || process.env.DNSID_ENTITY_KEY, { kid: flags['entity-kid'] || null }).publicJwk;
    } else {
      throw new Error('prepare issuance: --ek <entity-public-jwk> or --entity-key <private-key> is required');
    }
    if (flags.ku) {
      opts.ku = loadPublicJWKFile(flags.ku, flags['op-kid'] || null);
    } else if (fs.existsSync(jwksPath)) {
      opts.ku = loadPublicJWKFile(jwksPath, flags['op-kid'] || null);
    } else if (flags['op-key'] || process.env.DNSID_OP_KEY) {
      opts.ku = loadPrivateKey(flags['op-key'] || process.env.DNSID_OP_KEY, { kid: flags['op-kid'] || null }).publicJwk;
    } else {
      throw new Error('prepare issuance: --ku <op-public-jwk> or docs/.well-known/jwks.json is required');
    }
  } else if (type === 'KEY_ROTATION') {
    opts.prevThumb = flags['prev-thumb'] || currentStream?.operationalThumb;
    if (flags['new-ku']) {
      opts.newKu = loadPublicJWKFile(flags['new-ku'], flags['new-op-kid'] || null);
    } else if (flags['new-op-key']) {
      opts.newKu = loadPrivateKey(flags['new-op-key'], { kid: flags['new-op-kid'] || null }).publicJwk;
    } else {
      throw new Error('prepare key-rotation: --new-ku <jwk-file> or --new-op-key <private-key> is required');
    }
  } else if (type === 'REVOCATION') {
    opts.reason = flags.reason;
    if (!opts.reason) throw new Error('prepare revocation: --reason <keyCompromise|policyViolation|superseded|cessationOfOperation> is required');
  } else if (type === 'DELEGATION') {
    opts.delegatee = flags.delegatee;
    opts.scope = flags['delegation-scope'] || flags['del-scope'];
    opts.expiry = flags.expiry !== undefined ? Number(flags.expiry) : null;
  } else if (type === 'MIGRATION') {
    opts.prevLr = flags['prev-lr'];
    opts.newLr = flags['new-lr'];
    opts.prevRef = flags['prev-ref'];
  }

  const prepared = prepareEvent(opts);
  const context = {
    lr: prepared.reference.lr, expectedFqdn: domain, expectedGovernanceId: opts.gi,
    entityKey: opts.ek, operationalKey: opts.ku, previousOperationalKey: currentStream?.operationalKey,
  };
  let bytes = prepared.signedBytes;

  const inlineSigs = [
    ['ae', flags['entity-key'] || (flags['sign-env'] ? process.env.DNSID_ENTITY_KEY : null), flags['entity-kid'] || null],
    ['op', flags['op-key'] || (flags['sign-env'] ? process.env.DNSID_OP_KEY : null), flags['op-kid'] || null],
    ['prev_op', flags['prev-op-key'], flags['prev-op-kid'] || null],
    ['new_op', flags['new-op-key'], flags['new-op-kid'] || null],
  ];
  for (const [role, keySrc, kid] of inlineSigs) {
    if (!keySrc || !prepared.requiredRoles.includes(role)) continue;
    const loaded = loadPrivateKey(keySrc, { kid });
    if (role === 'prev_op') context.previousOperationalKey = loaded.publicJwk;
    const signed = await signPreparedEvent(bytes, role, loaded, context);
    bytes = signed.bytes;
  }

  writeOutput(flags.out, bytes);
  if (flags.out && flags.out !== '-') {
    console.error(`prepared ${type} event for ${prepared.envelope.lr}`);
    console.error(`event_id: ${prepared.eventId}`);
    console.error(`wrote: ${flags.out}`);
  }
}

async function cmdSign(flags, cwd) {
  const role = flags.role;
  const keySrc = flags.key;
  if (!role || !keySrc) {
    throw new Error('sign: --role <ae|op|prev_op|new_op> and --key <key-file> are required');
  }
  const input = readInputBytes(flags.in);
  const loaded = loadPrivateKey(keySrc, { kid: flags.kid || null });
  const jwks = flags.ku || flags.jwks || path.join(cwd, 'docs', '.well-known', 'jwks.json');
  const signed = await signPreparedEvent(input, role, loaded, {
    lr: flags.lr,
    expectedFqdn: normalizeFQDN(flags.fqdn || flags.domain || defaultDomain(cwd)),
    expectedGovernanceId: flags.gi || flags['governance-id'],
    entityKey: flags.ek ? loadPublicJWKFile(flags.ek, flags['entity-kid']) : undefined,
    operationalKey: role === 'ae' && fs.existsSync(jwks) ? loadPublicJWKFile(jwks, flags['op-kid']) : undefined,
    previousOperationalKey: flags['prev-ku'] ? loadPublicJWKFile(flags['prev-ku'], flags['prev-op-kid']) : undefined,
  });
  const outPath = flags.out || (flags.in && flags.in !== '-' ? flags.in : '-');
  writeOutput(outPath, signed.bytes);
  if (outPath !== '-') {
    console.error(`signed role ${role} (kid=${loaded.kid})`);
    if (signed.missingRoles.length > 0) {
      console.error(`remaining signatures required: ${signed.missingRoles.join(', ')}`);
    } else {
      console.error('all required signatures present');
    }
  }
}

async function cmdAppend(flags, cwd) {
  const dir = flags.dir || path.join(cwd, 'docs', 'tlog');
  const meta = readLogMetadata(dir);
  const logKeySource = resolveLogKeySource(flags);
  if (!logKeySource) {
    throw new Error('append: --log-key <dnsid-operational-private-key> (or DNSID_OP_KEY) is required');
  }
  const jwksPath = flags.jwks || path.join(cwd, 'docs', '.well-known', 'jwks.json');
  const expectedOpJwk = loadOptionalExpectedOpJwk(jwksPath, flags.kid || null);
  const logSigner = loadEd25519NoteSigner(logKeySource, meta.origin, {
    kid: flags.kid || null,
    expectedPublicJwk: expectedOpJwk,
  });

  const witnessKeySource = resolveWitnessKeySource(flags);
  const witnessName = flags['witness-name'] || `witness.${meta.origin}`;
  const witnessSigner = witnessKeySource ? loadEd25519NoteSigner(witnessKeySource, witnessName) : null;

  const entryBytes = readInputBytes(flags.in);
  const ts = flags.ts !== undefined ? Number(flags.ts) : Math.floor(Date.now() / 1000);
  const result = await appendEntryToDir({
    witnessUrls: flags['witness-url'],
    dir,
    entryBytes,
    logSigner,
    witnessSigner,
    timestampSec: ts,
    keepPartials: Boolean(flags['keep-partials']),
    allowRaw: Boolean(flags.raw),
  });

  console.log(`appended entry index ${result.index} (tree size ${result.size})`);
  console.log(`root hash: ${result.rootHash.toString('base64')}`);
  if (result.validation) {
    const ev = result.validation.candidate.payload;
    console.log(`event: ${ev.type} fqdn=${ev.fqdn} seq=${ev.seq} lr=${ev.lr}`);
    console.log(`final ref: ${ev.lr}@${result.index}`);
  }
  if (flags.commit) {
    const evType = result.validation ? result.validation.candidate.payload.type : 'ENTRY';
    const msg = flags.message || `Append ${evType} #${result.index} to ${meta.origin} (size ${result.size})`;
    gitCommitDir(dir, msg, cwd);
  }
}

async function cmdCosign(flags, cwd) {
  const dir = flags.dir || path.join(cwd, 'docs', 'tlog');
  const meta = readLogMetadata(dir);
  const witnessKeySource = resolveWitnessKeySource(flags);
  if (!witnessKeySource && !flags['witness-url']) {
    throw new Error('cosign: --witness-key <witness-key-file> (or TLOG_WITNESS_KEY) is required');
  }
  const witnessName = flags['witness-name'] || `witness.${meta.origin}`;
  const witnessSigner = witnessKeySource ? loadEd25519NoteSigner(witnessKeySource, witnessName) : null;
  const ts = flags.ts !== undefined ? Number(flags.ts) : Math.floor(Date.now() / 1000);
  const res = await cosignCheckpointInDir({ witnessUrls: flags['witness-url'], dir, witnessSigner, timestampSec: ts });
  console.log(`cosigned checkpoint for ${meta.origin} (size ${res.verified.checkpoint.size}, time ${res.verified.witnessTimeSec})`);
  if (flags.commit) {
    gitCommitDir(dir, flags.message || `Refresh witness cosignature for ${meta.origin}`, cwd);
  }
}

async function cmdVerify(flags, cwd) {
  const dir = flags.dir || path.join(cwd, 'docs', 'tlog');
  const maxAgeSec = flags['max-age'] !== undefined ? Number(flags['max-age']) : 0;
  const clockSkewSec = flags['clock-skew'] !== undefined ? Number(flags['clock-skew']) : 0;
  const nowSec = flags.now !== undefined ? Number(flags.now) : Math.floor(Date.now() / 1000);
  const res = await verifyLogDir(dir, {
    nowSec,
    maxAgeSec,
    clockSkewSec,
    filterFqdn: flags.fqdn || null,
    filterLr: flags.lr || null,
  });
  if (res.nonLifecycleIndexes.length > 0 && !flags['allow-raw']) {
    throw new Error(
      `verify: found ${res.nonLifecycleIndexes.length} non-DNSid entry(ies) (first at index ${res.nonLifecycleIndexes[0].index}: ${res.nonLifecycleIndexes[0].error})`
    );
  }
  if (flags.published) {
    const active = res.streams.filter(s => !s.terminal);
    if (!active.length) throw new Error('verify: no active local stream to check against DNS');
    const checkpointMaxAge = (maxAgeSec || 1800) * 1000;
    for (const trust of [{ policyUrl: res.logPrefix + '/dnsid-policy' }, { discovery: true, maxBundleLifetimeMs: checkpointMaxAge }]) {
      const logRegistry = await createC2spTlogVerificationRegistry({ ...trust, checkpointMaxAge });
      const verifier = await createNodeIdentityVerifier({}, { logRegistry });
      for (const { fqdn, lr } of active) {
        const identity = await verifier.verifyDomain(fqdn);
        if (identity.record.lr !== lr) throw new Error(`DNS does not name the local stream ${lr}`);
        await identity.verifyNonRevocation();
        console.log(`SDK verified ${fqdn} (discovery=${!!trust.discovery})`);
      }
    }
  }
  console.log(`OK ${res.origin} (scope=${res.scope}, size=${res.treeSize}, root=${res.rootHashB64})`);
  if (res.witnessTimeSec !== null) {
    console.log(`witness timestamp: ${res.witnessTimeSec} (${new Date(res.witnessTimeSec * 1000).toISOString()})`);
  }
  console.log(`verified streams: ${res.streams.length}`);
  for (const s of res.streams) {
    console.log(
      `  ${s.lr} fqdn=${s.fqdn} status=${s.status} events=${s.events.length} op_thumb=${s.operationalThumb}`
    );
  }
}

async function cmdInspect(flags, cwd) {
  const dir = flags.dir || path.join(cwd, 'docs', 'tlog');
  const res = await verifyLogDir(dir, {
    nowSec: Math.floor(Date.now() / 1000) + 3600,
    filterFqdn: flags.fqdn || null,
    filterLr: flags.lr || null,
  });
  const summary = {
    origin: res.origin,
    scope: res.scope,
    log_prefix: res.logPrefix,
    tree_size: res.treeSize,
    root_hash: res.rootHashB64,
    witness_time: res.witnessTimeSec,
    streams: res.streams.map((s) => ({
      lr: s.lr,
      fqdn: s.fqdn,
      governance_id: s.governanceId,
      status: s.status,
      next_seq: s.nextSeq,
      last_event_id: s.lastEventId,
      state_hash: s.stateHash,
      entity_thumb: s.entityThumb,
      operational_thumb: s.operationalThumb,
      events: s.events.map((e) => ({
        index: e.index,
        seq: e.payload.seq,
        type: e.payload.type,
        ts: e.payload.ts,
        event_id: e.eventId,
      })),
    })),
  };
  if (flags.json) {
    console.log(JSON.stringify(summary, null, 2));
    return;
  }
  console.log(`Origin:     ${summary.origin}`);
  console.log(`Scope:      ${summary.scope}`);
  console.log(`Prefix:     ${summary.log_prefix}`);
  console.log(`Tree size:  ${summary.tree_size}`);
  console.log(`Root hash:  ${summary.root_hash}`);
  if (summary.witness_time !== null) {
    console.log(`Witnessed:  ${new Date(summary.witness_time * 1000).toISOString()} (${summary.witness_time})`);
  }
  if (summary.streams.length === 0) {
    console.log('Streams:    (none)');
    return;
  }
  console.log('Streams:');
  for (const s of summary.streams) {
    console.log(`  - ${s.lr}`);
    console.log(`    fqdn=${s.fqdn} status=${s.status} gi=${s.governance_id} op_thumb=${s.operational_thumb}`);
    for (const e of s.events) {
      console.log(`      [${e.index}] seq=${e.seq} ${e.type} ts=${e.ts} id=${e.event_id}`);
    }
  }
}

function usage() {
  return `Usage: ./tlog <command> [options]

Commands:
  vkey      Derive C2SP log verifier key from docs/.well-known/jwks.json
  keygen    Generate an Ed25519 note key outside the repository (--out <path>)
  init      Initialize docs/tlog/ (checkpoint, dnsid-policy, dnsid-trust-profile)
  prepare   Build a canonical DNSid lifecycle event (issuance|key-rotation|revocation|retirement|delegation|migration)
  sign      Add a lifecycle signature role (ae|op|prev_op|new_op) to a prepared event
  append    Validate and append a signed event to docs/tlog/ (updates tiles + checkpoint)
  cosign    Refresh witness cosignature timestamp on docs/tlog/checkpoint
  verify    Offline-verify policy, trust profile, checkpoint, tiles, bundles, and lifecycle chains
            --published also verifies active identities via DNS and HTTPS using dnsid-ts
  inspect   Display current checkpoint and verified lifecycle streams

  Remote witnesses: repeat --witness-url PREFIX on init, append and cosign.
  On init, supply matching --witness-vkey KEY flags and optional --threshold N.

Environment variables:
  DNSID_OP_KEY       Default path to the DNSid operational Ed25519 private key (JWK/JWKS/PEM/note)
  DNSID_ENTITY_KEY   Default path to the DNSid entity private key (JWK/JWKS/PEM)
  TLOG_WITNESS_KEY   Default path to the witness Ed25519 note private key
`;
}

export async function runCLI(argv = process.argv.slice(2), cwd = process.cwd()) {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') {
    process.stdout.write(usage());
    return;
  }
  const { flags, positionals } = parseFlags(rest);
  if (['init', 'append', 'cosign'].includes(cmd)) {
    const dir = path.resolve(flags.dir || path.join(cwd, 'docs', 'tlog'));
    fs.mkdirSync(dir, { recursive: true });
    const lock = path.join(dir, '.writer-lock');
    fs.mkdirSync(lock);
    try {
      const write = { init: cmdInit, append: cmdAppend, cosign: cmdCosign }[cmd];
      await write(flags, cwd);
      return;
    } finally {
      fs.rmdirSync(lock);
    }
  }
  switch (cmd) {
    case 'vkey':
      cmdVKey(flags, cwd);
      break;
    case 'keygen':
      cmdKeygen(flags, cwd);
      break;
    case 'prepare':
      return cmdPrepare(positionals, flags, cwd);
    case 'sign':
      return cmdSign(flags, cwd);
    case 'verify':
      return cmdVerify(flags, cwd);
    case 'inspect':
      return cmdInspect(flags, cwd);
    default:
      throw new Error(`unknown command ${JSON.stringify(cmd)}\n\n${usage()}`);
  }
}

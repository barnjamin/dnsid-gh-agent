import fs from 'node:fs';
import path from 'node:path';
import {
  buildTrustProfile,
  parseLifecycleEntry,
  parseTrustProfile,
  replayStream,
  validateCandidateAppend,
  validateLogPrefix,
} from './dnsid.mjs';
import {
  EMPTY_ROOT_HASH,
  HASH_SIZE,
  TILE_WIDTH,
  computeTileLevels,
  decodeEntryBundle,
  encodeEntryBundle,
  entryBundleRelativePath,
  leafHash,
  merkleRoot,
  tileRelativePath,
  verifyTilesAndComputeRoot,
} from './merkle.mjs';
import {
  addCosignatureToCheckpoint,
  buildSignedCheckpoint,
  formatPolicyDocument,
  parsePolicyDocument,
  verifyCheckpointWithPolicy,
} from './note.mjs';

function writeFileAtomic(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmp, data);
  fs.renameSync(tmp, filePath);
}

function removeEmptyParent(dirPath, stopAt) {
  let cur = dirPath;
  const root = path.resolve(stopAt);
  while (path.resolve(cur) !== root && path.resolve(cur).startsWith(root + path.sep)) {
    try {
      const entries = fs.readdirSync(cur);
      if (entries.length === 0) {
        fs.rmdirSync(cur);
        cur = path.dirname(cur);
      } else {
        break;
      }
    } catch {
      break;
    }
  }
}

export function readLogMetadata(dir) {
  const policyPath = path.join(dir, 'dnsid-policy');
  const profilePath = path.join(dir, 'dnsid-trust-profile');
  const checkpointPath = path.join(dir, 'checkpoint');
  if (!fs.existsSync(policyPath) || !fs.existsSync(profilePath) || !fs.existsSync(checkpointPath)) {
    throw new Error(`store: ${dir} is not an initialized DNSid c2sp-tlog directory`);
  }
  const policyText = fs.readFileSync(policyPath, 'utf8');
  const profileText = fs.readFileSync(profilePath, 'utf8');
  const checkpointText = fs.readFileSync(checkpointPath, 'utf8');

  const profile = parseTrustProfile(profileText);
  const policy = parsePolicyDocument(policyText);
  if (profile.tlog_policy !== policyText) {
    throw new Error('store: dnsid-policy does not match dnsid-trust-profile.tlog_policy');
  }
  return {
    dir,
    policyText,
    policy,
    profileText,
    profile,
    checkpointText,
    origin: profile.origin,
    scope: profile.scope,
    logPrefix: profile.log_prefix,
  };
}

/**
 * Initialize a new DNSid c2sp-tlog directory with size-0 checkpoint,
 * dnsid-policy, and dnsid-trust-profile.
 */
export function initLogDir({
  dir,
  logPrefix,
  scope = 'public',
  logSigner,
  witnessSigner = null,
  witnessLabel = 'self',
  witnessUrl = null,
  timestampSec = Math.floor(Date.now() / 1000),
  force = false,
}) {
  const origin = validateLogPrefix(logPrefix, scope);
  if (logSigner.name !== origin) {
    throw new Error(`store: log signer name ${JSON.stringify(logSigner.name)} does not match origin ${JSON.stringify(origin)}`);
  }
  if (scope === 'public' && !witnessSigner) {
    throw new Error('store: public scope requires a distinct witness signer (--witness-key)');
  }
  if (witnessSigner && witnessSigner.rawPub.equals(logSigner.rawPub)) {
    throw new Error('store: log key and witness key must have distinct Ed25519 public keys');
  }
  const checkpointPath = path.join(dir, 'checkpoint');
  if (fs.existsSync(checkpointPath) && !force) {
    throw new Error(`store: ${dir} already initialized (checkpoint exists); pass --force only for a brand new log`);
  }

  const witnesses = witnessSigner
    ? [{ label: witnessLabel, vkey: witnessSigner.cosigVKey, url: witnessUrl }]
    : [];
  const policyText = formatPolicyDocument(logSigner.logVKey, witnesses);
  const profile = buildTrustProfile({
    scope,
    logPrefix,
    policyDocument: policyText,
    bundleVerifierKeys: [],
  });
  const checkpointText = buildSignedCheckpoint({
    origin,
    size: 0,
    rootHash: EMPTY_ROOT_HASH,
    logSigner,
    witnessSigner,
    timestampSec,
  });

  fs.mkdirSync(dir, { recursive: true });
  writeFileAtomic(path.join(dir, 'dnsid-policy'), policyText);
  writeFileAtomic(path.join(dir, 'dnsid-trust-profile'), JSON.stringify(profile, null, 2) + '\n');
  writeFileAtomic(checkpointPath, checkpointText);

  return {
    dir,
    origin,
    scope,
    logPrefix,
    policyText,
    profile,
    checkpointText,
  };
}

/**
 * Read all entry bundles covering [0, treeSize) and verify each entry against level-0 hash tiles.
 */
export function readAllEntriesVerified(dir, treeSize) {
  const entries = [];
  const leafHashes = [];
  for (let bundleIndex = 0; entries.length < treeSize; bundleIndex++) {
    const width = Math.min(TILE_WIDTH, treeSize - entries.length);
    const bundlePath = path.join(dir, entryBundleRelativePath(bundleIndex, width));
    if (!fs.existsSync(bundlePath)) {
      throw new Error(`store: missing entry bundle ${entryBundleRelativePath(bundleIndex, width)}`);
    }
    const decoded = decodeEntryBundle(fs.readFileSync(bundlePath));
    if (decoded.length !== width) {
      throw new Error(`store: entry bundle ${bundleIndex} has ${decoded.length} entries, expected ${width}`);
    }
    const l0Path = path.join(dir, tileRelativePath(0, bundleIndex, width));
    if (!fs.existsSync(l0Path)) {
      throw new Error(`store: missing level-0 hash tile ${tileRelativePath(0, bundleIndex, width)}`);
    }
    const l0Bytes = fs.readFileSync(l0Path);
    if (l0Bytes.length !== width * HASH_SIZE) {
      throw new Error(`store: level-0 hash tile ${bundleIndex} length ${l0Bytes.length}, expected ${width * HASH_SIZE}`);
    }
    for (let i = 0; i < decoded.length; i++) {
      const h = leafHash(decoded[i]);
      const tileHash = l0Bytes.subarray(i * HASH_SIZE, (i + 1) * HASH_SIZE);
      if (!h.equals(tileHash)) {
        throw new Error(`store: entry ${entries.length} hash mismatch with level-0 tile`);
      }
      entries.push(decoded[i]);
      leafHashes.push(h);
    }
  }
  return { entries, leafHashes };
}

/**
 * Append a validated DNSid lifecycle entry (or raw bytes when allowRaw=true) to `dir`.
 * Updates entry bundle, all affected Merkle tile levels, cleans up superseded partial tiles,
 * and writes a new signed+cosigned checkpoint.
 */
export function appendEntryToDir({
  dir,
  entryBytes,
  logSigner,
  witnessSigner = null,
  timestampSec = Math.floor(Date.now() / 1000),
  keepPartials = false,
  allowRaw = false,
}) {
  const buf = Buffer.isBuffer(entryBytes) ? entryBytes : Buffer.from(entryBytes);
  const meta = readLogMetadata(dir);
  const verifiedCp = verifyCheckpointWithPolicy(meta.checkpointText, meta.origin, meta.policy, {
    scope: meta.scope,
    nowSec: timestampSec + 60,
  });
  if (!verifiedCp.logVerifier.rawPub.equals(logSigner.rawPub)) {
    throw new Error('store: provided log signing key does not match dnsid-policy log key');
  }
  if (meta.policy.witnessQuorum > 0 && !witnessSigner) {
    throw new Error('store: policy requires witness cosignature (--witness-key)');
  }

  const oldSize = verifiedCp.checkpoint.size;
  const { entries, leafHashes } = readAllEntriesVerified(dir, oldSize);
  const oldRoot = merkleRoot(leafHashes);
  if (!oldRoot.equals(verifiedCp.checkpoint.hash)) {
    throw new Error('store: existing tiles do not match current checkpoint root hash');
  }

  let validation = null;
  if (!allowRaw) {
    const parsed = parseLifecycleEntry(buf, { requireAllSigs: true });
    if (parsed.ref.origin !== meta.origin || parsed.ref.logPrefix !== meta.logPrefix || parsed.ref.scope !== meta.scope) {
      throw new Error(
        `store: entry lr (${parsed.ref.lr}) does not match log (${meta.scope}:${meta.logPrefix})`
      );
    }
    validation = validateCandidateAppend(entries, buf);
  }

  const newIndex = oldSize;
  const newSize = oldSize + 1;
  const newEntries = [...entries, buf];
  const newLeafHashes = [...leafHashes, leafHash(buf)];

  // 1. Write updated entry bundle for the rightmost level-0 tile
  const bundleIndex = Math.floor(newIndex / TILE_WIDTH);
  const newBundleWidth = newSize - bundleIndex * TILE_WIDTH;
  const bundleSlice = newEntries.slice(bundleIndex * TILE_WIDTH, bundleIndex * TILE_WIDTH + newBundleWidth);
  const newBundleRel = entryBundleRelativePath(bundleIndex, newBundleWidth);
  writeFileAtomic(path.join(dir, newBundleRel), encodeEntryBundle(bundleSlice));

  if (!keepPartials && newBundleWidth > 1) {
    const prevBundleRel = entryBundleRelativePath(bundleIndex, newBundleWidth - 1);
    const prevBundleFull = path.join(dir, prevBundleRel);
    if (fs.existsSync(prevBundleFull)) {
      fs.unlinkSync(prevBundleFull);
      removeEmptyParent(path.dirname(prevBundleFull), dir);
    }
  }

  // 2. Recompute and write affected hash tiles at every level
  const levels = computeTileLevels(newLeafHashes);
  const writtenTiles = [newBundleRel];
  for (let level = 0; level < levels.length; level++) {
    const hashes = levels[level];
    const oldAvailable = Math.floor(oldSize / (TILE_WIDTH ** level));
    const newAvailable = hashes.length;
    if (newAvailable === oldAvailable) continue;

    // The newly written hash sits at position newAvailable - 1
    const tileIdx = Math.floor((newAvailable - 1) / TILE_WIDTH);
    const width = newAvailable - tileIdx * TILE_WIDTH;
    const tileHashes = hashes.slice(tileIdx * TILE_WIDTH, tileIdx * TILE_WIDTH + width);
    const rel = tileRelativePath(level, tileIdx, width);
    writeFileAtomic(path.join(dir, rel), Buffer.concat(tileHashes));
    writtenTiles.push(rel);

    if (!keepPartials && width > 1) {
      const prevRel = tileRelativePath(level, tileIdx, width - 1);
      const prevFull = path.join(dir, prevRel);
      if (fs.existsSync(prevFull)) {
        fs.unlinkSync(prevFull);
        removeEmptyParent(path.dirname(prevFull), dir);
      }
    }
  }

  // 3. Sign and cosign new checkpoint
  const newRoot = merkleRoot(newLeafHashes);
  const checkpointText = buildSignedCheckpoint({
    origin: meta.origin,
    size: newSize,
    rootHash: newRoot,
    logSigner,
    witnessSigner,
    timestampSec,
  });
  writeFileAtomic(path.join(dir, 'checkpoint'), checkpointText);

  return {
    index: newIndex,
    size: newSize,
    rootHash: newRoot,
    checkpointText,
    writtenTiles,
    validation,
  };
}

/**
 * Refresh witness cosignature timestamp on the existing checkpoint without altering the tree.
 */
export function cosignCheckpointInDir({
  dir,
  witnessSigner,
  timestampSec = Math.floor(Date.now() / 1000),
}) {
  const meta = readLogMetadata(dir);
  const logVerifier = meta.policy.logVerifiers.find((v) => v.name === meta.origin);
  if (!logVerifier) {
    throw new Error(`store: no log verifier in policy for ${meta.origin}`);
  }
  const updated = addCosignatureToCheckpoint(meta.checkpointText, meta.origin, logVerifier, witnessSigner, timestampSec);
  // Ensure the updated checkpoint satisfies the log's policy
  const verified = verifyCheckpointWithPolicy(updated, meta.origin, meta.policy, {
    scope: meta.scope,
    nowSec: timestampSec,
  });
  writeFileAtomic(path.join(dir, 'checkpoint'), updated);
  return { checkpointText: updated, verified };
}

/**
 * Full offline verification of a static c2sp-tlog directory:
 *  - dnsid-policy and dnsid-trust-profile consistency
 *  - checkpoint signature & witness quorum (+ optional freshness maxAgeSec)
 *  - every hash tile at every level authenticated against checkpoint root
 *  - every entry bundle matching level-0 hash tiles
 *  - every DNSid lifecycle stream replayed and cryptographically verified
 */
export function verifyLogDir(dir, opts = {}) {
  const { nowSec = Math.floor(Date.now() / 1000), maxAgeSec = 0, clockSkewSec = 0, filterFqdn = null, filterLr = null } = opts;
  const meta = readLogMetadata(dir);
  const verifiedCp = verifyCheckpointWithPolicy(meta.checkpointText, meta.origin, meta.policy, {
    scope: meta.scope,
    nowSec,
    maxAgeSec,
    clockSkewSec,
  });
  const treeSize = verifiedCp.checkpoint.size;

  // Verify every hash tile and parent/child linkage
  const computedTileRoot = verifyTilesAndComputeRoot(treeSize, (level, index, width) => {
    const p = path.join(dir, tileRelativePath(level, index, width));
    if (!fs.existsSync(p)) {
      throw new Error(`verify: missing hash tile ${tileRelativePath(level, index, width)}`);
    }
    return fs.readFileSync(p);
  });
  if (!computedTileRoot.equals(verifiedCp.checkpoint.hash)) {
    throw new Error('verify: hash tiles root does not match checkpoint root');
  }

  // Verify every entry bundle against level-0 tiles and overall Merkle root
  const { entries, leafHashes } = readAllEntriesVerified(dir, treeSize);
  const computedEntryRoot = merkleRoot(leafHashes);
  if (!computedEntryRoot.equals(verifiedCp.checkpoint.hash)) {
    throw new Error('verify: entry bundles root does not match checkpoint root');
  }

  // Group entries by stream lr and replay each DNSid lifecycle stream
  const byStream = new Map();
  const nonLifecycleIndexes = [];
  for (let i = 0; i < entries.length; i++) {
    let parsed;
    try {
      parsed = parseLifecycleEntry(entries[i], { requireAllSigs: true });
    } catch (err) {
      nonLifecycleIndexes.push({ index: i, error: err.message });
      continue;
    }
    const lr = parsed.ref.lr;
    if (filterLr && lr !== filterLr) continue;
    if (filterFqdn && parsed.payload.fqdn !== filterFqdn.toLowerCase().replace(/\.+$/, '')) continue;
    if (!byStream.has(lr)) byStream.set(lr, { ref: parsed.ref, items: [] });
    byStream.get(lr).items.push({ index: i, entry: entries[i] });
  }

  const streams = [];
  for (const [, group] of byStream) {
    const replayed = replayStream(group.items, group.ref);
    if (replayed) streams.push(replayed);
  }

  return {
    origin: meta.origin,
    scope: meta.scope,
    logPrefix: meta.logPrefix,
    treeSize,
    rootHashB64: verifiedCp.checkpoint.hash.toString('base64'),
    witnessTimeSec: verifiedCp.witnessTimeSec,
    entries,
    streams,
    nonLifecycleIndexes,
  };
}

import crypto from 'node:crypto';

export const HASH_SIZE = 32;
export const TILE_WIDTH = 256;
export const MAX_ENTRY_SIZE = 65535;
export const EMPTY_ROOT_HASH = crypto.createHash('sha256').update(Buffer.alloc(0)).digest();

export function leafHash(entryBytes) {
  const buf = Buffer.isBuffer(entryBytes) ? entryBytes : Buffer.from(entryBytes);
  return crypto.createHash('sha256').update(Buffer.from([0x00])).update(buf).digest();
}

export function nodeHash(left, right) {
  return crypto.createHash('sha256').update(Buffer.from([0x01])).update(left).update(right).digest();
}

/**
 * RFC 6962 Section 2.1 Merkle Tree Hash over an array of 32-byte leaf/subtree hashes.
 */
export function merkleRoot(hashes) {
  const n = hashes.length;
  if (n === 0) return Buffer.from(EMPTY_ROOT_HASH);
  if (n === 1) return Buffer.from(hashes[0]);
  let split = 1;
  while (split * 2 < n) {
    split *= 2;
  }
  return nodeHash(merkleRoot(hashes.slice(0, split)), merkleRoot(hashes.slice(split)));
}

/**
 * Format a tile index per c2sp.org/tlog-tiles:
 *   0 -> "000", 67 -> "067", 1000 -> "x001/000", 1234067 -> "x001/x234/067"
 */
export function formatTileNumber(index) {
  if (!Number.isSafeInteger(index) || index < 0) {
    throw new Error(`merkle: invalid tile index ${index}`);
  }
  let digits = String(index);
  const rem = digits.length % 3;
  if (rem !== 0) {
    digits = '0'.repeat(3 - rem) + digits;
  }
  const groups = [];
  for (let i = 0; i < digits.length; i += 3) {
    const group = digits.slice(i, i + 3);
    groups.push(i + 3 < digits.length ? 'x' + group : group);
  }
  return groups.join('/');
}

export function tileRelativePath(level, index, width = TILE_WIDTH) {
  if (width < 1 || width > TILE_WIDTH) {
    throw new Error(`merkle: invalid tile width ${width}`);
  }
  const base = `tile/${level}/${formatTileNumber(index)}`;
  return width < TILE_WIDTH ? `${base}.p/${width}` : base;
}

export function entryBundleRelativePath(index, width = TILE_WIDTH) {
  if (width < 1 || width > TILE_WIDTH) {
    throw new Error(`merkle: invalid entry bundle width ${width}`);
  }
  const base = `tile/entries/${formatTileNumber(index)}`;
  return width < TILE_WIDTH ? `${base}.p/${width}` : base;
}

/**
 * Encode entry bundle: sequence of big-endian uint16 length-prefixed entries.
 */
export function encodeEntryBundle(entries) {
  if (entries.length === 0 || entries.length > TILE_WIDTH) {
    throw new Error(`merkle: entry bundle must have 1..${TILE_WIDTH} entries`);
  }
  const chunks = [];
  for (const entry of entries) {
    const buf = Buffer.isBuffer(entry) ? entry : Buffer.from(entry);
    if (buf.length > MAX_ENTRY_SIZE) {
      throw new Error(`merkle: entry size ${buf.length} exceeds ${MAX_ENTRY_SIZE}`);
    }
    const header = Buffer.alloc(2);
    header.writeUInt16BE(buf.length, 0);
    chunks.push(header, buf);
  }
  return Buffer.concat(chunks);
}

/**
 * Decode entry bundle into an array of Buffers.
 */
export function decodeEntryBundle(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const entries = [];
  let offset = 0;
  while (offset < buf.length) {
    if (offset + 2 > buf.length) {
      throw new Error('merkle: truncated entry bundle length prefix');
    }
    const len = buf.readUInt16BE(offset);
    offset += 2;
    if (offset + len > buf.length) {
      throw new Error('merkle: truncated entry bundle entry');
    }
    entries.push(Buffer.from(buf.subarray(offset, offset + len)));
    offset += len;
  }
  return entries;
}

/**
 * Compute all C2SP tile levels (level 0 = leaf hashes, level L > 0 = roots of full 256-hash tiles at level L-1).
 * Returns array of levels; each level is an array of 32-byte Buffers.
 */
export function computeTileLevels(leafHashes) {
  if (leafHashes.length === 0) return [];
  const levels = [leafHashes.map((h) => Buffer.from(h))];
  while (true) {
    const prev = levels[levels.length - 1];
    const fullCount = Math.floor(prev.length / TILE_WIDTH);
    if (fullCount === 0) break;
    const next = [];
    for (let i = 0; i < fullCount; i++) {
      next.push(merkleRoot(prev.slice(i * TILE_WIDTH, (i + 1) * TILE_WIDTH)));
    }
    levels.push(next);
  }
  return levels;
}

/**
 * Compute expected tile descriptors for a tree of size `treeSize`:
 *   [{ level, index, width, relPath }]
 */
export function expectedTilesForSize(treeSize) {
  const result = [];
  let available = treeSize;
  let level = 0;
  while (available > 0) {
    const fullCount = Math.floor(available / TILE_WIDTH);
    for (let i = 0; i < fullCount; i++) {
      result.push({ level, index: i, width: TILE_WIDTH, relPath: tileRelativePath(level, i, TILE_WIDTH) });
    }
    const rem = available % TILE_WIDTH;
    if (rem > 0) {
      result.push({ level, index: fullCount, width: rem, relPath: tileRelativePath(level, fullCount, rem) });
    }
    available = fullCount;
    level++;
  }
  return result;
}

/**
 * Recompute Merkle root from tile reader (matching dnsid-go/log/c2sptlog/hash_tiles.go)
 * and authenticate every referenced full tile against its parent level.
 */
export function verifyTilesAndComputeRoot(treeSize, readTile) {
  if (treeSize === 0) {
    return Buffer.from(EMPTY_ROOT_HASH);
  }
  const cache = new Map();

  function fetchTile(level, index) {
    const key = `${level}:${index}`;
    if (cache.has(key)) return cache.get(key);
    const available = Math.floor(treeSize / (TILE_WIDTH ** level));
    const width = Math.min(TILE_WIDTH, available - index * TILE_WIDTH);
    if (width < 1 || width > TILE_WIDTH) {
      throw new Error(`merkle: invalid tile request level=${level} index=${index}`);
    }
    const raw = readTile(level, index, width);
    if (!Buffer.isBuffer(raw) || raw.length !== width * HASH_SIZE) {
      throw new Error(`merkle: tile level=${level} index=${index} width=${width} has invalid length`);
    }
    const hashes = [];
    for (let i = 0; i < width; i++) {
      hashes.push(Buffer.from(raw.subarray(i * HASH_SIZE, (i + 1) * HASH_SIZE)));
    }
    cache.set(key, hashes);
    return hashes;
  }

  function rootForSize(size) {
    if (size === 0) return Buffer.from(EMPTY_ROOT_HASH);
    let root = null;
    let remaining = size;
    let level = 0;
    while (remaining > 0) {
      const width = remaining % TILE_WIDTH;
      if (width !== 0) {
        const hashes = fetchTile(level, Math.floor(remaining / TILE_WIDTH));
        const nodes = hashes.slice(0, width);
        if (root !== null) nodes.push(root);
        root = merkleRoot(nodes);
      }
      remaining = Math.floor(remaining / TILE_WIDTH);
      level++;
    }
    return root;
  }

  function authenticate(level, index) {
    const available = Math.floor(treeSize / (TILE_WIDTH ** level));
    if (available % TILE_WIDTH !== 0 && index === Math.floor(available / TILE_WIDTH)) {
      return; // rightmost partial edge
    }
    const hashes = fetchTile(level, index);
    const parentLevel = level + 1;
    const parentIndex = Math.floor(index / TILE_WIDTH);
    const parent = fetchTile(parentLevel, parentIndex);
    const expected = merkleRoot(hashes);
    if (!expected.equals(parent[index % TILE_WIDTH])) {
      throw new Error(`merkle: tile level=${level} index=${index} does not match parent tile`);
    }
    authenticate(parentLevel, parentIndex);
  }

  const root = rootForSize(treeSize);
  // Authenticate every tile at every level against its parent
  const expected = expectedTilesForSize(treeSize);
  for (const t of expected) {
    fetchTile(t.level, t.index);
  }
  for (const t of expected) {
    authenticate(t.level, t.index);
  }
  return root;
}

/**
 * Build RFC 6962 inclusion proof for `index` in a tree with `leafHashes`.
 */
export function buildInclusionProof(leafHashes, index) {
  const size = leafHashes.length;
  if (!Number.isSafeInteger(index) || index < 0 || index >= size) {
    throw new Error(`merkle: index ${index} out of range for size ${size}`);
  }
  function subProof(m, slice) {
    const n = slice.length;
    if (n === 1) return [];
    let k = 1;
    while (k * 2 < n) k *= 2;
    if (m < k) {
      return [...subProof(m, slice.slice(0, k)), merkleRoot(slice.slice(k))];
    }
    return [...subProof(m - k, slice.slice(k)), merkleRoot(slice.slice(0, k))];
  }
  return subProof(index, leafHashes);
}

/**
 * Verify an RFC 6962 inclusion proof for `leaf` at `index` against `(treeSize, expectedRoot)`.
 */
export function verifyInclusionProof(treeSize, expectedRoot, index, leaf, proofHashes) {
  if (!Number.isSafeInteger(treeSize) || treeSize < 1 || index < 0 || index >= treeSize) {
    return false;
  }
  let fn = index;
  let sn = treeSize - 1;
  let r = Buffer.from(leaf);
  for (const p of proofHashes) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = nodeHash(p, r);
      while ((fn & 1) === 0 && fn !== 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && r.equals(expectedRoot);
}

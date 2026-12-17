import crypto from 'node:crypto';
import {
  NOTE_ALG_COSIG_V1,
  NOTE_ALG_ED25519,
  parseNoteVerifierKey,
} from './keys.mjs';
import { EMPTY_ROOT_HASH } from './merkle.mjs';

const EM_DASH = '\u2014';
const RESERVED_POLICY_NAMES = new Set(['log', 'witness', 'group', 'quorum', 'any', 'all', 'none']);

export function formatCheckpointBody(origin, treeSize, rootHashBuf, extensionLines = []) {
  if (typeof origin !== 'string' || origin.length === 0 || /[\r\n]/.test(origin)) {
    throw new Error('note: invalid checkpoint origin');
  }
  if (!Number.isSafeInteger(treeSize) || treeSize < 0) {
    throw new Error('note: invalid checkpoint tree size');
  }
  if (!Buffer.isBuffer(rootHashBuf) || rootHashBuf.length !== 32) {
    throw new Error('note: checkpoint root hash must be 32 bytes');
  }
  const lines = [origin, String(treeSize), rootHashBuf.toString('base64'), ...extensionLines];
  return lines.join('\n') + '\n';
}

export function parseSignedNote(rawInput) {
  const raw = Buffer.isBuffer(rawInput) ? rawInput.toString('utf8') : String(rawInput);
  const sep = raw.indexOf('\n\n');
  if (sep < 0) {
    throw new Error('note: missing blank line separating body and signatures');
  }
  const body = raw.slice(0, sep + 1); // includes trailing \n
  const sigBlock = raw.slice(sep + 2);
  if (!sigBlock.endsWith('\n')) {
    throw new Error('note: signature block must end with newline');
  }
  const sigLines = sigBlock.slice(0, -1).split('\n');
  if (sigLines.length === 0) {
    throw new Error('note: no signatures present');
  }
  const signatures = [];
  for (const line of sigLines) {
    const prefix = `${EM_DASH} `;
    if (!line.startsWith(prefix)) {
      throw new Error(`note: malformed signature line ${JSON.stringify(line)}`);
    }
    const rest = line.slice(prefix.length);
    const space = rest.indexOf(' ');
    if (space <= 0 || space === rest.length - 1) {
      throw new Error(`note: malformed signature line ${JSON.stringify(line)}`);
    }
    const name = rest.slice(0, space);
    const b64 = rest.slice(space + 1);
    const bytes = Buffer.from(b64, 'base64');
    if (bytes.toString('base64') !== b64 || bytes.length < 5) {
      throw new Error(`note: invalid base64 signature for ${name}`);
    }
    signatures.push({
      name,
      keyHash: bytes.subarray(0, 4),
      keyHashHex: bytes.subarray(0, 4).toString('hex'),
      sigBytes: bytes.subarray(4),
      rawLine: line,
    });
  }
  return { body, signatures };
}

export function parseCheckpointBody(body) {
  if (!body.endsWith('\n')) {
    throw new Error('checkpoint: body must end with newline');
  }
  const lines = body.slice(0, -1).split('\n');
  if (lines.length < 3) {
    throw new Error('checkpoint: requires at least 3 lines (origin, size, root hash)');
  }
  const [origin, sizeStr, hashB64, ...extensionLines] = lines;
  if (!origin) throw new Error('checkpoint: empty origin');
  if (!/^(?:0|[1-9][0-9]*)$/.test(sizeStr)) {
    throw new Error(`checkpoint: invalid tree size ${JSON.stringify(sizeStr)}`);
  }
  const size = Number(sizeStr);
  if (!Number.isSafeInteger(size)) {
    throw new Error('checkpoint: tree size exceeds safe integer range');
  }
  const hash = Buffer.from(hashB64, 'base64');
  if (hash.toString('base64') !== hashB64 || hash.length !== 32) {
    throw new Error('checkpoint: root hash must be 32 bytes base64');
  }
  if (size === 0 && !hash.equals(EMPTY_ROOT_HASH)) {
    throw new Error('checkpoint: empty tree has invalid root hash');
  }
  return { origin, size, hash, extensionLines };
}

export function signCheckpointBody(body, logSigner) {
  const sig = crypto.sign(null, Buffer.from(body, 'utf8'), logSigner.privateKey);
  const payload = Buffer.concat([logSigner.logKeyHash, sig]).toString('base64');
  return `${EM_DASH} ${logSigner.name} ${payload}`;
}

export function cosignCheckpointBody(body, witnessSigner, timestampSec = Math.floor(Date.now() / 1000)) {
  if (!Number.isSafeInteger(timestampSec) || timestampSec < 0) {
    throw new Error('cosignature: invalid timestamp');
  }
  const msg = Buffer.from(`cosignature/v1\ntime ${timestampSec}\n${body}`, 'utf8');
  const sig = crypto.sign(null, msg, witnessSigner.privateKey);
  const tsBuf = Buffer.alloc(8);
  tsBuf.writeBigUInt64BE(BigInt(timestampSec), 0);
  const payload = Buffer.concat([witnessSigner.cosigKeyHash, tsBuf, sig]).toString('base64');
  return `${EM_DASH} ${witnessSigner.name} ${payload}`;
}

export function buildSignedCheckpoint({ origin, size, rootHash, logSigner, witnessSigner = null, timestampSec = null, extensionLines = [] }) {
  const body = formatCheckpointBody(origin, size, rootHash, extensionLines);
  const sigLines = [signCheckpointBody(body, logSigner)];
  if (witnessSigner) {
    const ts = timestampSec ?? Math.floor(Date.now() / 1000);
    sigLines.push(cosignCheckpointBody(body, witnessSigner, ts));
  }
  return `${body}\n${sigLines.join('\n')}\n`;
}

export function addCosignatureToCheckpoint(rawCheckpoint, expectedOrigin, logVerifier, witnessSigner, timestampSec = Math.floor(Date.now() / 1000)) {
  const note = parseSignedNote(rawCheckpoint);
  const cp = parseCheckpointBody(note.body);
  if (cp.origin !== expectedOrigin) {
    throw new Error(`checkpoint: origin ${JSON.stringify(cp.origin)} does not match ${JSON.stringify(expectedOrigin)}`);
  }
  const logVerified = note.signatures.some((sig) => verifyLogSignature(note.body, sig, logVerifier));
  if (!logVerified) {
    throw new Error('checkpoint: not validly signed by expected log key');
  }
  const newCosigLine = cosignCheckpointBody(note.body, witnessSigner, timestampSec);
  const keptLines = note.signatures
    .filter((s) => !(s.name === witnessSigner.name && s.keyHashHex === witnessSigner.cosigKeyHash.toString('hex')))
    .map((s) => s.rawLine);
  keptLines.push(newCosigLine);
  return `${note.body}\n${keptLines.join('\n')}\n`;
}

export function verifyLogSignature(body, sig, verifier) {
  if (verifier.alg !== NOTE_ALG_ED25519) return false;
  if (sig.name !== verifier.name || sig.keyHashHex !== verifier.keyHashHex) return false;
  if (sig.sigBytes.length !== 64) return false;
  return crypto.verify(null, Buffer.from(body, 'utf8'), verifier.publicKey, sig.sigBytes);
}

/**
 * Verify a c2sp.org/tlog-cosignature/v1 signature; returns Unix timestamp (seconds) or null.
 */
export function verifyCosignatureV1(body, sig, verifier) {
  if (verifier.alg !== NOTE_ALG_COSIG_V1) return null;
  if (sig.name !== verifier.name || sig.keyHashHex !== verifier.keyHashHex) return null;
  if (sig.sigBytes.length !== 72) return null;
  const tsBig = sig.sigBytes.readBigUInt64BE(0);
  const ts = Number(tsBig);
  if (!Number.isSafeInteger(ts)) return null;
  const edSig = sig.sigBytes.subarray(8);
  const msg = Buffer.from(`cosignature/v1\ntime ${ts}\n${body}`, 'utf8');
  if (!crypto.verify(null, msg, verifier.publicKey, edSig)) {
    return null;
  }
  return ts;
}

export function formatPolicyDocument(logVKey, witnesses = [], quorum = null) {
  const lines = [`log ${logVKey}`];
  for (const w of witnesses) {
    const line = w.url ? `witness ${w.label} ${w.vkey} ${w.url}` : `witness ${w.label} ${w.vkey}`;
    lines.push(line);
  }
  if (quorum) {
    lines.push(`quorum ${quorum}`);
  } else if (witnesses.length === 0) {
    lines.push('quorum none');
  } else if (witnesses.length === 1) {
    lines.push(`quorum ${witnesses[0].label}`);
  } else {
    const names = witnesses.map((w) => w.label).join(' ');
    lines.push(`group all-witnesses all ${names}`);
    lines.push('quorum all-witnesses');
  }
  return lines.join('\n') + '\n';
}

/**
 * Parse a c2sp.org/tlog-policy document matching dnsid-go/log/c2sptlog/policy_parser.go.
 */
export function parsePolicyDocument(docInput) {
  const text = Buffer.isBuffer(docInput) ? docInput.toString('utf8') : String(docInput);
  const lines = text.split(/\r?\n/);
  const logVerifiers = [];
  const witnesses = [];
  const components = new Map();
  const logPubKeys = new Set();
  const witnessPubKeys = new Set();
  const trustedPublicKeys = [];
  let quorumRule = null;

  for (let idx = 0; idx < lines.length; idx++) {
    let line = lines[idx].trim();
    const comment = line.indexOf('#');
    if (comment >= 0) line = line.slice(0, comment).trim();
    if (!line) continue;
    const fields = line.split(/\s+/);
    const kind = fields[0];
    const lineNo = idx + 1;

    if (kind === 'log') {
      if (fields.length !== 2 && fields.length !== 3) {
        throw new Error(`policy line ${lineNo}: log requires a verifier key and optional URL`);
      }
      const v = parseNoteVerifierKey(fields[1]);
      if (v.alg !== NOTE_ALG_ED25519) {
        throw new Error(`policy line ${lineNo}: log key must use 0x01 Ed25519 type`);
      }
      if (logVerifiers.some((existing) => existing.name === v.name)) {
        throw new Error(`policy line ${lineNo}: duplicate log origin ${v.name}`);
      }
      const pubHex = v.rawPub.toString('hex');
      if (witnessPubKeys.has(pubHex)) {
        throw new Error(`policy line ${lineNo}: log and witness public-key roles overlap`);
      }
      logPubKeys.add(pubHex);
      trustedPublicKeys.push(v.rawPub);
      logVerifiers.push(v);
    } else if (kind === 'witness') {
      if (fields.length !== 3 && fields.length !== 4) {
        throw new Error(`policy line ${lineNo}: witness requires name, verifier key, and optional URL`);
      }
      const label = fields[1];
      if (!label || RESERVED_POLICY_NAMES.has(label)) {
        throw new Error(`policy line ${lineNo}: invalid witness name ${JSON.stringify(label)}`);
      }
      if (components.has(label)) {
        throw new Error(`policy line ${lineNo}: duplicate witness or group name ${JSON.stringify(label)}`);
      }
      const v = parseNoteVerifierKey(fields[2]);
      if (v.alg !== NOTE_ALG_COSIG_V1) {
        throw new Error(`policy line ${lineNo}: witness key must use 0x04 cosignature type`);
      }
      const pubHex = v.rawPub.toString('hex');
      if (logPubKeys.has(pubHex)) {
        throw new Error(`policy line ${lineNo}: log and witness public-key roles overlap`);
      }
      witnessPubKeys.add(pubHex);
      trustedPublicKeys.push(v.rawPub);
      witnesses.push(v);
      components.set(label, { type: 'witness', label, verifier: v, minSigs: 1 });
    } else if (kind === 'group') {
      if (fields.length < 4) {
        throw new Error(`policy line ${lineNo}: group requires name, threshold, and members`);
      }
      const label = fields[1];
      if (!label || RESERVED_POLICY_NAMES.has(label)) {
        throw new Error(`policy line ${lineNo}: invalid group name ${JSON.stringify(label)}`);
      }
      if (components.has(label)) {
        throw new Error(`policy line ${lineNo}: duplicate witness or group name ${JSON.stringify(label)}`);
      }
      const memberNames = fields.slice(3);
      const seen = new Set();
      const members = [];
      for (const m of memberNames) {
        if (seen.has(m)) throw new Error(`policy line ${lineNo}: duplicate group member ${JSON.stringify(m)}`);
        seen.add(m);
        const comp = components.get(m);
        if (!comp) throw new Error(`policy line ${lineNo}: unknown or later component ${JSON.stringify(m)}`);
        members.push(comp);
      }
      let threshold;
      if (fields[2] === 'any') threshold = 1;
      else if (fields[2] === 'all') threshold = members.length;
      else if (/^[1-9][0-9]*$/.test(fields[2])) threshold = Number(fields[2]);
      else throw new Error(`policy line ${lineNo}: invalid group threshold ${JSON.stringify(fields[2])}`);
      if (threshold < 1 || threshold > members.length) {
        throw new Error(`policy line ${lineNo}: group threshold outside member count`);
      }
      const sortedMin = members.map((m) => m.minSigs).sort((a, b) => a - b);
      const minSigs = sortedMin.slice(0, threshold).reduce((a, b) => a + b, 0);
      components.set(label, { type: 'group', label, threshold, members, minSigs });
    } else if (kind === 'quorum') {
      if (fields.length !== 2 || quorumRule !== null) {
        throw new Error(`policy line ${lineNo}: policy requires exactly one quorum directive`);
      }
      if (fields[1] === 'none') {
        quorumRule = { type: 'none', minSigs: 0 };
      } else {
        const comp = components.get(fields[1]);
        if (!comp) throw new Error(`policy line ${lineNo}: quorum references unknown or later component ${JSON.stringify(fields[1])}`);
        quorumRule = comp;
      }
    } else {
      throw new Error(`policy line ${lineNo}: unknown directive ${JSON.stringify(kind)}`);
    }
  }

  if (logVerifiers.length === 0 || quorumRule === null) {
    throw new Error('policy: requires at least one log and one quorum directive');
  }

  return {
    logVerifiers,
    logVerifier: logVerifiers[0],
    witnesses,
    quorumRule,
    witnessQuorum: quorumRule.minSigs,
    trustedPublicKeys,
  };
}

function evaluateQuorum(rule, body, signatures) {
  if (rule.type === 'none') {
    return { ok: true, times: [] };
  }
  if (rule.type === 'witness') {
    for (const sig of signatures) {
      const ts = verifyCosignatureV1(body, sig, rule.verifier);
      if (ts !== null) {
        return { ok: true, times: [ts] };
      }
    }
    return { ok: false, times: [] };
  }
  if (rule.type === 'group') {
    const satisfied = [];
    for (const member of rule.members) {
      const res = evaluateQuorum(member, body, signatures);
      if (res.ok) satisfied.push(res.times);
    }
    if (satisfied.length < rule.threshold) {
      return { ok: false, times: [] };
    }
    const times = [];
    for (const list of satisfied.slice(0, rule.threshold)) {
      times.push(...list);
    }
    return { ok: true, times };
  }
  return { ok: false, times: [] };
}

/**
 * Verify a signed checkpoint against a parsed tlog-policy document.
 */
export function verifyCheckpointWithPolicy(rawCheckpoint, expectedOrigin, policy, opts = {}) {
  const { scope = 'public', nowSec = Math.floor(Date.now() / 1000), maxAgeSec = 0, clockSkewSec = 0 } = opts;
  const logVerifier = policy.logVerifiers.find((v) => v.name === expectedOrigin);
  if (!logVerifier) {
    throw new Error(`checkpoint: policy has no log key for origin ${JSON.stringify(expectedOrigin)}`);
  }
  if (scope === 'public' && policy.witnessQuorum <= 0) {
    throw new Error('checkpoint: public c2sp-tlog policy requires witness quorum');
  }
  const note = parseSignedNote(rawCheckpoint);
  const cp = parseCheckpointBody(note.body);
  if (cp.origin !== expectedOrigin) {
    throw new Error(`checkpoint: origin ${JSON.stringify(cp.origin)} does not match ${JSON.stringify(expectedOrigin)}`);
  }
  const logSigned = note.signatures.some((sig) => verifyLogSignature(note.body, sig, logVerifier));
  if (!logSigned) {
    throw new Error('checkpoint: missing valid log signature');
  }
  const quorum = evaluateQuorum(policy.quorumRule, note.body, note.signatures);
  if (!quorum.ok) {
    throw new Error('checkpoint: witness quorum not satisfied');
  }
  let witnessTimeSec = null;
  if (quorum.times.length > 0) {
    for (const t of quorum.times) {
      if (t > nowSec + clockSkewSec) {
        throw new Error(`checkpoint: witness timestamp ${t} is in the future (now=${nowSec})`);
      }
    }
    witnessTimeSec = Math.min(...quorum.times);
  }
  if (maxAgeSec > 0) {
    if (witnessTimeSec === null) {
      throw new Error('checkpoint: witness timestamp required for freshness check');
    }
    if (nowSec - witnessTimeSec > maxAgeSec) {
      throw new Error(`checkpoint: stale checkpoint (age=${nowSec - witnessTimeSec}s > maxAge=${maxAgeSec}s)`);
    }
  }
  return {
    checkpoint: cp,
    note,
    witnessTimeSec,
    logVerifier,
  };
}

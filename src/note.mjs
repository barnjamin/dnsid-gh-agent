import crypto from 'node:crypto';
import {
  enforceCheckpointPolicy, normalizedOriginPolicy, parseCheckpoint, parseC2spPolicyFile,
  verifyNoteSignature, verifiedCosignatureTimestamp,
} from '@dnsid-ai/log-c2sp-tlog';

const EM_DASH = '—';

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

export function formatPolicyDocument(logVKey, witnesses = [], quorum = null, threshold = null) {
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
    lines.push(`group all-witnesses ${threshold ?? 'all'} ${names}`);
    lines.push('quorum all-witnesses');
  }
  return lines.join('\n') + '\n';
}


export function parsePolicyDocument(text, origin) {
  const policy = parseC2spPolicyFile(text);
  const normalized = normalizedOriginPolicy(policy, origin ?? Object.keys(policy.origins)[0]);
  return { policy, ...normalized };
}

export function parseSignedNote(text) {
  const { signedText: body, signatures } = parseCheckpoint(text);
  return { body, signatures };
}

export function verifyLogSignature(body, sig, key) {
  return key.name === sig.name && Buffer.from(key.keyId).equals(sig.keyHash) && verifyNoteSignature(body, sig, key);
}

export function verifyCosignatureV1(body, sig, key) {
  return verifiedCosignatureTimestamp({ signedText: body, signatures: [sig] }, key) ?? null;
}

export function verifyCheckpointWithPolicy(raw, origin, policy, opts = {}) {
  const { scope = 'public', nowSec = Math.floor(Date.now() / 1000), clockSkewSec = 0, maxAgeSec = 0 } = opts;
  const cp = parseCheckpoint(raw);
  const result = enforceCheckpointPolicy(cp, origin, policy.policy, scope, nowSec * 1000, clockSkewSec * 1000);
  const witnessTimeSec = result.checkpointWitnessTime ? result.checkpointWitnessTime.getTime() / 1000 : null;
  if (maxAgeSec > 0 && (witnessTimeSec === null || nowSec - witnessTimeSec > maxAgeSec)) {
    throw new Error('stale checkpoint or missing witness time');
  }
  return { checkpoint: { size: cp.treeSize, hash: Buffer.from(cp.rootHash) }, witnessTimeSec };
}

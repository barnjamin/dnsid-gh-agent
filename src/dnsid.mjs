import crypto from 'node:crypto';
import {
  MAX_JSON_INTEGER,
  canonicalizeJSON,
  parseStrictJSONObject,
} from './jcs.mjs';
import {
  base64UrlDecode,
  base64UrlEncode,
  jwkThumbprint,
  parseNoteVerifierKey,
  sanitizePublicSigningJWK,
  sha256,
  signLifecyclePayload,
  validatePublicSigningJWK,
  verifyLifecycleSignature,
} from './keys.mjs';
import { MAX_ENTRY_SIZE } from './merkle.mjs';
import { parsePolicyDocument } from './note.mjs';

export const METHOD = 'c2sp-tlog';
export const KIND = 'dnsid.lifecycle';
export const EVENT_VERSION = 1;
export const TRUST_PROFILE_VERSION = 1;

export const VALID_EVENT_TYPES = new Set([
  'ISSUANCE',
  'KEY_ROTATION',
  'REVOCATION',
  'RETIREMENT',
  'MIGRATION',
  'DELEGATION',
]);

export const VALID_REVOCATION_REASONS = new Set([
  'keyCompromise',
  'policyViolation',
  'superseded',
  'cessationOfOperation',
]);

export const VALID_SIG_ROLES = new Set(['ae', 'op', 'prev_op', 'new_op']);

const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function normalizeFQDN(fqdn) {
  if (typeof fqdn !== 'string') {
    throw new Error('dnsid: fqdn must be a string');
  }
  const normalized = fqdn.trim().toLowerCase().replace(/\.+$/, '');
  if (!HOSTNAME_RE.test(normalized) || normalized.length > 253) {
    throw new Error(`dnsid: invalid fqdn ${JSON.stringify(fqdn)}`);
  }
  return normalized;
}

export function generateStreamID() {
  return base64UrlEncode(crypto.randomBytes(16));
}

function isValidPrivateScope(scope) {
  if (!scope.startsWith('private-') || scope === 'private-') return false;
  return /^[A-Za-z0-9-]+$/.test(scope.slice('private-'.length));
}

export function validateScope(scope) {
  if (scope === 'public' || scope === 'testnet' || isValidPrivateScope(scope)) {
    return scope;
  }
  throw new Error(`dnsid: invalid c2sp-tlog scope ${JSON.stringify(scope)}`);
}

export function referenceOrigin(logPrefix) {
  let u;
  try {
    u = new URL(logPrefix);
  } catch {
    throw new Error(`dnsid: invalid c2sp-tlog log prefix ${JSON.stringify(logPrefix)}`);
  }
  if (!u.host) {
    throw new Error('dnsid: log prefix missing host');
  }
  const pathname = u.pathname === '/' ? '' : u.pathname;
  const origin = u.host + pathname;
  if (/[\s+]/.test(origin)) {
    throw new Error('dnsid: c2sp-tlog origin is not a valid signed-note key name');
  }
  return origin;
}

export function validateLogPrefix(logPrefix, scope) {
  validateScope(scope);
  if (typeof logPrefix !== 'string' || logPrefix.length === 0) {
    throw new Error('dnsid: log prefix is required');
  }
  if (logPrefix.endsWith('/')) {
    throw new Error('dnsid: c2sp-tlog log prefix must not end with slash');
  }
  if (/[?#]/.test(logPrefix)) {
    throw new Error('dnsid: c2sp-tlog log prefix must not contain query or fragment');
  }
  let u;
  try {
    u = new URL(logPrefix);
  } catch {
    throw new Error(`dnsid: invalid c2sp-tlog log prefix ${JSON.stringify(logPrefix)}`);
  }
  if (u.username || u.password) {
    throw new Error('dnsid: c2sp-tlog log prefix must not contain userinfo');
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new Error('dnsid: c2sp-tlog log prefix must use http or https');
  }
  if (scope === 'public' && u.protocol !== 'https:') {
    throw new Error('dnsid: public c2sp-tlog log prefix must use https');
  }
  const schemePrefix = u.protocol + '//';
  if (!logPrefix.startsWith(schemePrefix)) {
    throw new Error('dnsid: c2sp-tlog log prefix scheme must be lowercase');
  }
  const afterScheme = logPrefix.slice(schemePrefix.length);
  const slashIdx = afterScheme.indexOf('/');
  const rawHost = slashIdx >= 0 ? afterScheme.slice(0, slashIdx) : afterScheme;
  const rawPath = slashIdx >= 0 ? afterScheme.slice(slashIdx) : '';
  if (rawHost !== rawHost.toLowerCase()) {
    throw new Error('dnsid: c2sp-tlog log prefix host must be lowercase');
  }
  if ((u.protocol === 'https:' && rawHost.endsWith(':443')) || (u.protocol === 'http:' && rawHost.endsWith(':80'))) {
    throw new Error('dnsid: c2sp-tlog log prefix must omit default port');
  }
  if (rawPath.includes('/./') || rawPath.includes('/../') || rawPath.endsWith('/.') || rawPath.endsWith('/..')) {
    throw new Error('dnsid: c2sp-tlog log prefix must not contain dot segments');
  }
  return referenceOrigin(logPrefix);
}

export function formatReference({ scope, logPrefix, streamId }) {
  return `${METHOD}:${scope}:${logPrefix}#${streamId}`;
}

export function validateReference(ref) {
  if (!ref || typeof ref !== 'object') {
    throw new Error('dnsid: reference is required');
  }
  const lr = formatReference(ref);
  if (lr.length > 1024) {
    throw new Error('dnsid: c2sp-tlog reference exceeds 1024 bytes');
  }
  for (let i = 0; i < lr.length; i++) {
    const c = lr.charCodeAt(i);
    if (c < 0x21 || c > 0x7e || c === 0x3b) {
      throw new Error('dnsid: c2sp-tlog reference must be printable ASCII without spaces or semicolons');
    }
  }
  const origin = validateLogPrefix(ref.logPrefix, ref.scope);
  if (typeof ref.streamId !== 'string' || ref.streamId.length === 0) {
    throw new Error('dnsid: c2sp-tlog stream id is required');
  }
  if (!/^(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+$/.test(ref.streamId)) {
    throw new Error('dnsid: c2sp-tlog stream id must contain only unreserved or percent-encoded characters');
  }
  return { ...ref, origin, lr };
}

export function parseReference(lr) {
  if (typeof lr !== 'string') {
    throw new Error('dnsid: log reference must be a string');
  }
  if (!lr.startsWith(METHOD + ':')) {
    throw new Error(`dnsid: log reference must start with ${METHOD}:`);
  }
  const rest = lr.slice(METHOD.length + 1);
  const colon = rest.indexOf(':');
  if (colon <= 0) {
    throw new Error('dnsid: malformed c2sp-tlog reference (missing scope)');
  }
  const scope = rest.slice(0, colon);
  const afterScope = rest.slice(colon + 1);
  const hash = afterScope.lastIndexOf('#');
  if (hash <= 0 || hash === afterScope.length - 1) {
    throw new Error('dnsid: malformed c2sp-tlog reference (missing #stream-id)');
  }
  const logPrefix = afterScope.slice(0, hash);
  const streamId = afterScope.slice(hash + 1);
  return validateReference({ scope, logPrefix, streamId });
}

export function formatFinalEventRef(ref, index) {
  const validated = validateReference(ref);
  if (!Number.isSafeInteger(index) || index < 0) {
    throw new Error('dnsid: invalid final event index');
  }
  return `${validated.lr}@${index}`;
}

export function parseFinalEventRef(finalRef) {
  if (typeof finalRef !== 'string') {
    throw new Error('dnsid: final event reference must be a string');
  }
  const at = finalRef.lastIndexOf('@');
  if (at <= 0 || at === finalRef.length - 1) {
    throw new Error('dnsid: malformed c2sp-tlog final event reference');
  }
  const ref = parseReference(finalRef.slice(0, at));
  const idxText = finalRef.slice(at + 1);
  if (!/^(?:0|[1-9][0-9]*)$/.test(idxText)) {
    throw new Error('dnsid: invalid c2sp-tlog event index');
  }
  const index = Number(idxText);
  if (!Number.isSafeInteger(index)) {
    throw new Error('dnsid: event index exceeds safe integer range');
  }
  return { ref, index };
}

/**
 * EventID derives logical identity from canonical signing bytes (excluding sigs):
 *   base64url_nopad(SHA-256("dnsid-c2sp-event-v1\x00" || signedBytes))
 */
export function computeEventID(signedBytes) {
  const buf = Buffer.isBuffer(signedBytes) ? signedBytes : Buffer.from(signedBytes);
  return base64UrlEncode(sha256(Buffer.concat([Buffer.from('dnsid-c2sp-event-v1\x00', 'utf8'), buf])));
}

/**
 * LifecycleStateHash computes the canonical state digest referenced by prev_state_hash:
 *   base64url_nopad(SHA-256("dnsid-c2sp-state-v1" || JCS(state)))
 */
export function computeLifecycleStateHash(state) {
  const canonical = canonicalizeJSON(state);
  return base64UrlEncode(sha256(Buffer.concat([Buffer.from('dnsid-c2sp-state-v1', 'utf8'), canonical])));
}

export function buildLifecycleState(fqdn, status, entityThumb, operationalThumb) {
  return {
    fqdn,
    status,
    entity_thumb: entityThumb,
    operational_thumb: operationalThumb,
  };
}

export function requiredSignatureRoles(eventType) {
  switch (eventType) {
    case 'ISSUANCE':
      return ['ae', 'op'];
    case 'KEY_ROTATION':
      return ['prev_op', 'new_op'];
    case 'REVOCATION':
    case 'RETIREMENT':
    case 'MIGRATION':
    case 'DELEGATION':
      return ['ae'];
    default:
      throw new Error(`dnsid: unsupported c2sp-tlog event type ${JSON.stringify(eventType)}`);
  }
}

function isValidHashStr(value) {
  if (typeof value !== 'string') return false;
  try {
    const decoded = base64UrlDecode(value);
    return decoded.length === 32;
  } catch {
    return false;
  }
}

/**
 * Build a DNSid C2SP trust profile JSON object matching c2sptlog.TrustProfile.
 */
export function buildTrustProfile({ scope, logPrefix, policyDocument, bundleVerifierKeys = [] }) {
  const profile = {
    version: TRUST_PROFILE_VERSION,
    scope,
    log_prefix: logPrefix,
    tlog_policy: policyDocument,
    bundle_verifier_keys: bundleVerifierKeys,
  };
  parseTrustProfile(JSON.stringify(profile));
  return profile;
}

/**
 * Parse and validate a DNSid C2SP trust profile matching dnsid-go/log/c2sptlog/trust_profile.go.
 */
export function parseTrustProfile(data) {
  const obj = parseStrictJSONObject(data);
  const expectedKeys = ['version', 'scope', 'log_prefix', 'tlog_policy', 'bundle_verifier_keys'];
  const actualKeys = Object.keys(obj);
  if (actualKeys.length !== expectedKeys.length || !expectedKeys.every((k) => k in obj)) {
    throw new Error('dnsid: trust profile must contain exact fields version, scope, log_prefix, tlog_policy, bundle_verifier_keys');
  }
  if (obj.version !== TRUST_PROFILE_VERSION) {
    throw new Error(`dnsid: unsupported trust profile version ${obj.version}`);
  }
  if (typeof obj.scope !== 'string' || typeof obj.log_prefix !== 'string' || typeof obj.tlog_policy !== 'string') {
    throw new Error('dnsid: trust profile fields scope, log_prefix, tlog_policy must be strings');
  }
  if (!Array.isArray(obj.bundle_verifier_keys)) {
    throw new Error('dnsid: trust profile requires bundle_verifier_keys array');
  }
  const origin = validateLogPrefix(obj.log_prefix, obj.scope);
  const policy = parsePolicyDocument(obj.tlog_policy);
  const logVerifier = policy.logVerifiers.find((v) => v.name === origin);
  if (!logVerifier) {
    throw new Error(`dnsid: trust profile policy has no log key for origin ${JSON.stringify(origin)}`);
  }
  if (obj.scope === 'public' && policy.witnessQuorum <= 0) {
    throw new Error('dnsid: public c2sp-tlog policy requires witness quorum');
  }
  const seenKeys = new Set();
  const seenIds = new Set();
  const checkpointKeyHexes = new Set(policy.trustedPublicKeys.map((k) => k.toString('hex')));
  for (const key of obj.bundle_verifier_keys) {
    const v = parseNoteVerifierKey(key);
    if (v.name !== 'dnsid-stream-bundle' || v.rawPub.length !== 32) {
      throw new Error('dnsid: invalid bundle verifier key in trust profile');
    }
    const pubHex = v.rawPub.toString('hex');
    const kid = `${v.name}+${v.keyHashHex}`;
    if (seenKeys.has(pubHex) || seenIds.has(kid)) {
      throw new Error('dnsid: duplicate bundle verifier key in trust profile');
    }
    if (checkpointKeyHexes.has(pubHex)) {
      throw new Error('dnsid: bundle signer must be independent of checkpoint policy keys');
    }
    seenKeys.add(pubHex);
    seenIds.add(kid);
  }
  return { ...obj, origin, policy, logVerifier };
}

/**
 * Prepare a canonical unsigned DNSid lifecycle event envelope.
 */
export function prepareEvent({
  type,
  ref,
  fqdn,
  ts = Math.floor(Date.now() / 1000),
  chain = null,
  gi = null,
  ek = null,
  ku = null,
  prevThumb = null,
  newKu = null,
  reason = null,
  prevLr = null,
  newLr = null,
  prevRef = null,
  delegatee = null,
  scope = null,
  expiry = null,
}) {
  if (!VALID_EVENT_TYPES.has(type)) {
    throw new Error(`dnsid: unsupported event type ${JSON.stringify(type)}`);
  }
  const validatedRef = validateReference(ref);
  const normalizedDomain = normalizeFQDN(fqdn);
  if (validatedRef.streamId === normalizedDomain) {
    throw new Error('dnsid: stream_id must identify an identity instance and must not equal fqdn');
  }
  if (!Number.isSafeInteger(ts) || ts < 0 || ts > MAX_JSON_INTEGER) {
    throw new Error('dnsid: event ts must be a non-negative safe integer (Unix seconds)');
  }

  const envelope = {
    v: EVENT_VERSION,
    kind: KIND,
    type,
    fqdn: normalizedDomain,
    ts,
    method: METHOD,
    log_origin: validatedRef.origin,
    stream_id: validatedRef.streamId,
    lr: validatedRef.lr,
  };

  if (type === 'ISSUANCE') {
    envelope.seq = 0;
  } else if (chain) {
    if (!Number.isSafeInteger(chain.sequence) || chain.sequence < 0) {
      throw new Error('dnsid: invalid chain sequence');
    }
    envelope.seq = chain.sequence;
    if (chain.sequence > 0) {
      if (!isValidHashStr(chain.previousEventId) || !isValidHashStr(chain.previousStateHash)) {
        throw new Error('dnsid: non-genesis event requires valid prev_event_id and prev_state_hash');
      }
      envelope.prev_event_id = chain.previousEventId;
      envelope.prev_state_hash = chain.previousStateHash;
    }
  } else if (type === 'MIGRATION') {
    envelope.seq = 0;
  } else {
    throw new Error(`dnsid: ${type} requires chain metadata (seq, prev_event_id, prev_state_hash)`);
  }

  switch (type) {
    case 'ISSUANCE': {
      if (!gi || !ek || !ku) {
        throw new Error('dnsid: ISSUANCE requires gi, ek, and ku');
      }
      const cleanEk = sanitizePublicSigningJWK(ek, 'ek');
      const cleanKu = sanitizePublicSigningJWK(ku, 'ku');
      if (jwkThumbprint(cleanEk) === jwkThumbprint(cleanKu)) {
        throw new Error('dnsid: ISSUANCE ek and ku must be distinct keys');
      }
      envelope.gi = gi;
      envelope.ek = cleanEk;
      envelope.ku = cleanKu;
      break;
    }
    case 'KEY_ROTATION': {
      if (!prevThumb || !newKu) {
        throw new Error('dnsid: KEY_ROTATION requires prev_thumb and new_ku');
      }
      const cleanNewKu = sanitizePublicSigningJWK(newKu, 'new_ku');
      const newThumb = jwkThumbprint(cleanNewKu);
      if (newThumb === prevThumb) {
        throw new Error('dnsid: KEY_ROTATION new_ku must differ from active operational key');
      }
      envelope.prev_thumb = prevThumb;
      envelope.new_thumb = newThumb;
      envelope.new_ku = cleanNewKu;
      break;
    }
    case 'REVOCATION': {
      if (!VALID_REVOCATION_REASONS.has(reason)) {
        throw new Error(`dnsid: invalid REVOCATION reason ${JSON.stringify(reason)} (expected one of ${[...VALID_REVOCATION_REASONS].join(', ')})`);
      }
      envelope.reason = reason;
      break;
    }
    case 'RETIREMENT':
      break;
    case 'MIGRATION': {
      if (!prevLr || !newLr || !prevRef) {
        throw new Error('dnsid: MIGRATION requires prev_lr, new_lr, and prev_ref');
      }
      if (prevLr === newLr) {
        throw new Error('dnsid: MIGRATION must change log reference');
      }
      envelope.prev_lr = prevLr;
      envelope.new_lr = newLr;
      envelope.prev_ref = prevRef;
      break;
    }
    case 'DELEGATION': {
      if (!delegatee || !scope || !Number.isSafeInteger(expiry) || expiry < 0) {
        throw new Error('dnsid: DELEGATION requires delegatee, scope, and integer Unix timestamp expiry');
      }
      envelope.delegatee = delegatee;
      envelope.scope = scope;
      envelope.expiry = expiry;
      break;
    }
  }

  const signedBytes = canonicalizeJSON(envelope);
  if (signedBytes.length > MAX_ENTRY_SIZE) {
    throw new Error(`dnsid: prepared entry exceeds ${MAX_ENTRY_SIZE} bytes`);
  }
  return {
    envelope,
    signedBytes,
    eventId: computeEventID(signedBytes),
    requiredRoles: requiredSignatureRoles(type),
  };
}

/**
 * Add a signature for `role` onto a canonical prepared event envelope (Buffer or string).
 * Preserves unknown signed fields and existing signatures.
 */
export function signPreparedEvent(entryInput, role, loadedPrivateKey) {
  if (!VALID_SIG_ROLES.has(role)) {
    throw new Error(`dnsid: invalid signature role ${JSON.stringify(role)}`);
  }
  const rawBytes = Buffer.isBuffer(entryInput) ? entryInput : Buffer.from(entryInput, 'utf8');
  const envelope = parseStrictJSONObject(rawBytes);
  const required = requiredSignatureRoles(envelope.type);
  if (!required.includes(role)) {
    throw new Error(`dnsid: role ${JSON.stringify(role)} is not valid for ${envelope.type} (expected ${required.join(', ')})`);
  }
  // Verify the signing key matches embedded key when applicable
  if (envelope.type === 'ISSUANCE') {
    if (role === 'ae' && envelope.ek && jwkThumbprint(envelope.ek) !== loadedPrivateKey.thumbprint) {
      throw new Error('dnsid: entity signing key does not match ISSUANCE ek');
    }
    if (role === 'op' && envelope.ku && jwkThumbprint(envelope.ku) !== loadedPrivateKey.thumbprint) {
      throw new Error('dnsid: operational signing key does not match ISSUANCE ku');
    }
  }
  if (envelope.type === 'KEY_ROTATION') {
    if (role === 'prev_op' && envelope.prev_thumb && envelope.prev_thumb !== loadedPrivateKey.thumbprint) {
      throw new Error('dnsid: previous operational signing key does not match KEY_ROTATION prev_thumb');
    }
    if (role === 'new_op' && envelope.new_ku && jwkThumbprint(envelope.new_ku) !== loadedPrivateKey.thumbprint) {
      throw new Error('dnsid: new operational signing key does not match KEY_ROTATION new_ku');
    }
  }

  const unsigned = { ...envelope };
  delete unsigned.sigs;
  const signedBytes = canonicalizeJSON(unsigned);

  // Pick kid matching embedded key if present, otherwise private key's kid
  let kid = loadedPrivateKey.kid;
  if (envelope.type === 'ISSUANCE' && role === 'ae' && envelope.ek?.kid) kid = envelope.ek.kid;
  if (envelope.type === 'ISSUANCE' && role === 'op' && envelope.ku?.kid) kid = envelope.ku.kid;
  if (envelope.type === 'KEY_ROTATION' && role === 'new_op' && envelope.new_ku?.kid) kid = envelope.new_ku.kid;

  const sig = signLifecyclePayload(loadedPrivateKey, signedBytes);
  const sigs = envelope.sigs && typeof envelope.sigs === 'object' ? { ...envelope.sigs } : {};
  sigs[role] = { kid, sig };

  const signedEnvelope = { ...unsigned, sigs };
  const outBytes = canonicalizeJSON(signedEnvelope);
  if (outBytes.length > MAX_ENTRY_SIZE) {
    throw new Error(`dnsid: signed entry is ${outBytes.length} bytes, max is ${MAX_ENTRY_SIZE}`);
  }
  return {
    envelope: signedEnvelope,
    bytes: outBytes,
    signedBytes,
    eventId: computeEventID(signedBytes),
    missingRoles: required.filter((r) => !sigs[r]),
  };
}

/**
 * Strictly parse a stored canonical JCS DNSid lifecycle entry.
 */
export function parseLifecycleEntry(entryInput, { requireAllSigs = true } = {}) {
  const rawBytes = Buffer.isBuffer(entryInput) ? entryInput : Buffer.from(entryInput, 'utf8');
  if (rawBytes.length === 0 || rawBytes.length > MAX_ENTRY_SIZE) {
    throw new Error(`dnsid: c2sp-tlog entry must be 1..${MAX_ENTRY_SIZE} bytes`);
  }
  const payload = parseStrictJSONObject(rawBytes);
  const canonical = canonicalizeJSON(payload);
  if (!rawBytes.equals(canonical)) {
    throw new Error('dnsid: c2sp-tlog entry has non-canonical JCS encoding');
  }
  if (payload.v !== EVENT_VERSION) {
    throw new Error(`dnsid: unsupported c2sp-tlog event version ${payload.v}`);
  }
  if (payload.kind !== KIND) {
    throw new Error(`dnsid: unsupported c2sp-tlog event kind ${JSON.stringify(payload.kind)}`);
  }
  if (!VALID_EVENT_TYPES.has(payload.type)) {
    throw new Error(`dnsid: unsupported c2sp-tlog event type ${JSON.stringify(payload.type)}`);
  }
  if (typeof payload.fqdn !== 'string' || normalizeFQDN(payload.fqdn) !== payload.fqdn) {
    throw new Error('dnsid: c2sp-tlog fqdn must be normalized');
  }
  if (!Number.isSafeInteger(payload.ts) || payload.ts < 0 || payload.ts > MAX_JSON_INTEGER) {
    throw new Error('dnsid: c2sp-tlog event timestamp out of range');
  }
  if (payload.method !== METHOD) {
    throw new Error(`dnsid: c2sp-tlog entry method must be ${METHOD}`);
  }
  const ref = parseReference(payload.lr);
  if (payload.log_origin !== ref.origin || payload.stream_id !== ref.streamId) {
    throw new Error('dnsid: c2sp-tlog entry log_origin/stream_id does not match lr');
  }
  if (ref.streamId === payload.fqdn) {
    throw new Error('dnsid: c2sp-tlog stream_id must not equal fqdn');
  }
  for (const forbidden of ['prev_index', 'prev_leaf_hash', 'event_id']) {
    if (forbidden in payload) {
      throw new Error(`dnsid: forbidden legacy field ${forbidden}`);
    }
  }
  if (!Number.isSafeInteger(payload.seq) || payload.seq < 0 || payload.seq > MAX_JSON_INTEGER) {
    throw new Error('dnsid: c2sp-tlog entry missing valid seq');
  }
  if ('prev_event_id' in payload && !isValidHashStr(payload.prev_event_id)) {
    throw new Error('dnsid: invalid prev_event_id');
  }
  if ('prev_state_hash' in payload && !isValidHashStr(payload.prev_state_hash)) {
    throw new Error('dnsid: invalid prev_state_hash');
  }

  // Validate type-specific fields
  switch (payload.type) {
    case 'ISSUANCE':
      if (typeof payload.gi !== 'string' || !payload.gi) {
        throw new Error('dnsid: ISSUANCE requires gi');
      }
      validatePublicSigningJWK(payload.ek, 'ek');
      validatePublicSigningJWK(payload.ku, 'ku');
      if (jwkThumbprint(payload.ek) === jwkThumbprint(payload.ku)) {
        throw new Error('dnsid: ISSUANCE ek and ku must be distinct');
      }
      break;
    case 'KEY_ROTATION':
      if (typeof payload.prev_thumb !== 'string' || !payload.prev_thumb || typeof payload.new_thumb !== 'string' || !payload.new_thumb) {
        throw new Error('dnsid: KEY_ROTATION requires prev_thumb and new_thumb');
      }
      validatePublicSigningJWK(payload.new_ku, 'new_ku');
      if (jwkThumbprint(payload.new_ku) !== payload.new_thumb) {
        throw new Error('dnsid: KEY_ROTATION new_thumb does not match new_ku');
      }
      break;
    case 'REVOCATION':
      if (!VALID_REVOCATION_REASONS.has(payload.reason)) {
        throw new Error(`dnsid: invalid REVOCATION reason ${JSON.stringify(payload.reason)}`);
      }
      break;
    case 'RETIREMENT':
      break;
    case 'MIGRATION':
      if (!payload.prev_lr || !payload.new_lr || !payload.prev_ref || payload.prev_lr === payload.new_lr) {
        throw new Error('dnsid: invalid MIGRATION fields');
      }
      break;
    case 'DELEGATION':
      if (!payload.delegatee || !payload.scope || !Number.isSafeInteger(payload.expiry) || payload.expiry < 0) {
        throw new Error('dnsid: invalid DELEGATION fields');
      }
      break;
  }

  // Validate signature shape
  const required = requiredSignatureRoles(payload.type);
  const sigs = payload.sigs;
  if (sigs !== undefined) {
    if (!sigs || typeof sigs !== 'object' || Array.isArray(sigs)) {
      throw new Error('dnsid: sigs must be an object');
    }
    for (const [name, obj] of Object.entries(sigs)) {
      if (!VALID_SIG_ROLES.has(name) || !required.includes(name)) {
        throw new Error(`dnsid: unexpected signature role ${JSON.stringify(name)} for ${payload.type}`);
      }
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        throw new Error(`dnsid: signature ${name} must be an object`);
      }
      const keys = Object.keys(obj);
      if (keys.length !== 2 || typeof obj.kid !== 'string' || !obj.kid || typeof obj.sig !== 'string' || !obj.sig) {
        throw new Error(`dnsid: signature ${name} must contain non-empty string kid and sig`);
      }
    }
  }
  if (requireAllSigs) {
    if (!sigs) throw new Error('dnsid: entry has no signatures');
    for (const role of required) {
      if (!sigs[role]) {
        throw new Error(`dnsid: missing required signature role ${role}`);
      }
    }
    if (payload.type === 'ISSUANCE') {
      if (sigs.ae.kid !== payload.ek.kid || sigs.op.kid !== payload.ku.kid) {
        throw new Error('dnsid: ISSUANCE signature kid does not match recorded key');
      }
    }
    if (payload.type === 'KEY_ROTATION') {
      if (sigs.new_op.kid !== payload.new_ku.kid) {
        throw new Error('dnsid: KEY_ROTATION new_op kid does not match new_ku');
      }
    }
  }

  const unsigned = { ...payload };
  delete unsigned.sigs;
  const signedBytes = canonicalizeJSON(unsigned);
  return {
    payload,
    ref,
    rawBytes,
    signedBytes,
    eventId: computeEventID(signedBytes),
  };
}

function isCandidateAuthorized(payload, signedBytes, entityKey, operationalKey) {
  const sigs = payload.sigs || {};
  if (payload.type === 'ISSUANCE') {
    if (!entityKey || !operationalKey) return false;
    return (
      sigs.ae?.kid === entityKey.kid &&
      sigs.op?.kid === operationalKey.kid &&
      verifyLifecycleSignature(entityKey, signedBytes, sigs.ae.sig) &&
      verifyLifecycleSignature(operationalKey, signedBytes, sigs.op.sig)
    );
  }
  if (payload.type === 'KEY_ROTATION') {
    if (!operationalKey || !payload.new_ku) return false;
    return (
      sigs.prev_op?.kid === operationalKey.kid &&
      sigs.new_op?.kid === payload.new_ku.kid &&
      verifyLifecycleSignature(operationalKey, signedBytes, sigs.prev_op.sig) &&
      verifyLifecycleSignature(payload.new_ku, signedBytes, sigs.new_op.sig)
    );
  }
  if (!entityKey) return false;
  return sigs.ae?.kid === entityKey.kid && verifyLifecycleSignature(entityKey, signedBytes, sigs.ae.sig);
}

/**
 * Replay and cryptographically verify a stream's lifecycle events in log order,
 * matching dnsid-go/log/c2sptlog/signatures.go and check_append.go.
 */
export function replayStream(indexedEntries, expectedRef = null) {
  let started = false;
  let terminal = false;
  let fqdn = null;
  let governanceId = null;
  let entityKey = null;
  let entityThumb = null;
  let operationalKey = null;
  let operationalThumb = null;
  let lastEventId = null;
  let lastTimestamp = -1;
  let nextSeq = 0;
  let currentState = null;
  const seen = new Map();
  const postStates = new Map();
  const applied = [];

  for (const item of indexedEntries) {
    const parsed = parseLifecycleEntry(item.entry, { requireAllSigs: true });
    const p = parsed.payload;
    if (expectedRef && p.lr !== expectedRef.lr) {
      continue;
    }
    if (lastEventId) {
      postStates.set(lastEventId, { entityKey, operationalKey });
    }
    const existingSigned = seen.get(parsed.eventId);
    if (existingSigned) {
      if (!existingSigned.equals(parsed.signedBytes)) {
        throw new Error('dnsid: logical event ID collision');
      }
      continue; // idempotent duplicate
    }

    if (!started) {
      if (p.type !== 'ISSUANCE') {
        throw new Error(`dnsid: first event in stream must be ISSUANCE (got ${p.type})`);
      }
      if (!isCandidateAuthorized(p, parsed.signedBytes, p.ek, p.ku)) {
        throw new Error('dnsid: ISSUANCE signature verification failed');
      }
      if (p.seq !== 0 || 'prev_event_id' in p || 'prev_state_hash' in p) {
        throw new Error('dnsid: invalid genesis chain fields for ISSUANCE');
      }
      fqdn = p.fqdn;
      governanceId = p.gi;
      entityKey = p.ek;
      entityThumb = jwkThumbprint(entityKey);
      operationalKey = p.ku;
      operationalThumb = jwkThumbprint(operationalKey);
      currentState = buildLifecycleState(fqdn, 'ACTIVE', entityThumb, operationalThumb);
      lastEventId = parsed.eventId;
      lastTimestamp = p.ts;
      nextSeq = 1;
      started = true;
      seen.set(parsed.eventId, parsed.signedBytes);
      applied.push({ index: item.index, ...parsed });
      continue;
    }

    if (p.fqdn !== fqdn) {
      throw new Error(`dnsid: stream fqdn mismatch (${p.fqdn} != ${fqdn})`);
    }
    const auth = postStates.get(p.prev_event_id) || { entityKey, operationalKey };
    if (!isCandidateAuthorized(p, parsed.signedBytes, auth.entityKey, auth.operationalKey)) {
      throw new Error(`dnsid: signature verification failed for ${p.type} at index ${item.index}`);
    }
    if (terminal) {
      throw new Error(`dnsid: authenticated event ${p.type} after terminal state ${currentState.status}`);
    }
    if (p.type === 'ISSUANCE') {
      throw new Error('dnsid: authenticated duplicate ISSUANCE');
    }
    const expectedStateHash = computeLifecycleStateHash(currentState);
    if (p.seq !== nextSeq || p.prev_event_id !== lastEventId || p.prev_state_hash !== expectedStateHash) {
      throw new Error(
        `dnsid: logical chain conflict at index ${item.index} (got seq=${p.seq}, want seq=${nextSeq})`
      );
    }
    if (p.ts < lastTimestamp) {
      throw new Error(`dnsid: lifecycle timestamp regressed at index ${item.index} (${p.ts} < ${lastTimestamp})`);
    }

    switch (p.type) {
      case 'KEY_ROTATION': {
        if (p.prev_thumb !== operationalThumb) {
          throw new Error('dnsid: KEY_ROTATION prev_thumb does not match active operational key');
        }
        const newThumb = jwkThumbprint(p.new_ku);
        if (newThumb !== p.new_thumb || newThumb === operationalThumb || newThumb === entityThumb) {
          throw new Error('dnsid: KEY_ROTATION new key binding is invalid');
        }
        operationalKey = p.new_ku;
        operationalThumb = newThumb;
        currentState = buildLifecycleState(fqdn, 'ACTIVE', entityThumb, operationalThumb);
        break;
      }
      case 'REVOCATION':
        currentState = buildLifecycleState(fqdn, 'REVOKED', entityThumb, operationalThumb);
        terminal = true;
        break;
      case 'RETIREMENT':
        currentState = buildLifecycleState(fqdn, 'RETIRED', entityThumb, operationalThumb);
        terminal = true;
        break;
      case 'MIGRATION':
        throw new Error('dnsid: MIGRATION must be destination genesis');
      case 'DELEGATION':
        // Delegation does not mutate core status or operational key.
        break;
    }

    seen.set(parsed.eventId, parsed.signedBytes);
    applied.push({ index: item.index, ...parsed });
    lastEventId = parsed.eventId;
    lastTimestamp = p.ts;
    nextSeq++;
  }

  if (!started) {
    return null;
  }

  return {
    lr: applied[0].ref.lr,
    ref: applied[0].ref,
    fqdn,
    governanceId,
    status: currentState.status,
    state: currentState,
    stateHash: computeLifecycleStateHash(currentState),
    entityKey,
    entityThumb,
    operationalKey,
    operationalThumb,
    lastEventId,
    lastTimestamp,
    nextSeq,
    terminal,
    events: applied,
  };
}

/**
 * Validate a candidate entry against existing stream history before appending (CheckAppend).
 */
export function validateCandidateAppend(existingEntries, candidateBytes) {
  const candidate = parseLifecycleEntry(candidateBytes, { requireAllSigs: true });
  const streamEntries = [];
  for (let i = 0; i < existingEntries.length; i++) {
    try {
      const parsed = parseLifecycleEntry(existingEntries[i], { requireAllSigs: true });
      if (parsed.ref.lr === candidate.ref.lr) {
        streamEntries.push({ index: i, entry: existingEntries[i] });
      }
    } catch {
      // Non-matching or raw entries in a shared log are ignored for other streams
    }
  }
  const before = replayStream(streamEntries, candidate.ref);
  const after = replayStream([...streamEntries, { index: existingEntries.length, entry: candidateBytes }], candidate.ref);
  if (!after) {
    throw new Error('dnsid: candidate did not produce a valid lifecycle stream');
  }
  if (before && after.events.length === before.events.length) {
    throw new Error(`dnsid: duplicate logical event ${candidate.eventId} already in log`);
  }
  return { candidate, head: after };
}

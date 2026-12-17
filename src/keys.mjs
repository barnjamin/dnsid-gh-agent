import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalizeJSON, parseStrictJSONObject } from './jcs.mjs';

export const NOTE_ALG_ED25519 = 0x01;
export const NOTE_ALG_COSIG_V1 = 0x04;

export function base64UrlEncode(buf) {
  return Buffer.from(buf).toString('base64url');
}

export function base64UrlDecode(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) {
    throw new Error('keys: invalid unpadded base64url string');
  }
  const buf = Buffer.from(str, 'base64url');
  if (buf.toString('base64url') !== str) {
    throw new Error('keys: non-canonical base64url encoding');
  }
  return buf;
}

export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

/**
 * Compute RFC 7638 JWK SHA-256 thumbprint (unpadded base64url).
 */
export function jwkThumbprint(jwk) {
  if (!jwk || typeof jwk !== 'object') {
    throw new Error('keys: JWK is required');
  }
  let members;
  if (jwk.kty === 'OKP') {
    if (typeof jwk.crv !== 'string' || typeof jwk.x !== 'string') {
      throw new Error('keys: OKP JWK requires crv and x');
    }
    members = { crv: jwk.crv, kty: 'OKP', x: jwk.x };
  } else if (jwk.kty === 'EC') {
    if (typeof jwk.crv !== 'string' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
      throw new Error('keys: EC JWK requires crv, x, and y');
    }
    members = { crv: jwk.crv, kty: 'EC', x: jwk.x, y: jwk.y };
  } else {
    throw new Error(`keys: unsupported JWK kty ${JSON.stringify(jwk.kty)}`);
  }
  return base64UrlEncode(sha256(canonicalizeJSON(members)));
}

/**
 * Strip private fields and validate a DNSid signing public JWK (Ed25519/EdDSA or P-256/ES256).
 */
export function sanitizePublicSigningJWK(jwk, field = 'key') {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) {
    throw new Error(`keys: missing ${field} JWK`);
  }
  const out = {};
  for (const [k, v] of Object.entries(jwk)) {
    if (k === 'd' || k === 'p' || k === 'q' || k === 'dp' || k === 'dq' || k === 'qi') {
      continue;
    }
    out[k] = v;
  }
  if (!out.alg) {
    if (out.kty === 'OKP' && out.crv === 'Ed25519') out.alg = 'EdDSA';
    else if (out.kty === 'EC' && out.crv === 'P-256') out.alg = 'ES256';
  }
  if (!out.kid) {
    out.kid = jwkThumbprint(out);
  }
  validatePublicSigningJWK(out, field);
  return out;
}

export function validatePublicSigningJWK(jwk, field = 'key') {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) {
    throw new Error(`dnsid: missing ${field} public JWK`);
  }
  if ('d' in jwk) {
    throw new Error(`dnsid: ${field} JWK must be public`);
  }
  if ('use' in jwk && jwk.use !== 'sig') {
    throw new Error(`dnsid: ${field} JWK must be for signatures`);
  }
  if (typeof jwk.kid !== 'string' || jwk.kid === '') {
    throw new Error(`dnsid: c2sp-tlog ${field} JWK is missing kid`);
  }
  if (typeof jwk.alg !== 'string' || jwk.alg === '') {
    throw new Error(`dnsid: c2sp-tlog ${field} JWK is missing alg`);
  }
  if (jwk.kty === 'OKP') {
    if (jwk.alg !== 'EdDSA' || jwk.crv !== 'Ed25519') {
      throw new Error(`dnsid: c2sp-tlog ${field} JWK must use EdDSA with Ed25519`);
    }
    const x = base64UrlDecode(jwk.x);
    if (x.length !== 32) {
      throw new Error(`dnsid: c2sp-tlog ${field} Ed25519 public key must be 32 bytes`);
    }
  } else if (jwk.kty === 'EC') {
    if (jwk.alg !== 'ES256' || jwk.crv !== 'P-256') {
      throw new Error(`dnsid: c2sp-tlog ${field} JWK must use ES256 with P-256`);
    }
    const x = base64UrlDecode(jwk.x);
    const y = base64UrlDecode(jwk.y);
    if (x.length !== 32 || y.length !== 32) {
      throw new Error(`dnsid: c2sp-tlog ${field} P-256 coordinates must be 32 bytes`);
    }
  } else {
    throw new Error(`dnsid: c2sp-tlog ${field} JWK uses unsupported key type`);
  }
  // Verify Node crypto accepts the public key (checks on-curve for P-256, etc.)
  crypto.createPublicKey({ key: jwk, format: 'jwk' });
}

/**
 * Convert a 32-byte raw Ed25519 public key into a Node KeyObject.
 */
export function ed25519PublicKeyFromRaw(raw32) {
  if (!Buffer.isBuffer(raw32) || raw32.length !== 32) {
    throw new Error('keys: Ed25519 public key must be 32 bytes');
  }
  return crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: base64UrlEncode(raw32) },
    format: 'jwk',
  });
}

/**
 * Convert a 32-byte raw Ed25519 seed into a Node KeyObject (private + derived public).
 */
export function ed25519PrivateKeyFromSeed(seed32) {
  if (!Buffer.isBuffer(seed32) || seed32.length !== 32) {
    throw new Error('keys: Ed25519 seed must be 32 bytes');
  }
  // PKCS#8 DER prefix for Ed25519 private key (RFC 8410)
  const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  return crypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, seed32]),
    format: 'der',
    type: 'pkcs8',
  });
}

export function extractEd25519RawPublic(keyObject) {
  const pub = keyObject.type === 'private' ? crypto.createPublicKey(keyObject) : keyObject;
  const jwk = pub.export({ format: 'jwk' });
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') {
    throw new Error('keys: expected Ed25519 key');
  }
  return base64UrlDecode(jwk.x);
}

export function extractEd25519Seed(privateKeyObject) {
  const jwk = privateKeyObject.export({ format: 'jwk' });
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.d !== 'string') {
    throw new Error('keys: expected Ed25519 private key');
  }
  return base64UrlDecode(jwk.d);
}

/**
 * Compute C2SP signed-note / cosignature key hash (4 bytes):
 *   SHA-256(name || "\n" || algByte || raw32PubKey)[:4]
 */
export function computeNoteKeyHash(name, algByte, rawPub32) {
  if (typeof name !== 'string' || name.length === 0 || /[\s+]/.test(name)) {
    throw new Error(`keys: invalid signed-note key name ${JSON.stringify(name)}`);
  }
  if (!Buffer.isBuffer(rawPub32) || rawPub32.length !== 32) {
    throw new Error('keys: Ed25519 public key must be 32 bytes');
  }
  const h = crypto.createHash('sha256');
  h.update(Buffer.from(name + '\n', 'utf8'));
  h.update(Buffer.from([algByte]));
  h.update(rawPub32);
  return h.digest().subarray(0, 4);
}

export function formatNoteVerifierKey(name, rawPub32, algByte = NOTE_ALG_ED25519) {
  const keyHash = computeNoteKeyHash(name, algByte, rawPub32);
  const body = Buffer.concat([Buffer.from([algByte]), rawPub32]).toString('base64');
  return `${name}+${keyHash.toString('hex')}+${body}`;
}

export function formatNoteSignerKey(name, seed32) {
  const priv = ed25519PrivateKeyFromSeed(seed32);
  const pub = extractEd25519RawPublic(priv);
  const keyHash = computeNoteKeyHash(name, NOTE_ALG_ED25519, pub);
  const body = Buffer.concat([Buffer.from([NOTE_ALG_ED25519]), seed32]).toString('base64');
  return `PRIVATE+KEY+${name}+${keyHash.toString('hex')}+${body}`;
}

export function parseNoteVerifierKey(vkey) {
  if (typeof vkey !== 'string') throw new Error('keys: verifier key must be a string');
  const first = vkey.indexOf('+');
  const second = first >= 0 ? vkey.indexOf('+', first + 1) : -1;
  if (first <= 0 || second <= first + 1) {
    throw new Error(`keys: malformed verifier key ${JSON.stringify(vkey)}`);
  }
  const name = vkey.slice(0, first);
  const hashHex = vkey.slice(first + 1, second);
  const b64 = vkey.slice(second + 1);
  if (!/^[0-9a-f]{8}$/.test(hashHex)) {
    throw new Error('keys: invalid verifier key hash');
  }
  const decoded = Buffer.from(b64, 'base64');
  if (decoded.toString('base64') !== b64 || decoded.length !== 33) {
    throw new Error('keys: invalid verifier key payload');
  }
  const alg = decoded[0];
  const rawPub = decoded.subarray(1);
  const expectedHash = computeNoteKeyHash(name, alg, rawPub).toString('hex');
  if (expectedHash !== hashHex) {
    throw new Error(`keys: verifier key hash mismatch (got ${hashHex}, want ${expectedHash})`);
  }
  return {
    name,
    alg,
    keyHash: Buffer.from(hashHex, 'hex'),
    keyHashHex: hashHex,
    rawPub,
    publicKey: ed25519PublicKeyFromRaw(rawPub),
    vkey,
  };
}

export function parseNoteSignerKey(skey) {
  if (typeof skey !== 'string') throw new Error('keys: signer key must be a string');
  const trimmed = skey.trim();
  const parts = trimmed.split('+');
  if (parts.length < 5 || parts[0] !== 'PRIVATE' || parts[1] !== 'KEY') {
    throw new Error('keys: not a PRIVATE+KEY signed-note key');
  }
  const name = parts[2];
  const hashHex = parts[3];
  const b64 = parts.slice(4).join('+');
  if (!/^[0-9a-f]{8}$/.test(hashHex)) {
    throw new Error('keys: invalid signer key hash');
  }
  const decoded = Buffer.from(b64, 'base64');
  if (decoded.toString('base64') !== b64 || decoded.length !== 33 || decoded[0] !== NOTE_ALG_ED25519) {
    throw new Error('keys: not an Ed25519 signed-note private key');
  }
  const seed = decoded.subarray(1);
  const privateKey = ed25519PrivateKeyFromSeed(seed);
  const rawPub = extractEd25519RawPublic(privateKey);
  const expectedHash = computeNoteKeyHash(name, NOTE_ALG_ED25519, rawPub).toString('hex');
  if (expectedHash !== hashHex) {
    throw new Error(`keys: signer key hash mismatch (got ${hashHex}, want ${expectedHash})`);
  }
  return {
    name,
    seed,
    rawPub,
    privateKey,
    publicKey: crypto.createPublicKey(privateKey),
    logVKey: formatNoteVerifierKey(name, rawPub, NOTE_ALG_ED25519),
    cosigVKey: formatNoteVerifierKey(name, rawPub, NOTE_ALG_COSIG_V1),
  };
}

export function generateNoteKey(name) {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const seed = extractEd25519Seed(privateKey);
  const rawPub = extractEd25519RawPublic(privateKey);
  const skey = formatNoteSignerKey(name, seed);
  return {
    name,
    skey,
    logVKey: formatNoteVerifierKey(name, rawPub, NOTE_ALG_ED25519),
    cosigVKey: formatNoteVerifierKey(name, rawPub, NOTE_ALG_COSIG_V1),
    privateKey,
    rawPub,
    seed,
  };
}

/**
 * Write a newly generated note key atomically with 0600 permissions (O_EXCL).
 */
export function writeNoteKeyFile(filePath, name) {
  const generated = generateNoteKey(name);
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const fd = fs.openSync(filePath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
  try {
    fs.writeFileSync(fd, generated.skey + '\n', { encoding: 'utf8' });
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  return generated;
}

/**
 * Load a public JWK from a JWK file or JWKS file (selecting by kid if provided).
 */
export function loadPublicJWKFile(filePath, kid = null) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const parsed = parseStrictJSONObject(raw);
  let jwk;
  if (Array.isArray(parsed.keys)) {
    if (parsed.keys.length === 0) {
      throw new Error(`keys: JWKS ${filePath} has no keys`);
    }
    if (kid) {
      jwk = parsed.keys.find((k) => k && k.kid === kid);
      if (!jwk) throw new Error(`keys: kid ${JSON.stringify(kid)} not found in ${filePath}`);
    } else if (parsed.keys.length === 1) {
      jwk = parsed.keys[0];
    } else {
      throw new Error(`keys: JWKS ${filePath} has multiple keys; specify --kid`);
    }
  } else {
    jwk = parsed;
  }
  return sanitizePublicSigningJWK(jwk, filePath);
}

/**
 * Load a private signing key from:
 *  - Private JWK JSON (Ed25519 or P-256)
 *  - Private JWKS JSON ({"keys":[...]}, optionally selecting by kid or matching expected public key)
 *  - PKCS#8 / SEC1 PEM file
 *  - C2SP signed-note PRIVATE+KEY+... file
 *
 * Returns { privateKey, publicKey, publicJwk, kid, thumbprint, alg, kty, crv, rawEd25519Pub?, noteName? }
 */
export function loadPrivateKey(source, opts = {}) {
  const { kid = null, expectedPublicJwk = null } = opts;
  const text = (source.includes('\n') || source.startsWith('{') || source.startsWith('PRIVATE+KEY+') || source.startsWith('-----BEGIN'))
    ? source.trim()
    : fs.readFileSync(source, 'utf8').trim();

  if (text.startsWith('PRIVATE+KEY+')) {
    const parsed = parseNoteSignerKey(text);
    const jwk = sanitizePublicSigningJWK({
      kty: 'OKP',
      crv: 'Ed25519',
      x: base64UrlEncode(parsed.rawPub),
      alg: 'EdDSA',
      use: 'sig',
      kid: kid || (expectedPublicJwk && expectedPublicJwk.x === base64UrlEncode(parsed.rawPub) ? expectedPublicJwk.kid : undefined),
    });
    return {
      privateKey: parsed.privateKey,
      publicKey: parsed.publicKey,
      publicJwk: jwk,
      kid: jwk.kid,
      thumbprint: jwkThumbprint(jwk),
      alg: 'EdDSA',
      kty: 'OKP',
      crv: 'Ed25519',
      rawEd25519Pub: parsed.rawPub,
      noteName: parsed.name,
    };
  }

  if (text.startsWith('-----BEGIN')) {
    const privateKey = crypto.createPrivateKey(text);
    const publicKey = crypto.createPublicKey(privateKey);
    const exported = publicKey.export({ format: 'jwk' });
    const matchedKid = kid || (expectedPublicJwk && exported.x === expectedPublicJwk.x && exported.y === expectedPublicJwk.y ? expectedPublicJwk.kid : undefined);
    const publicJwk = sanitizePublicSigningJWK({
      ...exported,
      use: 'sig',
      kid: matchedKid,
    });
    return {
      privateKey,
      publicKey,
      publicJwk,
      kid: publicJwk.kid,
      thumbprint: jwkThumbprint(publicJwk),
      alg: publicJwk.alg,
      kty: publicJwk.kty,
      crv: publicJwk.crv,
      rawEd25519Pub: publicJwk.kty === 'OKP' && publicJwk.crv === 'Ed25519' ? base64UrlDecode(publicJwk.x) : null,
      noteName: null,
    };
  }

  if (text.startsWith('{')) {
    const obj = parseStrictJSONObject(text);
    let jwk;
    if (Array.isArray(obj.keys)) {
      const candidates = obj.keys.filter((k) => k && typeof k === 'object' && typeof k.d === 'string');
      if (candidates.length === 0) {
        throw new Error('keys: JWKS contains no private key (missing "d")');
      }
      if (kid) {
        jwk = candidates.find((k) => k.kid === kid);
        if (!jwk) throw new Error(`keys: private key with kid ${JSON.stringify(kid)} not found`);
      } else if (expectedPublicJwk) {
        jwk = candidates.find((k) => k.kty === expectedPublicJwk.kty && k.crv === expectedPublicJwk.crv && k.x === expectedPublicJwk.x && k.y === expectedPublicJwk.y);
        if (!jwk && candidates.length === 1) jwk = candidates[0];
        if (!jwk) throw new Error('keys: no private key in JWKS matches expected public key');
      } else if (candidates.length === 1) {
        jwk = candidates[0];
      } else {
        throw new Error('keys: JWKS contains multiple private keys; specify --kid');
      }
    } else {
      jwk = obj;
    }
    if (typeof jwk.d !== 'string') {
      throw new Error('keys: JWK is missing private component "d"');
    }
    const privateKey = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
    const publicKey = crypto.createPublicKey(privateKey);
    const derivedPub = publicKey.export({ format: 'jwk' });
    const publicJwk = sanitizePublicSigningJWK({
      ...jwk,
      ...derivedPub,
      kid: kid || jwk.kid || (expectedPublicJwk && derivedPub.x === expectedPublicJwk.x ? expectedPublicJwk.kid : undefined),
    });
    return {
      privateKey,
      publicKey,
      publicJwk,
      kid: publicJwk.kid,
      thumbprint: jwkThumbprint(publicJwk),
      alg: publicJwk.alg,
      kty: publicJwk.kty,
      crv: publicJwk.crv,
      rawEd25519Pub: publicJwk.kty === 'OKP' && publicJwk.crv === 'Ed25519' ? base64UrlDecode(publicJwk.x) : null,
      noteName: null,
    };
  }

  throw new Error('keys: unrecognized private key format (expected JWK, JWKS, PEM, or PRIVATE+KEY note key)');
}

/**
 * Load an Ed25519 log or witness key for C2SP checkpoint signing/cosigning.
 * Supports PRIVATE+KEY+..., Ed25519 JWK/JWKS, or Ed25519 PEM.
 * When loaded from a PRIVATE+KEY+... file, verifies its embedded name matches expectedName.
 */
export function loadEd25519NoteSigner(source, expectedName, opts = {}) {
  const loaded = loadPrivateKey(source, opts);
  if (loaded.kty !== 'OKP' || loaded.crv !== 'Ed25519' || !loaded.rawEd25519Pub) {
    throw new Error('keys: C2SP tlog checkpoint/witness key must be Ed25519');
  }
  if (loaded.noteName && expectedName && loaded.noteName !== expectedName) {
    throw new Error(`keys: note key is named ${JSON.stringify(loaded.noteName)}, expected ${JSON.stringify(expectedName)}`);
  }
  const name = expectedName || loaded.noteName;
  if (!name) {
    throw new Error('keys: key name/origin is required');
  }
  return {
    name,
    privateKey: loaded.privateKey,
    publicKey: loaded.publicKey,
    rawPub: loaded.rawEd25519Pub,
    publicJwk: loaded.publicJwk,
    logVKey: formatNoteVerifierKey(name, loaded.rawEd25519Pub, NOTE_ALG_ED25519),
    cosigVKey: formatNoteVerifierKey(name, loaded.rawEd25519Pub, NOTE_ALG_COSIG_V1),
    logKeyHash: computeNoteKeyHash(name, NOTE_ALG_ED25519, loaded.rawEd25519Pub),
    cosigKeyHash: computeNoteKeyHash(name, NOTE_ALG_COSIG_V1, loaded.rawEd25519Pub),
  };
}

/**
 * Sign canonical DNSid lifecycle payload bytes, returning unpadded base64url signature.
 */
export function signLifecyclePayload(loadedPrivateKey, payloadBytes) {
  if (loadedPrivateKey.kty === 'OKP' && loadedPrivateKey.crv === 'Ed25519') {
    const sig = crypto.sign(null, payloadBytes, loadedPrivateKey.privateKey);
    return base64UrlEncode(sig);
  }
  if (loadedPrivateKey.kty === 'EC' && loadedPrivateKey.crv === 'P-256') {
    const sig = crypto.sign('sha256', payloadBytes, {
      key: loadedPrivateKey.privateKey,
      dsaEncoding: 'ieee-p1363',
    });
    if (sig.length !== 64) {
      throw new Error('keys: unexpected ES256 signature length');
    }
    return base64UrlEncode(sig);
  }
  throw new Error(`keys: unsupported signing key type ${loadedPrivateKey.kty}/${loadedPrivateKey.crv}`);
}

/**
 * Verify a DNSid lifecycle signature (unpadded base64url) against a public JWK.
 */
export function verifyLifecycleSignature(publicJwk, payloadBytes, sigB64Url) {
  if (!publicJwk || typeof sigB64Url !== 'string' || sigB64Url === '') {
    return false;
  }
  let sig;
  try {
    sig = base64UrlDecode(sigB64Url);
  } catch {
    return false;
  }
  try {
    const pub = crypto.createPublicKey({ key: publicJwk, format: 'jwk' });
    if (publicJwk.kty === 'OKP' && publicJwk.crv === 'Ed25519') {
      if (sig.length !== 64) return false;
      return crypto.verify(null, payloadBytes, pub, sig);
    }
    if (publicJwk.kty === 'EC' && publicJwk.crv === 'P-256') {
      if (sig.length !== 64) return false;
      return crypto.verify('sha256', payloadBytes, { key: pub, dsaEncoding: 'ieee-p1363' }, sig);
    }
    return false;
  } catch {
    return false;
  }
}

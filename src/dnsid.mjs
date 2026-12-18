import { normalizeFQDN } from '@dnsid-ai/protocol';
import {
  canonicalBytes, c2spEventId, checkpointOrigin,
  leafHash, parseC2spEventEntry, parseC2spTlogLr, parseC2spTlogTrustProfile,
  parseJsonNoDuplicateMembers, parsePreparedC2spTlogEvent, prepareC2spTlogEventForSigning,
  requiredC2spSignatureNames, signedC2spEntryBytes, signPreparedC2spTlogEvent,
  stateHash, verifyLifecycle,
} from '@dnsid-ai/log-c2sp-tlog';
import { jwkThumbprint, signLifecyclePayload } from './keys.mjs';

export { normalizeFQDN };
export { generateC2spTlogStreamId as generateStreamID } from '@dnsid-ai/log-c2sp-tlog';

export function parseReference(lr) {
  const ref = parseC2spTlogLr(lr);
  if (ref.entryIndex !== undefined) throw new Error('expected a stream reference without an entry index');
  return ref;
}

export function validateLogPrefix(logPrefix, scope) {
  return parseReference(`c2sp-tlog:${scope}:${logPrefix}#validation`).origin;
}

export function parseTrustProfile(data) {
  const profile = parseC2spTlogTrustProfile(Buffer.from(data));
  return {
    origin: checkpointOrigin(profile.logPrefix), scope: profile.scope,
    log_prefix: profile.logPrefix, tlog_policy: Buffer.from(profile.policyDocument).toString(),
  };
}

function date(seconds) {
  if (!Number.isSafeInteger(seconds) || seconds < 0) throw new Error('expected integer Unix seconds');
  return new Date(seconds * 1000);
}

export function prepareEvent(opts) {
  const { type, ref, fqdn, ts, ek, ku, newKu } = opts;
  const event = { type, domain: normalizeFQDN(fqdn, true), timestamp: date(ts) };
  switch (type) {
    case 'ISSUANCE':
      event.governanceId = opts.gi;
      for (const [role, key] of [['Entity', ek], ['Operational', ku]]) {
        event[`initial${role}PublicKey`] = key;
        event[`initial${role}Kid`] = key.kid;
        event[`initial${role}Alg`] = key.alg;
        event[`initial${role}Thumbprint`] = jwkThumbprint(key);
      }
      break;
    case 'KEY_ROTATION':
      event.previousOperationalThumbprint = opts.prevThumb;
      event.newOperationalPublicKey = newKu;
      event.newOperationalAlg = newKu.alg;
      event.newOperationalThumbprint = jwkThumbprint(newKu);
      break;
    case 'REVOCATION': event.reason = opts.reason; break;
    case 'DELEGATION':
      Object.assign(event, { delegatee: opts.delegatee, scope: opts.scope, expiry: date(opts.expiry) });
      break;
    case 'MIGRATION':
      Object.assign(event, { previousLog: opts.prevLr, newLog: opts.newLr, finalEntryRef: opts.prevRef });
      break;
  }
  const lr = ref.lr ?? `c2sp-tlog:${ref.scope}:${ref.logPrefix}#${ref.streamId}`;
  const prepared = prepareC2spTlogEventForSigning(event, lr, opts.chain ?? undefined);
  return { ...prepared, signedBytes: Buffer.from(prepared.signedBytes), requiredRoles: requiredC2spSignatureNames(type) };
}

const roles = { ae: 'Entity', op: 'OperationalCountersignature', prev_op: 'PreviousOperational', new_op: 'NewOperational' };

export async function signPreparedEvent(bytes, role, key, context = {}) {
  const envelope = parseJsonNoDuplicateMembers(bytes);
  const expected = { ...context };
  if (role === 'ae') expected.entityKey = key.publicJwk;
  if (role === 'op') expected.operationalKey = key.publicJwk;
  if (role === 'prev_op') {
    if (key.thumbprint !== envelope.prev_thumb) throw new Error('previous operational key does not match prev_thumb');
    expected.previousOperationalKey = key.publicJwk;
  }
  const prepared = await parsePreparedC2spTlogEvent(bytes, expected.lr ?? envelope.lr, expected);
  const signed = await signPreparedC2spTlogEvent(prepared, roles[role], {
    jwk: () => key.publicJwk,
    signKey: (_, payload) => signLifecyclePayload(key, payload),
  }, expected);
  return {
    bytes: Buffer.from(canonicalBytes(signed.envelope)),
    missingRoles: requiredC2spSignatureNames(envelope.type).filter(name => !signed.envelope.sigs[name]),
  };
}

export async function parseLifecycleEntry(bytes, index) {
  if (!bytes.length || bytes.length > 65535) throw new Error('invalid entry length');
  const payload = parseJsonNoDuplicateMembers(bytes);
  const ref = parseReference(payload.lr);
  const event = await parseC2spEventEntry(bytes, { ...ref, logOrigin: ref.origin });
  if (normalizeFQDN(payload.fqdn, true) !== payload.fqdn) throw new Error('noncanonical fqdn');
  return { index, bytes, event, payload, ref, leafHash: leafHash(bytes), eventId: c2spEventId(signedC2spEntryBytes(bytes)) };
}

export async function replayStream(events, integrationSec) {
  const { ref, event: genesis } = events[0];
  const seen = new Set();
  let lastTs = -1;
  for (const { payload, eventId } of events) {
    if (seen.has(eventId)) throw new Error(`duplicate logical event ${eventId}`);
    if (payload.ts < lastTs) throw new Error('timestamp regressed');
    if (payload.fqdn !== genesis.domain) throw new Error('stream fqdn mismatch');
    lastTs = payload.ts;
    seen.add(eventId);
  }
  await verifyLifecycle(events, { lr: ref.lr, checkpointIntegrationTimeMs: integrationSec * 1000 });
  const last = events.at(-1);
  const rotation = events.findLast(e => e.event.type === 'KEY_ROTATION');
  const operationalThumb = rotation?.event.newOperationalThumbprint ?? genesis.initialOperationalThumbprint;
  const entityThumb = genesis.initialEntityThumbprint;
  const status = { REVOCATION: 'REVOKED', RETIREMENT: 'RETIRED' }[last.event.type] ?? 'ACTIVE';
  const state = { fqdn: genesis.domain, status, entity_thumb: entityThumb, operational_thumb: operationalThumb };
  return {
    lr: ref.lr, ref, fqdn: genesis.domain, governanceId: genesis.governanceId, events,
    status, terminal: status !== 'ACTIVE', entityThumb, operationalThumb,
    operationalKey: rotation?.event.newOperationalPublicKey ?? genesis.initialOperationalPublicKey,
    lastEventId: last.eventId, nextSeq: events.length, stateHash: stateHash(state),
  };
}

export async function validateCandidateAppend(entries, candidate, timestampSec) {
  const events = [];
  for (const [index, bytes] of entries.entries()) {
    let payload;
    try { payload = parseJsonNoDuplicateMembers(bytes); } catch { continue; }
    if (payload.lr === candidate.ref.lr) events.push(await parseLifecycleEntry(bytes, index));
  }
  events.push(candidate);
  return { candidate, head: await replayStream(events, timestampSec) };
}

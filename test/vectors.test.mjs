import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { parseTrustProfile } from '../src/dnsid.mjs';
import {
  c2spEventId as computeEventID, stateHash as computeLifecycleStateHash,
  canonicalJson as canonicalizeJSONString, parseSignedNoteVerifierKey as parseNoteVerifierKey,
} from '@dnsid-ai/log-c2sp-tlog';
import {
  NOTE_ALG_ED25519,
  base64UrlDecode,
  formatNoteVerifierKey,
  jwkThumbprint,
  loadPublicJWKFile,
} from '../src/keys.mjs';
import { parsePolicyDocument, verifyCheckpointWithPolicy } from '../src/note.mjs';

test('matches dnsid-go c2sp-event-identity.json test vectors', () => {
  const eventValue = {
    v: 1,
    kind: 'dnsid.lifecycle',
    method: 'c2sp-tlog',
    log_origin: 'log.example',
    stream_id: 'Q2hWbW5Ta0x5R0JtM3B0dw',
    lr: 'c2sp-tlog:public:https://log.example#Q2hWbW5Ta0x5R0JtM3B0dw',
    fqdn: 'agent.example',
    type: 'DELEGATION',
    ts: 1788523200,
    seq: 1,
    prev_event_id: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    prev_state_hash: 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE',
    extension: 'signed-value',
  };
  const wantEventCanonical =
    '{"extension":"signed-value","fqdn":"agent.example","kind":"dnsid.lifecycle","log_origin":"log.example","lr":"c2sp-tlog:public:https://log.example#Q2hWbW5Ta0x5R0JtM3B0dw","method":"c2sp-tlog","prev_event_id":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","prev_state_hash":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","seq":1,"stream_id":"Q2hWbW5Ta0x5R0JtM3B0dw","ts":1788523200,"type":"DELEGATION","v":1}';
  assert.equal(canonicalizeJSONString(eventValue), wantEventCanonical);
  assert.equal(
    computeEventID(Buffer.from(wantEventCanonical, 'utf8')),
    'zVOwfCZGsIdLcBjl9YCN5qgvC7Pk2f7aLfpHSkJgPKY'
  );

  const stateValue = {
    fqdn: 'agent.example',
    status: 'ACTIVE',
    entity_thumb: 'entity-test',
    operational_thumb: 'operational-test',
  };
  const wantStateCanonical =
    '{"entity_thumb":"entity-test","fqdn":"agent.example","operational_thumb":"operational-test","status":"ACTIVE"}';
  assert.equal(canonicalizeJSONString(stateValue), wantStateCanonical);
  assert.equal(
    computeLifecycleStateHash(stateValue),
    'nt88NbPWbuq2Hfa1Lk7ZzcDaj8sQV-znU0Q2sCxkVPc'
  );
});

test('verifies real dnsid-go log.partners.dnsid.ai trust profile and cosigned checkpoint', () => {
  const partnersProfileJSON = `{
  "version": 1,
  "scope": "public",
  "log_prefix": "https://log.partners.dnsid.ai",
  "tlog_policy": "log log.partners.dnsid.ai+f0143e09+Ae5vrTVQUr0h2GKbeHq70ml37N+uVBsU4NpZD4qMqAu1\\nwitness dnsid-witness-1 witness.partners.dnsid.ai/w1+a115eb67+BB0avWVeSelUBk2w8FtTbT+orf2i826q9VemA0jaXxg4\\nquorum dnsid-witness-1\\n",
  "bundle_verifier_keys": [
    "dnsid-stream-bundle+b1e0b597+AQt9ol4cfwPHxdH4NHNRidsAvU2bYE7KVItOlBG/bsaZ",
    "dnsid-stream-bundle+bc0d8136+AVfizbWWQD+s2N7OfpOeP7IaWF8nAeTqT4JpD03vKqc6"
  ]
}`;
  const checkpoint =
    'log.partners.dnsid.ai\n' +
    '172\n' +
    'y3xMdHEx09sStext7f/UPgTNmsWMGNU7yDp5Shm8kCI=\n' +
    '\n' +
    '\u2014 log.partners.dnsid.ai 8BQ+CRMFbhOkNcJqgUvgZSpW/6d7icG9lZAk/j3tCjOjM49iw9Xd2jv6WXwT1ufzMXTg8ohFs7ZCF2coZNJ3JCTcMwE=\n' +
    '\u2014 witness.partners.dnsid.ai/w1 oRXrZwAAAABq0jsCpgAjUujcMCU4Rm0bqJEyEzumLoPGOiv6wgMccyZWSsP880folYLO28aEYT7chSs45Y5dgwwSZbLMOQkr3DBcDw==\n';

  const profile = parseTrustProfile(partnersProfileJSON);
  assert.equal(profile.origin, 'log.partners.dnsid.ai');
  const policy = parsePolicyDocument(profile.tlog_policy);
  const verified = verifyCheckpointWithPolicy(checkpoint, 'log.partners.dnsid.ai', policy, {
    scope: 'public',
    nowSec: 2000000000,
  });
  assert.equal(verified.checkpoint.size, 172);
  assert.equal(verified.checkpoint.hash.toString('base64'), 'y3xMdHEx09sStext7f/UPgTNmsWMGNU7yDp5Shm8kCI=');
  assert.ok(verified.witnessTimeSec > 1700000000);
});

test('derives valid C2SP verifier key from repo docs/.well-known/jwks.json', () => {
  const repoRoot = path.resolve(import.meta.dirname, '..');
  const jwksPath = path.join(repoRoot, 'docs/.well-known/jwks.json');
  const jwk = loadPublicJWKFile(jwksPath);
  assert.equal(jwk.kty, 'OKP');
  assert.equal(jwk.crv, 'Ed25519');
  assert.equal(jwkThumbprint(jwk), jwk.kid);

  const rawPub = base64UrlDecode(jwk.x);
  const vkey = formatNoteVerifierKey('pages.dnsid-gh.com/tlog', rawPub, NOTE_ALG_ED25519);
  const parsed = parseNoteVerifierKey(vkey);
  assert.equal(parsed.name, 'pages.dnsid-gh.com/tlog');
  assert.deepEqual(Buffer.from(parsed.keyBytes), rawPub);
  assert.ok(fs.existsSync(path.join(repoRoot, 'docs/.nojekyll')));
});

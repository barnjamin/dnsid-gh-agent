# DNSid `c2sp-tlog` on GitHub Pages — Implementation Guide

The CLI uses `dnsid-ts` to prepare and verify lifecycle events and writes standard C2SP tiles and witnessed checkpoints under `docs/tlog/`. GitHub Pages serves these files at `https://agent.dnsid-gh.com/tlog`. The existing `dnsid-go` `ScanSource` reads them over HTTPS.

---

## 1. Architecture and Published Static Surface

GitHub Pages serves `docs/` from `main` with `docs/.nojekyll` present so extensionless files, dot-directories (`.well-known/`), and partial-tile paths (`.p/<W>`) are served verbatim.

### Endpoints under `https://agent.dnsid-gh.com`

Existing agent endpoints:
- `docs/.well-known/jwks.json` — operational Ed25519 public key (`kid`: `37KWb3L3qO20P_KUR8iKMUYI4_eyaqwjMwYqAj0M4Lg`, `x`: `aSS9wdpiZC2OIBzc-mOnxJFJkJBcUk14Z3WhMSACrgU`)
- `docs/clients/agent.json` — OAuth client metadata

Transparency log endpoints under `docs/tlog/` (log prefix `https://agent.dnsid-gh.com/tlog`, checkpoint origin `agent.dnsid-gh.com/tlog`):
- `docs/tlog/checkpoint` — mutable signed and witness-cosigned tree head (`c2sp.org/tlog-checkpoint@v1.0.0`, `c2sp.org/signed-note@v1.0.0`, `c2sp.org/tlog-cosignature@v1.0.1`)
- `docs/tlog/dnsid-policy` — `c2sp.org/tlog-policy` document naming the log verifier key, witness key(s), and quorum
- `docs/tlog/dnsid-trust-profile` — JSON discovery document matching `c2sptlog.TrustProfile` (`version: 1`, `scope`, `log_prefix`, `tlog_policy`, `bundle_verifier_keys: []`)
- `docs/tlog/tile/<L>/<N>[.p/<W>]` — RFC 6962 Merkle hash tiles (concatenated 32-byte SHA-256 hashes; full width 256 = 8,192 bytes; partial width `1..255` under `.p/<W>`)
- `docs/tlog/tile/entries/<N>[.p/<W>]` — entry bundles containing big-endian `uint16` length-prefixed canonical JCS JSON lifecycle entries (uncompressed, because GitHub Pages cannot set `Content-Encoding: gzip`)

### Pinned Specifications (`dnsid-go/log/c2sptlog/specifications.go`)
- `https://c2sp.org/tlog-checkpoint@v1.0.0`
- `https://c2sp.org/tlog-tiles@v0.1.0`
- `https://c2sp.org/tlog-witness@v1.0.0`
- `https://c2sp.org/tlog-cosignature@v1.0.1`
- `https://c2sp.org/signed-note@v1.0.0`
- `c2sp.org/tlog-policy`
- DNSid event envelope version `1`, method `c2sp-tlog`, kind `dnsid.lifecycle`

### GitHub Pages Constraints
- **No custom HTTP headers:** GitHub Pages serves extensionless files as `application/octet-stream` and caches them on its CDN for up to ~10 minutes. `dnsid-go`'s `httpBoundedResourceFetcher` checks HTTP 200 status and byte bounds without rejecting `Content-Type`, so `dnsid-go` reads GitHub Pages tiles and checkpoints cleanly. Entry bundles must remain uncompressed.
- **POSIX path safety:** `tlog-tiles` uses 3-digit zero-padded path segments with `x` prefixes on all non-final segments (`0` -> `000`, `1000` -> `x001/000`, `1234067` -> `x001/x234/067`) and `.p/<W>` for partial tiles, avoiding file/directory collisions.
- **Partial-tile churn:** Delete superseded `.p/<W>` files when appending (unless retaining recent partials briefly for cached checkpoints). Git history keeps deleted blobs unless pruned.
- **Serialized appends:** Never allow concurrent writers to append independently; signing two divergent checkpoints for the same origin creates an unrecoverable split-view failure for verifiers holding a `TrustedC2spCheckpointStore`.

---

## 2. Keys and Cryptographic Formats

### C2SP Signed-Note Verifier Keys
- **Log key (`0x01`):** `<origin>+<4-byte-hex-keyhash>+<base64(0x01 || 32-byte-ed25519-pub)>`
  - `keyhash = SHA-256(origin || "\n" || 0x01 || pub32)[:4]`
  - Derived from `docs/.well-known/jwks.json` for `agent.dnsid-gh.com/tlog`:
    ```text
    agent.dnsid-gh.com/tlog+a1d49965+AdRH2dsDQ9/N1hG5S4l79OgSCDNwj9D7fzbFBRjD7e8o
    ```
- **Witness key (`0x04`, `cosignature/v1`):** `<witness-name>+<4-byte-hex-keyhash>+<base64(0x04 || 32-byte-ed25519-pub)>`
  - `keyhash = SHA-256(witnessName || "\n" || 0x04 || pub32)[:4]`
  - Signed payload: `"cosignature/v1\ntime " || decimal(unixSeconds) || "\n" || checkpointBody`
  - Signature line payload: `base64(keyhash4 || uint64BE(unixSeconds) || ed25519Sig64)`

### Key Separation Rules Enforced by `dnsid-go`
1. **Log key vs. witness key:** `c2sptlog.ParsePolicy` rejects any policy where a log key and a witness key share the same public key bytes (`log and witness public-key roles overlap`).
2. **Public scope witness requirement:** `c2sptlog.Policy.VerifyCheckpoint` and `ParseTrustProfile` reject `scope == "public"` when `WitnessQuorum <= 0`. (`testnet` and `private-<name>` allow `quorum none`.)
3. **Log key vs. operational key rotation:** Using the agent's initial Ed25519 operational key to sign checkpoints works without format conversion (both use raw 32-byte Ed25519 keys). If the agent later executes a `KEY_ROTATION`, keep the original log signing key for checkpoint signing so verifiers' pinned `dnsid-policy` stays valid, or use a dedicated log key from the start.
4. **Private key custody:** Never commit operational, entity, log, or witness private keys to this public repository.

---

## 3. DNSid Lifecycle Protocol Flow

### 3.1 DNS Anchor
Publish `_dnsid.agent.dnsid-gh.com` TXT signed by the entity key (`sg=`):

```text
v=dnsid-draft-01;gi=dnsid-gh.com;ek=https://dnsid.dnsid-gh.com/.well-known/dnsid-ek.json;ku=https://agent.dnsid-gh.com/.well-known/jwks.json;lr=c2sp-tlog:public:https://agent.dnsid-gh.com/tlog#<stream-id>;su=https://agent.dnsid-gh.com/status.json;sg=<base64url-sig>
```

- `stream-id` is 16 random bytes encoded as unpadded base64url (22 chars), unique per identity instance, and must not equal the normalized `fqdn`.
- Individual entries are addressed as `<lr>@<index>`.

### 3.2 Entry Envelope (RFC 8785 JCS)
Every entry stored in `tile/entries/...` must be strict RFC 8785 JCS JSON (UTF-16 key ordering, no duplicate keys, safe integers, max 65,535 bytes):

Common fields:
- `v`: `1`
- `kind`: `"dnsid.lifecycle"`
- `method`: `"c2sp-tlog"`
- `log_origin`: `"agent.dnsid-gh.com/tlog"`
- `stream_id`: `"<stream-id>"`
- `lr`: `"c2sp-tlog:public:https://agent.dnsid-gh.com/tlog#<stream-id>"`
- `fqdn`: `"agent.dnsid-gh.com"` (normalized lowercase, no trailing dot)
- `type`: `"ISSUANCE"` | `"KEY_ROTATION"` | `"REVOCATION"` | `"RETIREMENT"` | `"MIGRATION"` | `"DELEGATION"`
- `ts`: Unix seconds (non-negative safe integer, non-regressing within a stream)
- `seq`: `0` for genesis (`ISSUANCE` or inbound `MIGRATION`), `1, 2, ...` for subsequent events
- `prev_event_id` (when `seq > 0`): `base64url(SHA-256("dnsid-c2sp-event-v1\x00" || prevSignedBytes))`
- `prev_state_hash` (when `seq > 0`): `base64url(SHA-256("dnsid-c2sp-state-v1" || JCS(prevState)))`
  - `prevState = {"entity_thumb":"...","fqdn":"...","operational_thumb":"...","status":"ACTIVE|REVOKED|RETIRED"}`
  - Thumbprints are RFC 7638 SHA-256 JWK thumbprints (unpadded base64url).
  - Note the domain separator difference: `dnsid-c2sp-event-v1\x00` has a trailing NUL byte; `dnsid-c2sp-state-v1` does not.
- `sigs`: object mapping role name to `{"kid":"...","sig":"<unpadded-base64url>"}` computed over `JCS(envelope without "sigs")`.
  - Ed25519 (`EdDSA`): 64-byte RFC 8032 signature.
  - P-256 (`ES256`): 64-byte raw IEEE P1363 `r || s` over SHA-256.

Event-specific fields and required signatures:
| Event | Extra Fields | Required `sigs` | State Transition |
|---|---|---|---|
| `ISSUANCE` | `gi`, `ek` (public JWK), `ku` (public JWK, distinct from `ek`) | `ae` (entity), `op` (operational) | `-> ACTIVE` |
| `KEY_ROTATION` | `prev_thumb`, `new_thumb`, `new_ku` (public JWK, distinct from active & `ek`) | `prev_op`, `new_op` | updates active `operational_thumb` |
| `DELEGATION` | `delegatee`, `scope`, `expiry` (whole-second Unix timestamp) | `ae` | unchanged |
| `REVOCATION` | `reason` (`keyCompromise` \| `policyViolation` \| `superseded` \| `cessationOfOperation`) | `ae` | `-> REVOKED` (terminal) |
| `RETIREMENT` | none | `ae` | `-> RETIRED` (terminal) |
| `MIGRATION` | `prev_lr`, `new_lr`, `prev_ref` (`<prev_lr>@<index>`) | `ae` | destination genesis (`seq=0`) |

### 3.3 Merkle Tree and Tile Layout
- Empty tree (`size == 0`): root hash is `SHA-256("")` (`47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`), no tiles exist.
- Leaf hash: `SHA-256(0x00 || entryBytes)`.
- Interior node hash: `SHA-256(0x01 || left || right)`.
- Level `0` tiles store leaf hashes; level `L >= 1` tiles store the RFC 6962 subtree roots of full 256-hash tiles at level `L - 1`. At level `L`, the total number of hashes is `floor(treeSize / 256^L)`.

### 3.4 Authoring Workflow (Split-Machine Key Custody)
Because the operational key lives on another machine (and the entity key may live with a separate party):
1. Prepare the unsigned canonical envelope anywhere (`./tlog prepare issuance ... --out issuance.json`).
2. Transfer `issuance.json` to the entity signer (`./tlog sign --in issuance.json --role ae --key <entity-key> --gi dnsid-gh.com`).
3. Transfer to the operational-key machine (`./tlog sign --in issuance.json --role op --key <op-key> --gi dnsid-gh.com --ek <entity-public-jwk>`).
4. Append to `docs/tlog/`, commit, and push (`./tlog append --in issuance.json --log-key <op-key> --witness-key <witness-key> --commit && git push`).

---

## 4. Verification Flow (`dnsid-go`)

Existing `dnsid-go` verifiers require no code changes to verify a GitHub Pages `c2sp-tlog`. Setting `"bundle_verifier_keys": []` in `docs/tlog/dnsid-trust-profile` instructs `dnsid-go` to use its bounded `ScanSource`.

### Pinned Policy / Trust Profile
```go
registry, err := c2sptlog.NewVerificationRegistry(ctx, c2sptlog.VerificationRegistryConfig{
    PolicyURL:        "https://agent.dnsid-gh.com/tlog/dnsid-policy",
    ExpectedOrigin:   "agent.dnsid-gh.com/tlog",
    CheckpointMaxAge: 30 * time.Minute,
})
verifier, err := dnsid.NewIdentityManager(dnsid.Config{}, nil, dnsid.WithLogRegistry(registry))
verified, err := verifier.VerifyDomain(ctx, "agent.dnsid-gh.com")
```

### Dynamic Discovery (`dnsid-trust-profile`)
```go
registry, err := c2sptlog.NewVerificationRegistry(ctx, c2sptlog.VerificationRegistryConfig{
    Discovery:         true,
    CheckpointMaxAge:  30 * time.Minute,
    MaxBundleLifetime: 30 * time.Minute,
})
verifier, err := dnsid.NewIdentityManager(dnsid.Config{}, nil, dnsid.WithLogRegistry(registry))
verified, err := verifier.VerifyDomain(ctx, "agent.dnsid-gh.com")
```

### What `VerifyDomain` Checks
1. Resolves `_dnsid.agent.dnsid-gh.com`, fetches `ek` and `ku`, and verifies the TXT signature `sg`.
2. Parses `lr` and resolves the `c2sp-tlog` reader (fetching `https://agent.dnsid-gh.com/tlog/dnsid-trust-profile` in discovery mode and verifying its exact `scope`, `log_prefix`, and `tlog_policy`).
3. Fetches `/tlog/checkpoint` and verifies the log signature, witness quorum, and `CheckpointMaxAge` against the witness cosignature timestamp.
4. Checks checkpoint growth consistency against any previously accepted checkpoint in `TrustedCheckpointStore` using authenticated hash tiles (`tile/<L>/...`).
5. Fetches `tile/entries/...` and `tile/0/...`, verifies every entry leaf hash and the overall Merkle root against the checkpoint.
6. Filters and replays the domain's stream (`ISSUANCE` bilateral binding, `seq`/`prev_event_id`/`prev_state_hash` chain, key rotation continuity, non-revocation/non-retirement).

---

## 5. Witnessing Architecture (`c2sp.org/tlog-witness`)

### Wire Protocol (Push Model)
`c2sp.org/tlog-witness@v1.0.0` is synchronous HTTP `POST <witness-prefix>/add-checkpoint`:

```text
old <prev-size>
<base64 RFC 6962 consistency proof hash 1>
...

<origin>
<new-size>
<base64 root hash>

— <origin> <log signature>
```

- On `200 OK`: response body contains one or more `— <witness-name> <base64(keyHash4 || uint64BE(ts) || sig64)>` lines. Append them to `docs/tlog/checkpoint`, commit, and push.
- On `409 Conflict` with `Content-Type: text/x.tlog.size`: body is `<witness-known-size>\n`. Recompute the consistency proof from `<witness-known-size>` to `<new-size>` and retry once.
- **Timestamp refresh without log private key:** Re-submitting the existing log-signed checkpoint with `old <current-size>` and zero consistency hashes obtains a fresh witness timestamp without touching the offline log/operational signing key.

### Deployment Tiers
1. **Self-witness in GitHub Actions:** Keep a dedicated witness Ed25519 key in a GitHub Actions secret. Trigger on push to `docs/tlog/checkpoint` and on a cron schedule to refresh the cosignature and commit back. Satisfies `dnsid-go`'s `public` scope quorum and freshness checks, with no independent third-party split-view guarantee.
2. **Independent lightweight witness:** Run `transparency-dev/witness` (OmniWitness) or a minimal Cloudflare Worker + Durable Object under a separate account/domain. Submit via `POST /add-checkpoint` from `./tlog` or CI.
3. **Public Witness Network (`witness-network.org`):** Register `agent.dnsid-gh.com/tlog` and its verifier key in `transparency-dev/witness-network`, list 2–3 witnesses with a threshold `group` (`2` of `3`) in `dnsid-policy` and `dnsid-trust-profile`, and submit checkpoints to those endpoints.
4. **Ecosystem / registry witness:** Submit to a DNSid-operated or partner `c2sp.org/tlog-witness` endpoint if available.

### Freshness Timing on GitHub Pages
GitHub Pages builds take ~30–90 seconds, Pages CDN caches files for up to ~10 minutes, and GitHub Actions cron triggers can jitter by several minutes. Two mitigation patterns:
- Configure verifiers with a `CheckpointMaxAge` of 30–60 minutes and run a scheduled refresh every 10–15 minutes.
- Or front only `/tlog/checkpoint` with a thin edge worker (e.g., Cloudflare Worker) that fetches the latest log-signed checkpoint from GitHub, refreshes witness cosignatures on demand (cached briefly in memory/KV), and serves `Cache-Control: no-store`, while GitHub Pages continues serving all immutable `tile/...` files.

---

## 6. Current Repository Implementation Status

### Implemented in This Branch (`c2sp-tlog`)
- [src/cli.mjs](./src/cli.mjs) runs the CLI and uses `@dnsid-ai/sdk/node` for published identity checks.
- [src/dnsid.mjs](./src/dnsid.mjs) maps CLI inputs to the TypeScript SDK's prepared-event writer and verifies ordered streams with `verifyLifecycle`.
- [src/keys.mjs](./src/keys.mjs) loads JWK, JWKS, PEM and signed-note keys and adapts the signing key to the SDK.
- [src/note.mjs](./src/note.mjs) signs checkpoints and uses the SDK to parse policies and verify quorum.
- [src/merkle.mjs](./src/merkle.mjs) builds tiles and proofs using SDK hashes, paths and bundle encoding.
- [src/store.mjs](./src/store.mjs) publishes files after [src/witness.mjs](./src/witness.mjs) collects and verifies cosignatures.
- [test/](./test/): Unit, real `dnsid-go` test vector (`c2sp-event-identity.json`, `log.partners.dnsid.ai`), 258-entry multi-level tile, lifecycle state machine, and end-to-end CLI git-commit tests (`npm test`).

### Deployment

See [README.md](./README.md) for remote witnesses and the scheduled refresh workflow. The key holder must initialize the production log, sign and append issuance, deploy the files and publish the signed DNS anchor. Run `./tlog verify --published` after DNS and Pages have updated. This runs the TypeScript SDK in both policy URL and discovery modes.

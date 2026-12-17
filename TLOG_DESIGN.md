# DNSid `c2sp-tlog` on GitHub Pages — Implementation Guide

This document specifies how to host a DNSid-compliant C2SP tiled transparency log (`c2sp.org/tlog-tiles`) in `barnjamin/dnsid-gh-agent` (`https://pages.dnsid-gh.com/tlog`), how lifecycle events are authored and verified against `github.com/dnsid-ai/dnsid-go`, how witnessing works, and how to add a reusable GitHub-backed write provider (`c2sptlog.Appender`) to the Go SDK.

---

## 1. Architecture and Published Static Surface

GitHub Pages serves `docs/` from `main` with `docs/.nojekyll` present so extensionless files, dot-directories (`.well-known/`), and partial-tile paths (`.p/<W>`) are served verbatim.

### Endpoints under `https://pages.dnsid-gh.com`

Existing agent endpoints:
- `docs/.well-known/jwks.json` — operational Ed25519 public key (`kid`: `37KWb3L3qO20P_KUR8iKMUYI4_eyaqwjMwYqAj0M4Lg`, `x`: `aSS9wdpiZC2OIBzc-mOnxJFJkJBcUk14Z3WhMSACrgU`)
- `docs/clients/agent.json` — OAuth client metadata

Transparency log endpoints under `docs/tlog/` (log prefix `https://pages.dnsid-gh.com/tlog`, checkpoint origin `pages.dnsid-gh.com/tlog`):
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
  - Derived from `docs/.well-known/jwks.json` for `pages.dnsid-gh.com/tlog`:
    ```text
    pages.dnsid-gh.com/tlog+0afcc1f0+AWkkvcHaYmQtjiAc3Ppjp8SRSZCQXFJNeGd1oTEgAq4F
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
Publish `_dnsid.pages.dnsid-gh.com` TXT signed by the entity key (`sg=`):

```text
v=dnsid1;gi=dnsid-gh.com;ek=https://<entity-host>/.well-known/dnsid-ek.json;ku=https://pages.dnsid-gh.com/.well-known/jwks.json;lr=c2sp-tlog:public:https://pages.dnsid-gh.com/tlog#<stream-id>;su=https://pages.dnsid-gh.com/status.json;sg=<base64url-sig>
```

- `stream-id` is 16 random bytes encoded as unpadded base64url (22 chars), unique per identity instance, and must not equal the normalized `fqdn`.
- Individual entries are addressed as `<lr>@<index>`.

### 3.2 Entry Envelope (RFC 8785 JCS)
Every entry stored in `tile/entries/...` must be strict RFC 8785 JCS JSON (UTF-16 key ordering, no duplicate keys, safe integers, max 65,535 bytes):

Common fields:
- `v`: `1`
- `kind`: `"dnsid.lifecycle"`
- `method`: `"c2sp-tlog"`
- `log_origin`: `"pages.dnsid-gh.com/tlog"`
- `stream_id`: `"<stream-id>"`
- `lr`: `"c2sp-tlog:public:https://pages.dnsid-gh.com/tlog#<stream-id>"`
- `fqdn`: `"pages.dnsid-gh.com"` (normalized lowercase, no trailing dot)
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
2. Transfer `issuance.json` to the entity signer (`./tlog sign --in issuance.json --role ae --key <entity-key>`).
3. Transfer to the operational-key machine (`./tlog sign --in issuance.json --role op --key <op-key>`).
4. Append to `docs/tlog/`, commit, and push (`./tlog append --in issuance.json --log-key <op-key> --witness-key <witness-key> --commit && git push`).

---

## 4. Verification Flow (`dnsid-go`)

Existing `dnsid-go` verifiers require no code changes to verify a GitHub Pages `c2sp-tlog`. Setting `"bundle_verifier_keys": []` in `docs/tlog/dnsid-trust-profile` instructs `dnsid-go` to use its bounded `ScanSource`.

### Pinned Policy / Trust Profile
```go
registry, err := c2sptlog.NewVerificationRegistry(ctx, c2sptlog.VerificationRegistryConfig{
    PolicyURL:        "https://pages.dnsid-gh.com/tlog/dnsid-policy",
    ExpectedOrigin:   "pages.dnsid-gh.com/tlog",
    CheckpointMaxAge: 30 * time.Minute,
})
verifier, err := dnsid.NewIdentityManager(dnsid.Config{}, nil, dnsid.WithLogRegistry(registry))
verified, err := verifier.VerifyDomain(ctx, "pages.dnsid-gh.com")
```

### Dynamic Discovery (`dnsid-trust-profile`)
```go
registry, err := c2sptlog.NewVerificationRegistry(ctx, c2sptlog.VerificationRegistryConfig{
    Discovery:         true,
    CheckpointMaxAge:  30 * time.Minute,
    MaxBundleLifetime: 30 * time.Minute,
})
verifier, err := dnsid.NewIdentityManager(dnsid.Config{}, nil, dnsid.WithLogRegistry(registry))
verified, err := verifier.VerifyDomain(ctx, "pages.dnsid-gh.com")
```

### What `VerifyDomain` Checks
1. Resolves `_dnsid.pages.dnsid-gh.com`, fetches `ek` and `ku`, and verifies the TXT signature `sg`.
2. Parses `lr` and resolves the `c2sp-tlog` reader (fetching `https://pages.dnsid-gh.com/tlog/dnsid-trust-profile` in discovery mode and verifying its exact `scope`, `log_prefix`, and `tlog_policy`).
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
3. **Public Witness Network (`witness-network.org`):** Register `pages.dnsid-gh.com/tlog` and its verifier key in `transparency-dev/witness-network`, list 2–3 witnesses with a threshold `group` (`2` of `3`) in `dnsid-policy` and `dnsid-trust-profile`, and submit checkpoints to those endpoints.
4. **Ecosystem / registry witness:** Submit to a DNSid-operated or partner `c2sp.org/tlog-witness` endpoint if available.

### Freshness Timing on GitHub Pages
GitHub Pages builds take ~30–90 seconds, Pages CDN caches files for up to ~10 minutes, and GitHub Actions cron triggers can jitter by several minutes. Two mitigation patterns:
- Configure verifiers with a `CheckpointMaxAge` of 30–60 minutes and run a scheduled refresh every 10–15 minutes.
- Or front only `/tlog/checkpoint` with a thin edge worker (e.g., Cloudflare Worker) that fetches the latest log-signed checkpoint from GitHub, refreshes witness cosignatures on demand (cached briefly in memory/KV), and serves `Cache-Control: no-store`, while GitHub Pages continues serving all immutable `tile/...` files.

---

## 6. SDK Write-Side Provider Design (`dnsid-go` and `dnsid-server`)

Keep the existing `c2sp-tlog` log method so all existing DNSid verifiers work without changes. To make writing to a GitHub-hosted log trivial from Go services and CLIs, add a package (e.g., `github.com/dnsid-ai/dnsid-go/log/c2sptlog/github`) implementing `c2sptlog.Appender`:

```go
type Appender interface {
    Append(ctx context.Context, entry []byte) (uint64, error)
}
```

### Proposed Package API

```go
package github // import "github.com/dnsid-ai/dnsid-go/log/c2sptlog/github"

type Config struct {
    Owner          string        // e.g. "barnjamin"
    Repo           string        // e.g. "dnsid-gh-agent"
    Branch         string        // e.g. "main"
    BasePath       string        // e.g. "docs/tlog"
    Scope          string        // "public", "testnet", or "private-<name>"
    LogPrefix      string        // e.g. "https://pages.dnsid-gh.com/tlog"
    GitHubToken    string        // Contents read/write token (or GitHub App installation token)
    LogSigner      note.Signer   // Ed25519 checkpoint signer (or adapter wrapping dnsid.KeyProvider)
    Witnesses      []Witness     // Local cosigners and/or c2sp.org/tlog-witness HTTP clients
    KeepPartials   bool          // Optional: retain previous .p/<W> files across one deploy window
    AwaitPublished bool          // Optional: poll LogPrefix+"/checkpoint" until new size is live
    HTTPClient     *http.Client
}

type Appender struct { /* ... */ }

func NewAppender(cfg Config) (*Appender, error)
func (a *Appender) Append(ctx context.Context, entry []byte) (uint64, error)
func (a *Appender) RefreshCheckpoint(ctx context.Context) ([]byte, error)
```

### Atomic Commit Flow (GitHub Git Data API)
Using the Git Data API avoids needing a local git checkout and provides optimistic concurrency control against split views:

1. `GET /repos/{owner}/{repo}/git/ref/heads/{branch}` -> obtain current commit SHA `headCommitSHA` and tree SHA `baseTreeSHA`.
2. Read `checkpoint` and existing tiles needed to reconstruct the rightmost edge (`tile/entries/<last>`, `tile/0/<last>`, and any affected parent levels) at `headCommitSHA`. Verify the checkpoint signature and existing root hash.
3. Compute the new entry bundle, updated hash tiles across affected levels, and RFC 6962 consistency proof from `oldSize` to `oldSize + 1`.
4. Sign the new checkpoint body with `LogSigner`.
5. Collect witness cosignatures (handling `409 Conflict` size resync if a witness is behind).
6. Create blobs (`POST /git/blobs`) for the new entry bundle, updated hash tiles, and `checkpoint`.
7. Create a new Git tree (`POST /git/trees` with `base_tree: baseTreeSHA`), setting `sha: null` for superseded `.p/<W>` paths unless `KeepPartials` is true.
8. Create a commit (`POST /git/commits` with `parents: [headCommitSHA]`).
9. Advance the branch ref (`PATCH /git/refs/heads/{branch}` with `force: false`).
   - **Concurrency safety:** If another writer committed first, GitHub rejects the non-fast-forward update (`422`). Never reuse the rejected checkpoint; re-read the new `headCommitSHA` and retry (with bounded backoff). Note: only submit to external witnesses *after* acquiring a lock or handle witness state carefully — if an external witness already cosigned a tree head whose Git ref update lost a race, do not sign a conflicting root at the same size; serialize writers with a single-writer lock (e.g., GitHub Actions `concurrency` group or external mutex) whenever external witnesses are configured.
10. If `AwaitPublished` is true, poll `LogPrefix + "/checkpoint"` until the served checkpoint size is `>= newIndex + 1`. Return `newIndex`.

### Integration with Existing `dnsid-go` and `dnsid-server`
- **`dnsid-go` callers:** Pass `c2sptlog.WithAppender(ghAppender)` to `c2sptlog.New(lr, ...)`, then use `PrepareEvent`, `SignPreparedEvent`, `WriteEvent`, `WritePreparedEvent`, and `RotateManagedOperationalKey` without changing any lifecycle code.
- **`dnsid-server` callers:** Wrap `*Appender` with read methods (`ReadTile`, `ReadEntryBundle`, `Checkpoint`, `PolicyDocument`, `Size`, `Find`) to satisfy `github.com/dnsid-ai/server/registry.TransparencyLog`, letting `dnsid-server` run backed by GitHub Pages instead of Tessera+POSIX.
- **KeyProvider adapter:** Provide a helper `NewEd25519NoteSignerFromKeyProvider(origin string, kp dnsid.KeyProvider, kid string) (note.Signer, error)` so existing DNSid operational key providers (local file, AWS KMS, GCP KMS) can sign C2SP checkpoints directly without exporting raw key files.

---

## 7. Current Repository Implementation Status

### Implemented in This Branch (`c2sp-tlog`)
- [tlog](./tlog) / [src/cli.mjs](./src/cli.mjs): Zero-dependency Node.js (>= 20) CLI (`vkey`, `keygen`, `init`, `prepare`, `sign`, `append`, `cosign`, `verify`, `inspect`, `--commit`).
- [src/jcs.mjs](./src/jcs.mjs): Strict RFC 8785 JCS serializer and duplicate-key-rejecting JSON parser.
- [src/keys.mjs](./src/keys.mjs): JWK/JWKS/PEM/`PRIVATE+KEY+...` loader, RFC 7638 thumbprints, C2SP `0x01`/`0x04` key hashes & verifier keys, EdDSA & raw IEEE P1363 ES256 signing/verification.
- [src/note.mjs](./src/note.mjs): Signed-note, checkpoint, cosignature/v1, and `tlog-policy` parser/signer/verifier.
- [src/merkle.mjs](./src/merkle.mjs): RFC 6962 Merkle hashing, multi-level `tlog-tiles`, `uint16` entry bundles, tile authentication, inclusion proofs.
- [src/dnsid.mjs](./src/dnsid.mjs): DNSid `c2sp-tlog` reference parser, `TrustProfile`, lifecycle envelopes, `EventID`, `LifecycleStateHash`, stream replay, `CheckAppend`.
- [src/store.mjs](./src/store.mjs): Atomic POSIX tile store for `docs/tlog/`.
- [test/](./test/): Unit, real `dnsid-go` test vector (`c2sp-event-identity.json`, `log.partners.dnsid.ai`), 258-entry multi-level tile, lifecycle state machine, and end-to-end CLI git-commit tests (`npm test`).

### Remaining Work for a Follow-On Implementer
1. **Consistency proofs & witness HTTP client in `./tlog`:**
   - Implement RFC 6962 `buildConsistencyProof(leafHashes, oldSize, newSize)` and `verifyConsistencyProof(...)` in `src/merkle.mjs`.
   - Implement a `c2sp.org/tlog-witness` HTTP client (`POST /add-checkpoint`, `409` size resync, multi-witness quorum collection) in `src/witness.mjs` and wire `--witness-url` into `init`, `append`, and `cosign`.
2. **Scheduled witness refresh workflow:**
   - Add `.github/workflows/cosign-tlog.yml` with a single-writer `concurrency` group that runs on push to `docs/tlog/checkpoint` and on a cron schedule to refresh witness cosignatures (via `TLOG_WITNESS_KEY` secret or external `--witness-url`) without needing the log/operational private key.
3. **Production bootstrap on the key-holding machine:**
   - Generate or configure the witness key(s), run `./tlog init --log-key <operational-key> ... --commit`, push `docs/tlog/`, publish `_dnsid.pages.dnsid-gh.com` TXT with `lr=c2sp-tlog:public:https://pages.dnsid-gh.com/tlog#<stream-id>`, and append the bilaterally signed `ISSUANCE` event.
4. **Go SDK provider (`dnsid-go`):**
   - Implement `log/c2sptlog/github` (`c2sptlog.Appender`, `RefreshCheckpoint`, `KeyProvider` note-signer adapter) and verify end-to-end interoperability by running `c2sptlog.NewVerificationRegistry` (both pinned `PolicyURL` and `Discovery: true`) against `https://pages.dnsid-gh.com/tlog`.

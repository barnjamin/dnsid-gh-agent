# dnsid-gh-agent

GitHub Pages site and DNSid `c2sp-tlog` transparency log for `agent.dnsid-gh.com`.

## Published Endpoints

GitHub Pages serves `docs/` with `.nojekyll` enabled:

- `https://agent.dnsid-gh.com/.well-known/jwks.json` — operational Ed25519 public key
- `https://agent.dnsid-gh.com/clients/agent.json` — OAuth client metadata
- `https://agent.dnsid-gh.com/tlog/checkpoint` — C2SP signed & witness-cosigned checkpoint (`c2sp.org/tlog-checkpoint`)
- `https://agent.dnsid-gh.com/tlog/dnsid-policy` — C2SP trust policy (`c2sp.org/tlog-policy`)
- `https://agent.dnsid-gh.com/tlog/dnsid-trust-profile` — DNSid discovery profile (`c2sptlog.TrustProfile`)
- `https://agent.dnsid-gh.com/tlog/tile/<L>/<N>[.p/<W>]` — RFC 6962 Merkle hash tiles (`c2sp.org/tlog-tiles`)
- `https://agent.dnsid-gh.com/tlog/tile/entries/<N>[.p/<W>]` — big-endian `uint16` length-prefixed JCS lifecycle entry bundles

Log origin: `agent.dnsid-gh.com/tlog`
Log verifier key (derived from `docs/.well-known/jwks.json`):

```text
agent.dnsid-gh.com/tlog+a1d49965+AdRH2dsDQ9/N1hG5S4l79OgSCDNwj9D7fzbFBRjD7e8o
```

## Key Handling

Use Node.js 22.23.4 or a compatible newer release. Run `npm ci --ignore-scripts` to install the pinned DNSid TypeScript SDK. For development against a built `~/dnsid-ts` checkout, run `npm run sdk:local` instead. This links the local packages without changing the lockfile.

Keep all private keys outside this repository.

- **Log key:** Uses the DNSid operational Ed25519 private key matching `docs/.well-known/jwks.json` (accepts private JWK, private JWKS, PKCS#8 PEM, or `PRIVATE+KEY+...` note key via `--log-key` or `DNSID_OP_KEY`).
- **Witness key:** `@dnsid-ai/log-c2sp-tlog` requires a witness cosignature quorum (`0x04` `cosignature/v1`) for `public` scope logs and rejects reusing the log public key as a witness key. Store a separate witness key outside the repo (or use `--scope testnet` / `private-<name>` when testing without a witness).

## Setup and Usage

Steps 1–3 are for a new log only. For the existing log, use the key paths in step 2 and skip to step 4.

1. Generate a witness key outside the repository:

```sh
./tlog keygen --out ~/.dnsid/agent.dnsid-gh.com/witness.key --role witness
```

2. Initialize `docs/tlog/` signed by the operational key and cosigned by the witness key:

```sh
export DNSID_OP_KEY=~/.dnsid/agent.dnsid-gh.com/private.jwk
export TLOG_WITNESS_KEY=~/.dnsid/agent.dnsid-gh.com/witness.key

./tlog init --commit
```

3. Prepare, sign, and append a DNSid `ISSUANCE` event (bilaterally signed by entity key `ae` and operational key `op`):

```sh
./tlog prepare issuance \
  --gi dnsid-gh.com \
  --ek /path/to/dnsid-ek.json \
  --out /tmp/issuance.json

./tlog sign --in /tmp/issuance.json --role ae --key /path/to/entity-private.json --gi dnsid-gh.com
./tlog sign --in /tmp/issuance.json --role op --key "$DNSID_OP_KEY" \
  --gi dnsid-gh.com --ek /path/to/dnsid-ek.json

./tlog append --in /tmp/issuance.json --commit
git push
```

Each issuance signer must supply the expected governance ID and trust the other party's public key independently. The entity signer reads the operational key from `docs/.well-known/jwks.json` unless you specify `--ku`. For a detached rotation, give the new signer `--prev-ku` to verify the previous signature.

4. Append subsequent lifecycle events (`key-rotation`, `delegation`, `revocation`, `retirement`, `migration`); `prepare` automatically derives `seq`, `prev_event_id`, and `prev_state_hash` from `docs/tlog/`:

```sh
./tlog prepare key-rotation \
  --prev-op-key "$DNSID_OP_KEY" \
  --new-op-key /path/to/new-op-private.json \
  --out /tmp/rotation.json

./tlog append --in /tmp/rotation.json --commit
git push
```

5. Refresh the witness cosignature timestamp without modifying the tree (for verifiers enforcing `CheckpointMaxAge`):

```sh
./tlog cosign --commit
git push
```

6. Verify or inspect the local log:

```sh
./tlog verify
./tlog inspect
```

## Remote witnesses

Obtain each witness's cosignature/v1 verifier key independently. Register the log origin and log verifier key with the witness before initialization. For a remote-only log, unset `TLOG_WITNESS_KEY` and replace the local witness commands above with:

```sh
./tlog init --witness-url "$URL" --witness-vkey "$VKEY" --commit
./tlog append --in /tmp/issuance.json --witness-url "$URL" --commit
./tlog cosign --witness-url "$URL" --commit
```

Use HTTPS prefixes without `/add-checkpoint`. Repeat the URL and key pair for each witness at initialization. Repeat the URLs on subsequent commands. By default all configured witnesses must sign. Set `--threshold 2` at initialization for two signatures out of three configured witnesses.

Serialize writes across machines. If publication fails after a witness signs, reconcile the pending checkpoint before signing another entry. After an interrupted CLI write, check for an active writer before removing an empty `docs/tlog/.writer-lock`.

## Production setup

The log already contains the signed issuance for `agent.dnsid-gh.com`. Do not initialize it again. This identity is separate from `pages.dnsid-gh.com`.

1. Set the Actions secret `TLOG_PUSH_TOKEN` to a token with Contents read/write access to this repository. A push with the default Actions token does not trigger a branch-based Pages build.
2. Set `TLOG_WITNESS_KEY` in Actions to the **contents** of the dedicated witness key file, or set the repository variable `TLOG_WITNESS_URLS` to one witness prefix per line. Configure both for a mixed quorum. Keep entity and operational keys out of Actions. The [workflow](.github/workflows/cosign-tlog.yml) refreshes on checkpoint pushes to main and every 15 minutes.
3. For a new identity, push the initialized log and signed issuance to the Pages branch. Publish the entity-signed [DNS TXT record](TLOG_DESIGN.md#31-dns-anchor) using the exact `lr` from `./tlog inspect`, without the entry index.
4. After DNS and Pages update, run `./tlog verify --published`. This uses `@dnsid-ai/sdk/node` and `@dnsid-ai/log-c2sp-tlog` to check each active identity with both the policy URL and discovery. It requires a witness timestamp no older than 30 minutes.

## Testing

```sh
npm test
```

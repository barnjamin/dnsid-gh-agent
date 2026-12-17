# dnsid-gh-agent

GitHub Pages site and DNSid `c2sp-tlog` transparency log for `pages.dnsid-gh.com`.

## Published Endpoints

GitHub Pages serves `docs/` with `.nojekyll` enabled:

- `https://pages.dnsid-gh.com/.well-known/jwks.json` — operational Ed25519 public key
- `https://pages.dnsid-gh.com/clients/agent.json` — OAuth client metadata
- `https://pages.dnsid-gh.com/tlog/checkpoint` — C2SP signed & witness-cosigned checkpoint (`c2sp.org/tlog-checkpoint`)
- `https://pages.dnsid-gh.com/tlog/dnsid-policy` — C2SP trust policy (`c2sp.org/tlog-policy`)
- `https://pages.dnsid-gh.com/tlog/dnsid-trust-profile` — DNSid discovery profile (`c2sptlog.TrustProfile`)
- `https://pages.dnsid-gh.com/tlog/tile/<L>/<N>[.p/<W>]` — RFC 6962 Merkle hash tiles (`c2sp.org/tlog-tiles`)
- `https://pages.dnsid-gh.com/tlog/tile/entries/<N>[.p/<W>]` — big-endian `uint16` length-prefixed JCS lifecycle entry bundles

Log origin: `pages.dnsid-gh.com/tlog`  
Log verifier key (derived from `docs/.well-known/jwks.json`):

```text
pages.dnsid-gh.com/tlog+0afcc1f0+AWkkvcHaYmQtjiAc3Ppjp8SRSZCQXFJNeGd1oTEgAq4F
```

## Key Handling

Requires Node.js >= 20 (zero external dependencies). Keep all private keys outside this repository.

- **Log key:** Uses the DNSid operational Ed25519 private key matching `docs/.well-known/jwks.json` (accepts private JWK, private JWKS, PKCS#8 PEM, or `PRIVATE+KEY+...` note key via `--log-key` or `DNSID_OP_KEY`).
- **Witness key:** `github.com/dnsid-ai/dnsid-go/log/c2sptlog` requires a witness cosignature quorum (`0x04` `cosignature/v1`) for `public` scope logs and rejects reusing the log public key as a witness key. Store a separate witness key outside the repo (or use `--scope testnet` / `private-<name>` when testing without a witness).

## Setup and Usage

1. Generate a witness key outside the repository:

```sh
./tlog keygen --out ~/.config/dnsid-tlog/pages.dnsid-gh.com-witness.key --role witness
```

2. Initialize `docs/tlog/` signed by the operational key and cosigned by the witness key:

```sh
export DNSID_OP_KEY=~/.dnsid/pages.dnsid-gh.com/operational-private.json
export TLOG_WITNESS_KEY=~/.config/dnsid-tlog/pages.dnsid-gh.com-witness.key

./tlog init --commit
```

3. Prepare, sign, and append a DNSid `ISSUANCE` event (bilaterally signed by entity key `ae` and operational key `op`):

```sh
./tlog prepare issuance \
  --gi dnsid-gh.com \
  --ek /path/to/dnsid-ek.json \
  --out /tmp/issuance.json

./tlog sign --in /tmp/issuance.json --role ae --key /path/to/entity-private.json
./tlog sign --in /tmp/issuance.json --role op --key "$DNSID_OP_KEY"

./tlog append --in /tmp/issuance.json --commit
git push
```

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

## Testing

```sh
npm test
```

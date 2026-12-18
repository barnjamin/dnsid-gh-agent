# dnsid-gh-agent

GitHub Pages serves [agent.dnsid-gh.com](https://agent.dnsid-gh.com) from `main:/docs`. The agent publishes its [public keys](docs/.well-known/jwks.json) and [transparency log](docs/tlog/). The accountable entity publishes the [agent status](https://dnsid.dnsid-gh.com/status/agent.dnsid-gh.com.json).

## Verify the identity

From an up-to-date checkout of `main`, use Node.js 22.23.4 or a compatible newer release:

```sh
npm ci --ignore-scripts
./tlog verify
./tlog verify --published
```

The first command after installation checks the local log. The second also checks DNS, the live keys and status, and non-revocation using both the policy URL and trust-profile discovery. Expect two `SDK verified` lines and `status=ACTIVE`.

For an independent check with the DNSid CLI, use a policy from a trusted checkout:

```sh
dnsid record verify --log-policy docs/tlog/dnsid-policy agent.dnsid-gh.com
```

Expect `VALID` and `ACTIVE`. See [how the log works](TLOG_DESIGN.md) for trust options and checkpoint troubleshooting.

## TODO

- [ ] Design an independently operated GitHub Actions witness that complies with [C2SP tlog-witness](https://c2sp.org/tlog-witness). Compare polling with `repository_dispatch` for triggering submissions to `POST /add-checkpoint`.
  - The witness owner controls the signing key and stores the last accepted checkpoint outside this repository.
  - Before every signature, verify the log origin and signature against a pinned key. Reject smaller trees and same-size trees with different roots. Allow a timestamp refresh for the same size and root. For growth, require a valid Merkle consistency proof from the last accepted checkpoint.
  - Serialize updates and persist the accepted checkpoint before returning a `cosignature/v1` signature. Handle HTTP 409 size mismatches by rebuilding the proof from the witness's reported size.
  - Verify the cosignature before publication. Require the independent witness in the verifier policy and distribute its public key independently of this repository.
- [ ] Update `dnsid-gh-entity/docs/status/agent.dnsid-gh.com.json` after a verified revocation or retirement. Set `lastTransitionAt` to the event time. Until automated, the entity must update this file manually.

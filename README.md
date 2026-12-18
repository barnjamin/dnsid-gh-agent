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

- [ ] Enable DNSSEC for `dnsid-gh.com`. Evaluate Cloudflare DNS, verify the zone records before switching nameservers, then publish the DS record at the registrar and check the chain of trust.
- [ ] Separate the log signing key from the agent's operational key. Plan the policy transition so verifiers can validate existing checkpoints and the agent can rotate its key independently.
- [ ] Add a local trust-policy option to `./tlog verify --published`. Pin the log key, witness keys, and quorum from a trusted file. Reject a published policy that substitutes keys or weakens quorum.
- [ ] Make the witness forkable under a different GitHub account. Provide a setup command (e.g. `make witness-init`) to generate a fresh key outside the checkout, install the private key as a secret in the fork, and export only the public verifier key. Pin the initial checkpoint independently.
- [ ] Implement submissions to that witness under [C2SP tlog-witness](https://c2sp.org/tlog-witness). Compare polling with `repository_dispatch` for triggering submissions to `POST /add-checkpoint`.
  - The witness owner controls the signing key and stores the last accepted checkpoint outside this repository.
  - Before every signature, verify the log origin and signature against a pinned key. Reject smaller trees and same-size trees with different roots. Allow a timestamp refresh for the same size and root. For growth, require a valid Merkle consistency proof from the last accepted checkpoint.
  - Serialize updates and persist the accepted checkpoint before returning a `cosignature/v1` signature. Handle HTTP 409 size mismatches by rebuilding the proof from the witness's reported size.
  - Verify the cosignature before publication. Require the independent witness in the verifier policy and distribute its public key independently of this repository.

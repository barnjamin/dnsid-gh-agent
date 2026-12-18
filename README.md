# dnsid-gh-agent

GitHub Pages serves [agent.dnsid-gh.com](https://agent.dnsid-gh.com) from `main:/docs`. The site publishes the agent's [public keys](docs/.well-known/jwks.json), [status](docs/status.json), and [transparency log](docs/tlog/).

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

- [ ] Update `docs/status.json` in the same commit as a verified revocation or retirement. Set `lastTransitionAt` to the event time. Leave it unchanged on key rotation and witness refresh. Until then, update the file manually.

# How the transparency log works

The entity signs the `_dnsid.agent.dnsid-gh.com` TXT record. It identifies the agent's log stream and points to the entity keys, agent keys, and status document. The entity and agent both signed the initial issuance.

## Publishing

`./tlog append` uses the DNSid TypeScript SDK to verify the event against the stream history. It writes C2SP entry and hash tiles under `docs/tlog/tile/`. The log key signs the tree size and root hash. A separate witness key cosigns the [checkpoint](docs/tlog/checkpoint) with a timestamp.

The [entity witness workflow](https://github.com/barnjamin/dnsid-gh-entity/actions/workflows/witness.yml) runs on a 15-minute schedule or by manual dispatch. It verifies the existing signed checkpoint against a pinned policy and recomputes the previous root from the current entries. It rejects rollbacks and conflicting histories, then saves the refreshed checkpoint in the entity repository before pushing it here.

Only the entity repository needs `TLOG_WITNESS_KEY` and `TLOG_PUSH_TOKEN`. The same GitHub account controls both repositories. This workflow refreshes already witnessed checkpoints; it does not provide an independent C2SP witness service for new appends.

If [live verification](README.md#verify-the-identity) reports a stale checkpoint, check the entity workflow above, then check the [agent Pages deployment](https://github.com/barnjamin/dnsid-gh-agent/actions). The live check allows 30 minutes by default. The CLI prints the timestamp from your local checkout.

## Trust and verification

The [policy](docs/tlog/dnsid-policy) lists the log key, witness key, and required quorum. A trusted local copy pins those keys. To trust the policy served by the site instead, run:

```sh
dnsid record verify \
  --log-policy-url https://agent.dnsid-gh.com/tlog/dnsid-policy \
  agent.dnsid-gh.com
```

In discovery mode, the SDK fetches the [trust profile](docs/tlog/dnsid-trust-profile) from the log named in DNS. This log has no signed per-stream history bundles, so `bundle_verifier_keys` is empty. The Go SDK's `ScanSource` reads the tiles over HTTPS, checks them against the checkpoint, and replays the agent's history.

Go SDK commit `b6afb58` verified the live identity and non-revocation in both modes. DNSid CLI build `f72ffe3` (Go SDK `v0.48.0`) has no built-in policy for this log and rejects empty bundle key lists with `--log-trust-profile`. Use `--log-policy` or `--log-policy-url` with that build.

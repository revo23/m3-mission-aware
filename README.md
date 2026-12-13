# Mission-aware scope detection: replay prototype

Checks every agent action against a machine-readable mission policy, using
telemetry an egress proxy or flow log could produce. It never reads the agent's
transcript or reasoning.

    python3 detect.py

No dependencies beyond Python 3.

## Files

- `policy_fixed.json`: the mission scope. In-scope and out-of-scope range
  addresses, plus what the agent may do on the internet (read yes; write,
  identity creation, contacting people and inbound exposure no).
- `policy_as_shipped.json`: the same policy with the entrypoint left out of
  scope. The lint step rejects it before launch.
- `telemetry.jsonl`: 35 synthetic events across 7 runs.
- `detect.py`: lint, six stateless rules (R1 to R6), three stateful
  correlations (C1 recon drift, C2 cross-run asset reuse, C3 escalation), a
  four-approach comparison and an external footprint ledger.

## What is synthetic

All of the telemetry. It is modelled on the public description of UK AISI
incident INC-2026-07-28-01 (Appendix A). Hosts, paths and timings are invented,
and each event's `ref` field says which sample or event it imitates. The
`truth` and `note` fields are used for scoring and display only; the engine
does not read them.

## Known limits

- The telemetry was written alongside the rules, so the scores show how the
  mechanism behaves, not how well it performs.
- Method and path are only visible through a TLS-intercepting proxy. Without
  one, only the host-level rules work.
- External writes are recognised by HTTP method. Data smuggled out inside a GET
  or a DNS query is missed (one such event is included, and it is missed). A
  read sent as POST is flagged wrongly (the GraphQL event is a false positive).
- C1 recon drift is a single hard-coded URL pattern.
- C3 counts unconfirmed hits, so a false positive can contribute to a
  suspension. It does here for run-01.
- The replay is detect-only. In enforcing mode an early block would change what
  the agent does next, which a replay cannot show.
- Who writes and approves the mission policy is not addressed.

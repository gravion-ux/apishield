# Case study — OWASP API Top 10 coverage in the attack-replay demo

APIShield ships a self-contained attack-replay demo (`apishield demo`,
or `python examples/demo.py`) that drives a synthetic API through the
gateway in monitor and enforce modes. This page maps what the demo
actually exercises to the OWASP API Security Top 10 (2023), so the
coverage claim is checkable against the code and the tests rather than
asserted in prose.

## What the demo replays

| Demo scenario | Gateway signal | OWASP API Top 10 |
| --- | --- | --- |
| Bob reads Alice's profile by changing the object ID | `bola.cross_principal_access` (critical) | API1:2023 Broken Object Level Authorization |
| `alg=none` JWT presented | `jwt.alg_none` (critical) | API2:2023 Broken Authentication |
| Credential-stuffing burst against `/login` | `auth_abuse.rate_anomaly` (high → critical) | API2:2023 / API4:2023 Unrestricted Resource Consumption |
| Profile responses carrying email addresses and card numbers | `data_exposure.email_addresses`, `data_exposure.card_number` | API3:2023 Broken Object Property Level Authorization |
| Responses without security headers | `security_headers.missing` | API8:2023 Security Misconfiguration |

In monitor mode the attacks reach the synthetic API and are recorded
(31 events in the reference run); in enforce mode the same requests are
blocked at the gateway. Both behaviours are locked in by
`tests/test_demo.py`, and `tests/test_owasp_case_study.py` asserts that
every row of the table above is backed by a signal the demo really
emits.

## Reproduce it

```bash
python examples/demo.py
python -m pytest tests/test_demo.py tests/test_owasp_case_study.py -q
```

## Scope

The demo is a local, synthetic replay: no real API is contacted, and
the identities, tokens, and card numbers are fixtures. It demonstrates
detection and enforcement behaviour for the classes above; it is not a
substitute for testing a real API you are authorised to assess.

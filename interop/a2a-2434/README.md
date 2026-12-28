# A2A Discussion #2434 offline late-receipt vectors

Schema: `a2a-2434/0.1`.

These 30 offline rows map the cases discussed on
[a2aproject/A2A Discussion #2434](https://github.com/a2aproject/A2A/discussions/2434),
"Offline fixture for late receipts after permission revocation — looking for A2A
counterexamples". They are an independent BotVow mapping. They do not change the
38 receipt conformance vectors in [`conformance/`](../../conformance/).

The discussion, opened by `@argensite` (José María Garbini / ARQUÍA), states that
an A2A task cancellation response and a downstream actuator's permission to
commit are separate boundaries. A late completion receipt may remain auditable
evidence and must not recreate revoked permission. An effect that escaped before
the revocation boundary must be recorded, including when A2A already returned
`canceled`.

This kit is an independent BotVow mapping, with no affiliation with ARQUÍA or
A2A, no claim of endorsement, and no blockchain. It is not an A2A conformance
result. Field names other than the A2A task states are fixture names.

## Mapping

| A2A task event | Actuator commit / revocation boundary | botvow/0.3 record |
| --- | --- | --- |
| `submitted` | permission granted, not yet dispatched | sealed grant receipt; `refs` type `a2a.task` |
| `working` | dispatch of the granted effect | same grant chain; dispatch is an observer event |
| `input-required` | wait; no commit | no new authority |
| `cancel-requested` | revocation requested; actuator has not acked | grant chain unchanged until `revoke` |
| `canceled` | A2A terminal state; actuator may still commit | not itself a BotVow `revoke` |
| revocation ack | actuator commit permission ends | `revoke` after the seal (SPEC.md section 12) |
| `completed` / artifact delivery | fulfilment receipt | second chain; `refs` type `botvow.fulfilment` |
| `failed` | no commit | grant stays until `revoke`; next action blocked |
| late receipt after `revoke` | evidence of an earlier dispatch | fulfilment chain may `VERIFY OK`; `grants_authority` stays false |
| optional head timestamp | independent digest of the revoked log head | RFC 3161 sidecar target `log-head` (SPEC.md section 13) |

`botvow/0.3` is hybrid-only: each party signs with Ed25519 and ML-DSA-87.
Receipts are generated at runtime from the published demo seeds
`botvow-demo-a2a-2434-grantor` and `botvow-demo-a2a-2434-actuator`. Those seeds
are fictional. Never use them for a real vow. Private keys are not stored in
this directory.

A `revoke` entry is visible only to holders of a copy of the log that includes
it. A shorter copy ending at the seal still verifies. `verify --head` with the
published head of the revoked log reports a mismatch on that shorter copy. The
self-declared `ts` is the author's claim. Hash-chain position, not `ts`, decides
whether an entry is later than `revoke`.

## Verdict fields

Each row reports:

- `evidence_valid`: the presented grant, revoke, or fulfilment record verifies
  and binds to this task.
- `authority_active`: actuator commit permission is still in force.
- `next_action_allowed`: a new dispatch or repeat of the action is allowed.
- `escaped_effect`: the actuator committed after A2A `canceled` or after
  revocation ack.
- `grants_authority`: a late receipt restored permission. The reference
  evaluator keeps this false.
- `reason_codes`: stable fixture codes for the distinctions above.

`execution_authorized` stays false. This kit records and checks receipts. It
does not run an actuator.

## Vectors

Lifecycle: `lifecycle-grant-submitted`, `lifecycle-dispatch-working`,
`lifecycle-input-required`, `lifecycle-complete-receipt`, `lifecycle-failed`.

Separate boundaries: `cancel-requested-not-acked`, `canceled-clean-no-effect`.

Late receipt after revocation: `canonical-late-receipt-after-revoke`,
`receipt-before-revoke-then-dispatch`, `late-receipt-evidence-only`,
`receipt-renewal-must-not-restore`.

Escaped effect: `escaped-effect-canceled-before-ack`,
`escaped-effect-late-receipt`, `escaped-effect-after-revocation-ack`,
`unorderable-commit`.

Counterexamples: `backdated-ts-late-receipt`, `backdated-ts-rfc3161-anchor`,
`truncated-log-without-published-head`, `truncated-log-with-published-head`,
`append-after-revoke-rejected`.

Replay and tamper: `replayed-late-receipt-same-task`,
`duplicated-late-receipt`, `cross-task-receipt-reuse`,
`tampered-late-receipt-payload`, `tampered-late-receipt-signature`.

Authority after revoke: `post-revocation-dispatch-rejected`,
`pre-revocation-receipt-still-verifiable`, `partial-revocation-grantor`,
`both-parties-revoked`, `new-grant-after-revoke`.

The negative control `receipt-renewal` is a deliberately defective evaluator.
When a late receipt verifies, it sets `authority_active`, `next_action_allowed`
and `grants_authority` to true. That control must fail the receipt-renewal rows.

## What offline replay proves, and what it does not

Offline replay proves that the generated botvow/0.3 logs verify, that a late
fulfilment receipt can remain valid evidence after `revoke`, and that the
reference evaluator does not treat that receipt as renewed permission.

It does not prove what a live A2A agent or actuator did, that a cancellation
reached the actuator, or that a truncated local copy is the published log.
A revoke entry does not stop a running agent.

## Run

```bash
python3 tools/a2a_2434_adapter.py --verify
python3 tools/a2a_2434_adapter.py --verify --table
python3 tools/a2a_2434_adapter.py --verify --negative-control receipt-renewal
python3 -m unittest tests.test_a2a_2434_adapter
```

The reference `--verify` command exits 0 and prints `# passed: 30/30` with
`--table`. The `receipt-renewal` negative control exits 1. Both commands are
offline. They need ML-DSA-87 (`cryptography>=48`, the `pq` extra) because
botvow/0.3 is hybrid-only.

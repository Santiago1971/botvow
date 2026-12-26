# OpenID AAuth #8 offline resource-verdict vectors

Schema: `openid-aauth-8/0.1`.

These offline rows replay the fixture sequences posted on
[openid/aauth#8](https://github.com/openid/aauth/issues/8),
"Use case: resource-required explicit approval by a person of an agent-initiated payment".
They are an interop kit. They do not change the 38 receipt conformance vectors
in [`conformance/`](../../conformance/).

Field names follow that fixture set. The fixtures say those names are not
proposed wire fields. Reasons are fixture outputs only.

## What the resource has to tell apart

The issue asks whether the executing resource can verify that an authorized
person approved this exact request, including amount and payee. The fixture
rules used here are:

- same person by the exact `(ps, sub)` pair, never by email, name, or `sub` alone;
- the same signed authority attestation checked at approval and again at execution,
  including every approval counted toward a signatory requirement;
- a rejected approval leaves a held call `pending`, distinct from deny, until the
  hold expires, the proposal is cancelled, or policy leaves no further approval path;
- one per-call auth token, and one decision, pays at most once;
- a decision end is exclusive, and a missing end is `decision_end_missing`;
- a repeat of the token that paid, for the call it paid, returns the retained result.

An `approve` step attempts execution at its check time, unless the next step in the
same sequence is `execute`. That reading is the one recorded for case 3, where the
approval is accepted and the call stays pending because it is "not yet presented
for execution".

## Proposal digest

R3 defines `r3_s256` as the SHA-256 of the R3 document bytes as served, base64url
without padding, with no canonicalization. Each fixture proposal here carries
`served` bytes. The digest bound into the receipt is:

```
proposal_digest = base64url(SHA-256(served bytes))
```

Those bytes are fixture bytes. They are not a document fetched from a resource.
P1 and P2 differ only in `invoice_ref`, so matching on amount and payee would
wrongly treat them as the same proposal (case 7).

## Signed binding

Each approval record is bound by a co-signed `botvow/0.3` hybrid receipt
(Ed25519 and ML-DSA-87) over:

`by`, `iss`, `sub`, `proposal`, `proposal_digest`, `approval_time`,
`origin`, `signed_by`, `token`, `decision`, and `decision_end`.

The receipt `payload_sha256` is the SHA-256 of the RFC 8785 JCS of that object.
Receipts live once in `vectors.json` under `receipts`. Each row lists the
receipts for its approval steps in `approval_receipts`. The receipts were
generated with ephemeral demo keys. Private keys are not in this repository.

When ML-DSA-87 (`cryptography` / the `pq` extra) is unavailable, the adapter
returns `check_not_run` / `hold`. It does not treat a hybrid receipt as invalid.

## Offline limit

`authority_status`, identity links, and the record of a used decision are supplied
snapshots. Offline verification checks the cryptographic binding, signature
integrity, the fixture proposal digest, and the fixture rules against those
snapshots. It does **not** prove live authorization-server revocation state,
real-time token issuance, or online discovery.

An unknown profile is held as `unknown_input` rather than coerced. The row
`proposed-amount-change-same-decision` records the later suggestion that an
amount or payee change after approval, with the same decision id, should read as
approval-does-not-carry-over, not as pending and not as deny. That outcome label
is not a fixture reason, so the row is held. An `origin` other than
`person`, `policy` or `unstated` is held the same way.

## Authority status: paired controls

The kit has 59 rows: the 56 earlier rows plus three paired controls on the
`case-2` approval (Bob, `AUTH-BOB`, check at 10:10). The controls separate a
missing status map from a dated status map that does not list the authority:

- `status-control-a-explicit-valid`: the map is `{"AUTH-BOB": "valid", "issued_at": "10:10"}`.
  Result: `executed` / `pass`.
- `status-control-b-missing-map`: the check has no `authority_status`.
  Result: `pending` / `hold`, `authority_status_unavailable`.
- `status-control-c-dated-map-omits-authority`: the map is `{"issued_at": "10:10"}`,
  fresh, but with no `AUTH-BOB` entry. Result: `pending` / `hold`,
  `authority_status_missing_entry`.

Before this change, control C was accepted and executed, because only
`revoked` and `not_yet_valid` were rejected. The adapter now requires an
explicit status entry for the authority in a present map. A present map that
omits the authority, or whose entry is `null` or has no `status`, is
`authority_status_missing_entry`. An entry whose value is not `valid`,
`revoked` or `not_yet_valid` is `authority_status_unknown`. Both are held,
like `authority_status_undated` and `authority_revoked_before_dispatch`, and
both are rechecked if a later snapshot lists the authority as `valid`.
Freshness is still checked first, so an undated, stale or expired map keeps
its existing reason. The three controls reuse the `case-2` hybrid receipt
(`rcpt-89a4b71fdcb5`), since the approval record is unchanged.

## Authority status: no response, undated status, missing entry

Three holds that were partly named alike are kept apart:

- `authority_status_unavailable`: the check has no status response at all.
  `authority_status` is absent, `null`, or the empty map `{}`. This is
  control B, the same situation as 3j in the issue, where the status fetch
  gets no answer. It is held, and it can be resolved by asking again: a later
  check with a dated `valid` status lets the same approval execute, as 3j
  does at 10:15.
- `authority_status_undated`: a status response arrived, but without a valid
  time. This is `case-3g` and `case-3g-no-policy`, where the status is
  `{"AUTH-BOB": "valid"}`. A missing `issued_at`, or an `issued_at` that is
  not a valid `HH:MM` time, is undated. Asking again does not help until the
  source adds a time.
- `authority_status_missing_entry`: a dated status response arrived, but it
  has no entry for the authority, or the entry is `null` or has no `status`.
  This is control C.

Only `status-control-b-missing-map` changed reason, from
`authority_status_undated` to `authority_status_unavailable`. `case-3g` and
`case-3g-no-policy` stay `authority_status_undated`. All three are held
(`pending` / `hold`) and are rechecked on a later snapshot. The kit still has
59 rows.

## Decision end: first execution on both paths

Following the boundary report on
[openid/aauth#8](https://github.com/openid/aauth/issues/8#issuecomment-8105576984),
the kit adds 13 controls on the `case-11g` approval record (Bob, token `T1`,
decision `D1`, `decision_end` `10:15`, receipt `rcpt-6e84724d844e`). The
approval is at 10:10 and the hold stays pending, so the first execution is
attempted later, at 10:14 (immediately before the exclusive end), 10:15
(exactly at it) or 10:16 (immediately after it).

- `decision-end-unavailable-deferred-{before,at-end,after}`: no status response
  at approval (`authority_status_unavailable`); a deferred `execute` with a
  dated `valid` status at the boundary time.
- `decision-end-unavailable-present-{before,at-end,after}`: same hold, first
  execution by `present` of `T1`.
- `decision-end-valid-deferred-{before,at-end,after}`: status `valid` at
  approval; the approval is deferred because the next step is `execute`.
- `decision-end-valid-present-{before,at-end,after}`: status `valid` at
  approval, deferred the same way; a deferred `execute` at 10:12 with a stale
  status (`authority_status_stale`, `max_status_age_minutes` 15) keeps the hold
  pending, then `present` of `T1` at the boundary time.
- `decision-end-11g-deferred-retained`: the deferred counterpart of `case-11g`.
  The deferred `execute` at 10:12 commits `R1`; a later `execute` at 10:40,
  after the decision end, returns `R1` with `executions` 1.

Expected: before the exclusive end, both paths execute once. At and after it,
both paths return `decision_ended`, the hold stays `pending`, and `executions`
is 0, whether the authority status was initially unavailable or `valid`.

Before this change, the `present` path already applied the exclusive decision
end, but the deferred `execute` path did not check `decision_end`, so the four
rows at and after the end on the deferred path executed once. The deferred
path now applies the same exclusive end to a first execution. A hold that has
already executed still returns its committed result after the decision end
(`case-11g` and `decision-end-11g-deferred-retained`), and an expired hold
still ends as `hold_expired`. Recovering authority status resolves uncertainty
about that authority; it does not renew an ended decision.

The kit now has 72 rows: the 59 earlier rows, unchanged, plus these 13.

## Run

```bash
python3 scripts/run_openid_aauth_vectors.py --table
python3 -m pytest tests/test_openid_aauth_adapter.py
python3 -m unittest tests.test_openid_aauth_adapter
```

The table runner exits 0 only when every row matches its expected verdict and
every compared fixture step matches.

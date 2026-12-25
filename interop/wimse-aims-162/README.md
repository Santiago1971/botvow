# WIMSE AIMS #162 offline constraint-binding vectors

Schema: `wimse-aims-162/0.1`.

These offline rows replay the cases discussed on
[ietf-wg-wimse/draft-ietf-wimse-aims#162](https://github.com/ietf-wg-wimse/draft-ietf-wimse-aims/issues/162),
"Section 10.7: preserve confirmed operation constraints through resource-server enforcement".
They are an interop kit. They do not change the 38 receipt conformance vectors
in [`conformance/`](../../conformance/).

The issue's "Section 10.7" is the Human in the Loop section. In
draft-ietf-wimse-aims-01 that section is 10.8. The transaction-token sentence
the issue cites as Section 10.5 is Section 10.6 in -01.

Field names are fixture names. They are not proposed wire fields. The
consolidated text posted on 24 December 2026 is a proposal, not a ratified
change to the draft.

## What the rows tell apart

- A user confirmation of "transfer 20 to account A" is enforced only when the
  authorization preserves the confirmed operation, its target, and the
  authorization-relevant parameters, and those constraints are available to
  the resource server through `authorization_details` in an access token or a token introspection response.
- A broad transfer scope that does not preserve the confirmed amount and
  recipient is `constraints_not_preserved`, including when the supplied
  request happens to match the confirmed transfer.
- The target is part of what was confirmed. Removing member M1 from team T1
  does not authorize the same removal on team T2.
- Reusing an earlier declaration binding after the bundle, task, or action
  declaration changed is `G1_SUBJECT_MISMATCH`. When only a fictional
  external tool definition changed, the declaration check is `EXPECTED_MISS`.
  That pass is a stated boundary, not resource-server enforcement.
  `execution_authorized` stays false.
- A match at an enforcement point in front of the resource server does not
  show that the resource server enforced the same constraints.
- The content presented for confirmation is compared with the content the
  authorization digest covers. A screen drawn separately can differ while
  the signature and the enforcement constraints agree.
- If the presented content can hold personal data, the fixture digest also
  covers a high-entropy salt kept with the record of the content. A salt
  carried in the authorization is rejected. An unsalted digest of
  low-entropy personal content is held, because a plain digest does not hide
  that content.
- Local UI confirmation alone is not sufficient authorization.
- Binding the confirmation to the tool definition is left out of #162 and is
  held as `unknown_input`.
- A previously granted approval cannot resolve a tool-contract integrity
  hold. An unchanged input schema can still conceal a change in the tool's
  behavior.

## Presented-content digest

The proposed text says the authorization SHOULD be bound to the content that
was presented, "for example through a digest". It does not ratify an
encoding. The fixture rule is:

```
unsalted: SHA-256(JCS(presented content))
salted:   SHA-256(JCS({"content": presented content, "salt": salt}))
```

with `digest_alg = "sha256"` and `canon = "jcs-rfc8785"`. Any other
encoding is held as `unknown_input`.

## Signed binding

Each confirmation record is bound by a co-signed `botvow/0.3` hybrid receipt
(Ed25519 and ML-DSA-87) over:

`confirmation_id`, `decision`, `operation`, `target`, `parameters`,
`scope`, `constraints_preserved`, `available_to_resource_server`,
`presented_digest`, `digest_alg`, `canon`, and `salt_covered`.

The receipt `payload_sha256` is the SHA-256 of the RFC 8785 JCS of that
object. Receipts live once in `vectors.json` under `receipts`. Each row
names its receipt with `receipt_id`. The receipts were generated with
ephemeral demo keys. Private keys are not in this repository.

When ML-DSA-87 (`cryptography` / the `pq` extra) is unavailable, the adapter
returns `check_not_run` / `hold`. It does not treat a hybrid receipt as invalid.

## Offline limit

The request, the declaration, the enforcement point, and the record of the
presented content are supplied snapshots. Offline replay verifies the signed
constraint binding, the digest and canonicalization, and the enforcement
logic against those snapshots. It does **not** prove live authorization-server
issuance, online revocation, transport-layer proof of possession, or
resource-server execution.

A matching presented-content binding shows what was presented for
confirmation. It does not show that the User read or understood it.

## Run

```bash
python3 scripts/run_wimse_aims_vectors.py --table
python3 -m pytest tests/test_wimse_aims_adapter.py
python3 -m unittest tests.test_wimse_aims_adapter
```

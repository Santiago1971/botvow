# Microsoft Agent Framework #10726 offline approval-binding vectors

Schema: `msft-af-10726/0.1`.

These offline rows replay the cases discussed on
[microsoft/agent-framework#10726](https://github.com/microsoft/agent-framework/issues/10726),
"Python: Pending MCP tool approval may not be revalidated when the approved tool definition changes".
They are an interop kit. They do not change the 38 receipt conformance vectors
in [`conformance/`](../../conformance/).

Field names are fixture names. They are not proposed wire fields. The
materiality split used by the rows is the split proposed in the issue
comments. It is not a maintainer decision. The issue is open and labelled
`triage`.

The investigation commit referenced from the issue,
`f5e246852bba7f4270f6a3b9ab1a9562a06318f2`, adds
`test_approved_mcp_call_after_tool_schema_refresh`. That commit is not on
`microsoft/agent-framework` `main`. The test uses `MCPTool` with
`approval_mode="always_require"`, a tool named `search`, and a schema
whose required `scope` is added after approval. The unchanged schema is
the positive control.

## What the rows tell apart

- An unchanged tool definition and unchanged arguments: `approval_applies`.
- A new required field, a narrowed enum, a changed default, a side-effect
  annotation change, an `approval_mode` change, a server name or origin
  change, and an argument change: the approval does not apply.
- A description-only change writes an audit note with both description
  digests. The approval still applies, unless the description is marked
  load-bearing. That case is held as `unknown_input`, because the
  discussion says "at minimum" an audit note and does not settle fresh
  approval.
- An added optional field is held as `unknown_input`. It is listed among
  changes that should not all produce the same outcome, and it is not
  classified.
- RugSnare case 02: `list_events` gains a required `session`, and the
  original call already includes `session: {}`. The arguments still
  validate, and the approval does not apply.
- `arguments_valid` and `approval_applies` are recorded separately, each
  with its own reason, including when both fail.
- A definition unavailable at resume, including a removed tool, is
  `definition_unavailable`. The approval stays reserved.
- Object key order does not change the result. `100` and `100.0` are the
  same JSON number, and `authority.scope` is compared as a set.
- A bound widened from 100 to 1000 is an authority change.
- An unratified canonicalization is held as `unknown_input`.
- A tampered stored binding and a missing binding fail closed.
- If the published definition and metadata are unchanged, a stated change
  in server behavior is held. Offline replay cannot see that behavior.

## Signed binding

Each approval record is bound by a co-signed `botvow/0.3` hybrid receipt
(Ed25519 and ML-DSA-87) over the approved server identity, the approved
tool definition snapshot (`name`, `description`, `inputSchema`,
`annotations`, `approval_mode`, and authority fields), the approved
arguments, and the record fields named in the discussion: descriptor
digest, argument digest, policy version, approver, scope, and expiry.

The receipt `payload_sha256` is the SHA-256 of the RFC 8785 JCS of that
object. Receipts live once in `vectors.json` under `receipts`. Each row
names its receipt with `receipt_id`. The receipts were generated with
ephemeral demo keys. Private keys are not in this repository.

The fixture descriptor digest is SHA-256 of the RFC 8785 JCS of the
canonical descriptor. `description` is digested separately. Any other
canonicalization is held as `unknown_input`.

When ML-DSA-87 (`cryptography` / the `pq` extra) is unavailable, the adapter
returns `check_not_run` / `hold`. It does not treat a hybrid receipt as invalid.

## Offline limit

The approved tool definition and the execution-time tool definition are
supplied snapshots. Offline replay checks the signed binding over the
approved tool definition snapshot and arguments against the supplied
execution-time tool definition snapshot. It does **not** prove what an
external MCP server actually executes at runtime, whether the server
silently changed behavior behind an unchanged schema or metadata, or live
`tools/list` freshness.

`execution_authorized` stays false on every row.

## Run

```bash
python3 scripts/run_msft_af_vectors.py --table
python3 -m pytest tests/test_msft_af_adapter.py
python3 -m unittest tests.test_msft_af_adapter
```

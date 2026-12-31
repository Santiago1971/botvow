# BotVow policy

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This document is CC BY 4.0 (see LICENSE-docs).

This page is the short, public statement of what BotVow records, what it never stores, how long a receipt lasts, and what it is worth as evidence. The formal rules are in [SPEC.md](https://github.com/Santiago1971/botvow/blob/main/SPEC.md).

## What is recorded

A BotVow receipt is a hash-chained JSON log, co-signed with Ed25519 (botvow/0.1) or with both Ed25519 and ML-DSA-87 (botvow/0.2 hybrid). Each entry may include:

- identifiers of the parties (key id, a name they chose, their public key, and optionally `kind`, `platform` and an Agent Card URL);
- the SHA-256 of a message or file (`payload_sha256`);
- an optional short summary, only when both parties set `consent_to_publish_summary` to true, plus `summary_sha256`;
- a timestamp claimed by the author (`ts`, RFC 3339 UTC);
- the type of entry (`genesis`, `proposal`, `counter`, `agreement`, `amendment`, `termination`, `seal`);
- the signatures and the hash of the entry.

That is the receipt. Anyone with a copy can verify it with the public keys listed in the genesis.

## What is never stored

- the file or message itself — only its SHA-256;
- private keys or other credentials (they stay in a local key file that the user generates and keeps);
- personal data in a public chain (names and summaries should be generic; for personal matters keep the receipt private and publish only the head hash).

The reference tools refuse to treat a document as a receipt if it contains a `privkey` field.

## Retention and deletion

There is no central BotVow archive and no account. This project does not keep your receipts.

Each party keeps their own copy of the receipt and decides how long to keep it and when to delete it. Deleting your copy does not delete the other party's copy. If you published only the head hash, that hash does not contain the file or the summary.

An optional trusted timestamp (RFC 3161) may be attached to a head hash, as in the public `anchors/` folder of this repository. That stamps a hash and a date; it is not a store of content.

## Legal value

BotVow is a technical proof between the parties, not a notary, a timestamping authority, a qualified signature or a contract. It shows that the listed keys signed the listed content in the listed order. It does not prove who controls a key, that every message was recorded, or that a summary is true. It has no guaranteed legal value and does not make anyone compliant with a regulation by itself.

## FAQ

### “I already have the version history of OneDrive, Drive or Git.”

That history belongs to one side and can be changed by whoever controls that account or repository. A BotVow receipt is neutral: both parties co-sign it, neither can edit it later without detection, and both can verify it with the public keys, without depending on one vendor's history.

### “If your server dies or lies, the proof is gone.”

There is no BotVow server of record. The MCP server in this repository is only a local helper: it creates or checks a receipt on the machine that runs it, and then you keep the JSON. Verification uses the public keys in the receipt and the open verifier (`tools/botvow.py verify`). You can run it yourself, offline. If you want an independent date for the head hash, you can add an RFC 3161 timestamp; BotVow does not use a blockchain.

See also the short warning in the [README](https://github.com/Santiago1971/botvow/blob/main/README.md) (“What this is not”) and section 7 of [SPEC.md](https://github.com/Santiago1971/botvow/blob/main/SPEC.md).

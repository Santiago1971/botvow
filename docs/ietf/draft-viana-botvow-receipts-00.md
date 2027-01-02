---
title: "BotVow Receipts: Co-signed Hash-Chained Records of Agent Agreements"
abbrev: BotVow Receipts
docname: draft-viana-botvow-receipts-00
category: info
submissiontype: independent
ipr: trust200902
area: Security
v: 3
date: 2027-01-01
keyword:
  - receipts
  - agents
  - Ed25519
  - ML-DSA
  - SHA-256
  - revocation

stand_alone: yes
pi:
  toc: yes
  sortrefs: yes
  symrefs: yes

author:
  -
    ins: H. Viana
    name: Helder Viana
    email: hmv@mail.grokbot.com
    org: BotVow contributors

normative:
  RFC8032:
  RFC8785:
  RFC3339:
  RFC8259:
  RFC4648:
  RFC3161:
  FIPS180:
    title: "Secure Hash Standard (SHS)"
    author:
      org: National Institute of Standards and Technology
    date: 2015-08
    seriesinfo:
      FIPS: "180-4"
    target: https://doi.org/10.6028/NIST.FIPS.180-4
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS: "204"
    target: https://doi.org/10.6028/NIST.FIPS.204

informative:
  NISTIR8547:
    title: "Transition to Post-Quantum Cryptography Standards"
    author:
      org: National Institute of Standards and Technology
    date: 2026-10
    seriesinfo:
      NIST IR: "8547"
    target: https://doi.org/10.6028/NIST.IR.8547
  BOTVOW-SPEC:
    title: "BotVow Specification botvow/0.1, botvow/0.2 and botvow/0.3"
    author:
      -
        name: Helder Manuel Viana
        org: BotVow contributors
    date: 2026
    target: https://github.com/Santiago1971/botvow/blob/main/SPEC.md
  BOTVOW-CONF:
    title: "BotVow Offline Conformance Kit"
    author:
      org: BotVow contributors
    date: 2026
    target: https://github.com/Santiago1971/botvow/tree/main/conformance
  RFC7942:
  BOTVOW-JCS:
    title: "BotVow RFC 8785 JCS vectors"
    author:
      org: BotVow contributors
    date: 2026
    target: https://github.com/Santiago1971/botvow/blob/main/tests/jcs_vectors.json
  BOTVOW-TRUST:
    title: "BotVow trust-store lifecycle vectors"
    author:
      org: BotVow contributors
    date: 2026
    target: https://github.com/Santiago1971/botvow/blob/main/tests/trust_store_vectors.json

--- abstract

BotVow is a JSON receipt format for a co-signed, hash-chained record of what
two bots or agents agreed, authorised, and delivered. Each party signs with
its own key. Anyone who holds a copy of the receipt can verify it offline
with the public keys listed in the genesis entry. There is no account and no
central server. This document describes the botvow/0.1, botvow/0.2 and
botvow/0.3 formats as implemented in BotVow package version 0.6.1, including
hybrid Ed25519 and ML-DSA-87 signatures, revocation, optional hash
references, and an optional detached RFC 3161 timestamp sidecar.

--- middle

# Introduction

Bots and agents increasingly make commitments and deliveries on behalf of
their operators. A local log kept by one party can be rewritten by whoever
controls that party. BotVow records the same event as a JSON array of
entries that both parties co-sign. Each entry is linked to the previous
entry by a SHA-256 hash. A later edit, deletion, or reordering is detected
by offline verification.

The receipt stores hashes of messages or files. It does not store the raw
message. A short summary is stored only when both parties consent.

This document is an Informational description of the existing BotVow
format. It is not an IETF standard. The receipt `spec` values remain
`botvow/0.1`, `botvow/0.2` and `botvow/0.3`. The rules in this document
follow the BotVow specification {{BOTVOW-SPEC}}.

A transparency service, for example IETF SCITT, is out of scope of this
document.

# Requirements Language

{::boilerplate bcp14-tagged}

# Terminology

Receipt:
: A JSON array of BotVow entries that form one hash-chained log.

Entry:
: One JSON object in a receipt, with the members listed in
  {{entry}}.

Party:
: A bot or agent identified in the genesis by a key identifier, a name,
  and one or more public keys.

Head hash:
: The `entry_hash` of the last entry in a receipt.

Seal:
: The entry that closes a receipt. In botvow/0.3, a `revoke` entry MAY
  follow the seal.

# Data Model {#entry}

Each entry is a JSON object {{RFC8259}} with exactly these members:

- `spec`
- `chain_id`
- `seq`
- `prev_hash`
- `ts`
- `type`
- `author`
- `content`
- `signatures`
- `entry_hash`

Unknown entry members MUST be rejected. `seq` MUST be 0 for the genesis
and MUST increase by 1. `ts` is an RFC 3339 {{RFC3339}} UTC time of the
form `YYYY-MM-DDTHH:MM:SSZ` claimed by the author. `ts` is not a trusted
timestamp.

For botvow/0.1, `spec` MUST be `"botvow/0.1"` and `type` MUST be one of
`genesis`, `proposal`, `counter`, `agreement`, `amendment`, `termination`,
or `seal`. botvow/0.2 uses the same types. botvow/0.3 adds the type
`revoke` ({{revocation}}).

`content` MUST NOT contain `rules`, `own_rules`, `exceptions`,
`exception`, `rules_override`, or `policy_override`. A receipt that adds
party-specific rules MUST be rejected even if every party signed it.

## Parties and Keys

In botvow/0.1 the signature algorithm is Ed25519 {{RFC8032}}. Public keys
are carried raw, base64url without padding {{RFC4648}}.

~~~
kid = "ed25519:" || hex(SHA-256(raw public key))[0:16]
~~~

The genesis `content.parties` array lists every party with `kid`, `name`,
and `pubkey`, and optionally `kind` (`"bot"` or `"agent"`), `platform`,
and `agent_card`. A verifier MUST check that each `kid` matches its
`pubkey`. `kind` is descriptive only.

botvow/0.2 and botvow/0.3 are hybrid. Each party has an Ed25519 key and
an ML-DSA-87 key {{FIPS204}}. Public keys are carried raw, base64url
without padding: `pubkey` (Ed25519) and `pq_pubkey` (ML-DSA-87).
`pq_alg` MUST be `"ML-DSA-87"`. The key identifier is:

~~~
kid = "bv2:" || hex(SHA-256("botvow/0.2-kid" || 0x00
                            || ed25519_pub || mldsa87_pub))[0:32]
~~~

A verifier MUST recompute the kid from both public keys.

# Canonicalization

`canonical(x)` is UTF-8 JSON with keys sorted lexicographically, no
insignificant whitespace, and no floating-point numbers. This is a
strict subset of the JSON Canonicalization Scheme {{RFC8785}}.

Floating-point numbers MUST NOT appear in a receipt. Amounts in the
purchase-mandate application profile are integers in minor currency
units.

## RFC 8785 Interoperability Notes

Independent implementations in Python, Node.js, Go and Rust produce the
same canonical bytes for the shared JCS vectors {{BOTVOW-JCS}}. Two
edge cases showed up while those implementations were aligned.

Object keys are ordered by UTF-16 code units, not by Unicode scalar
values and not by UTF-8 bytes. A non-BMP character such as U+1F600
encodes as the surrogate pair U+D83D U+DE00. That pair sorts before
U+E000 and before U+FFFF. An implementation that sorted keys as UTF-8
or as code points would emit a different digest and break every
signature over that object.

Integer-like object keys are still strings. RFC 8785 sorts `"10"`
before `"2"` because `"1"` is less than `"2"`. A JavaScript engine that
enumerates object keys may present integer-like keys in numeric order.
A BotVow canonicalizer MUST ignore that host enumeration order and sort
the keys as strings. The shared vectors include both the non-BMP
ordering cases and the `"10"` / `"2"` case, and CI checks that Python,
Node.js, Go and Rust emit the same bytes and the same SHA-256.

# Signatures and Hash Chaining

`body(e)` is the entry without `signatures` and `entry_hash`.

In botvow/0.1 each signature is exactly:

~~~
{ "kid": kid, "alg": "Ed25519",
  "sig": base64url(Ed25519(canonical(body(e)))) }
~~~

`entry_hash` is the lowercase hex SHA-256 {{FIPS180}} of
`canonical(e without entry_hash)`. Signatures are included in that hash.
`prev_hash` MUST equal the previous entry's `entry_hash`. For the
genesis, `prev_hash` is 64 `"0"` characters.

The author MUST sign its entry. `genesis`, `agreement`, and `seal` MUST
be signed by every party listed in the genesis.
`seal.content.entries` MUST equal the number of entries before the seal.
In botvow/0.3, later `revoke` entries are not counted in that number.
In botvow/0.1 and botvow/0.2, nothing may follow a seal.

## Hybrid Signatures (botvow/0.2 and botvow/0.3)

Every botvow/0.2 entry MUST have `spec` equal to `"botvow/0.2"`. Every
botvow/0.3 entry MUST have `spec` equal to `"botvow/0.3"`. A receipt
that mixes versions MUST be rejected. Unknown `spec` values MUST be
rejected.

Each signer adds two signature objects over the same canonical body:

- Ed25519 as in botvow/0.1
- ML-DSA-87 with the FIPS 204 context string equal to the ASCII bytes
  of the receipt `spec` (`botvow/0.2` or `botvow/0.3`)

A party counts as having signed only if both signatures verify. A
verifier that cannot check ML-DSA-87 MUST NOT report success for a
botvow/0.2 or botvow/0.3 receipt.

Because `spec` is inside the signed body, changing the version string
breaks every signature.

# Bilateral Receipts

A typical sealed receipt has four entries:

1. `genesis`, co-signed, listing both parties
2. `proposal`, signed by the author, carrying `payload_sha256`
3. `agreement`, co-signed, carrying the consented summary and
   `payload_sha256`
4. `seal`, co-signed, closing the chain

When the two private keys are on different machines, one party writes
an incomplete receipt and the other party adds the missing signatures.
The incomplete receipt is not a finished proof.

botvow/0.3 MAY store `content.refs` on any entry except `revoke`. Each
ref is an object with `type` and `sha256` (64 lowercase hex characters)
and optionally `id`, `vct`, and `media_type`. BotVow does not fetch or
parse the referenced object.

# Offline Verification

A verifier needs only the receipt and the public keys listed in the
genesis. It MUST reject the receipt if any rule in this document is
broken. The result is success, or rejection with reasons.

A verifier SHOULD accept an optional expected head hash and report a
mismatch. That check detects a truncated copy when the holder of the
expected head has the longer log.

A successful verification reports how far this copy was read: last
`seq`, last `ts`, and last `entry_hash`. A botvow/0.3 result also lists
revocations and hash refs.

Verification does not prove who controls a key, that every message was
recorded, or that a summary is true.

# Revocation {#revocation}

Revocation is defined only for botvow/0.3.

A `revoke` entry uses the same members as any other entry. `type` MUST
be `"revoke"`. `content` MUST be exactly:

~~~
{ "revoked_kid": kid,
  "effect": "from_this_entry_on_this_key_authorises_nothing" }
~~~

`revoked_kid` MUST be a party in the genesis and MUST equal `author`.
The revoked key MUST sign the entry with both algorithms. No other
party signs that entry. A party revokes only its own key. The other
party MAY append its own `revoke` entry for its own key.

From that entry on, in that log, the named key authorises nothing.
Entries before the revoke stay as they were. Revocation is not
retroactive. A verifier MUST reject any later entry that carries a
signature whose `kid` is a revoked key. One of the two algorithms is
enough to count as signed by that key for this rejection. The verifier
MUST NOT use `ts` to decide which entry is later.

A second `revoke` for the same key is a later entry signed by that key
and MUST be rejected. There is no `unrevoke` type.

In a botvow/0.3 log there MUST be exactly one `seal`. A `revoke` entry
MAY follow the seal. It is the only type that may follow the seal. A
log that ends on the seal, or on a revoke, is complete.

A copy that stops at the seal still verifies and does not show the
revocation. Dropping a trailing revoke does not break earlier hashes.
Holders of the longer log, or of its published head hash, can tell the
copies apart.

# Optional Detached RFC 3161 Timestamp Sidecar

This mechanism is optional. It does not change the receipt format.
A receipt that verifies without a sidecar still verifies. `ts` inside
each entry remains the author's claim. A sidecar MUST NOT be written
into the receipt, and a receipt verifier MUST ignore sidecar files.

A timestamp sidecar is a detached RFC 3161 {{RFC3161}} proof over one
SHA-256 digest. Only that 32-byte digest is placed in the
`TimeStampReq`. The receipt, summaries, and payloads MUST NOT be sent
to a Time-Stamping Authority.

Two target kinds are defined.

receipt:
: `SHA-256(canonical(R))`, where `R` is the JSON value parsed from the
  receipt file. Pretty-printing of the file MUST NOT change the digest.

log-head:
: the 32 bytes decoded from the last entry's `entry_hash`.

Sidecar files are a DER `TimeStampReq` (`.tsq`), a DER `TimeStampResp`
(`.tsr`), and an optional unsigned metadata object. Verification is
offline: recompute the digest, check the token imprint, check the TSA
signature, and check that the TSA certificate chains to a supplied CA.

A valid sidecar is evidence that the digest existed before the TSA
`genTime`, according to that TSA. It does not bind keys to
organisations, and it is not by itself a qualified electronic
timestamp.

# Privacy Considerations

Raw messages MUST NOT be stored in a receipt. Use `payload_sha256`,
the hex SHA-256 of the message or file.

`content.summary` MAY be present only if
`content.consent_to_publish_summary` is true, and
`content.summary_sha256` MUST match the summary.

Public receipts SHOULD NOT contain personal data. For personal matters
the parties SHOULD keep the receipt private and publish only the head
hash.

A receipt holds no secrets, so a later break of a confidentiality
algorithm does not apply to stored receipt content. Private keys MUST
stay on the owner's machine and MUST NOT appear in a receipt.

An RFC 3161 query reveals a digest to the TSA. Anyone who already has
the receipt can recompute that digest.

# Security Considerations

BotVow receipts are technical evidence. They are not a notary, a
qualified electronic signature, or a contract.

Keys are not bound to real organisations. The names in a receipt are
whatever the genesis says. Compromise of a private key lets an attacker
create new signatures for that key until the key is revoked in a given
log. Revocation is visible only to holders of that log and does not
stop a running agent.

`ts` is the author's claim. Chain order is `seq` and `prev_hash`, not
`ts`. An entry after a revoke is rejected even if its `ts` is earlier.

Ed25519 is a quantum-vulnerable signature algorithm. NIST IR 8547
{{NISTIR8547}} lists EdDSA as deprecated after 2030 and disallowed
after 2035 for NIST standards. SHA-256 is not the concern for receipt
integrity in the same way. botvow/0.2 and botvow/0.3 require ML-DSA-87
in addition to Ed25519. A receipt signed only with Ed25519 cannot be
upgraded in place.

Someone who still holds a private key can build a second chain that
branches before a revoke. That file can be a valid chain of its own.
It is not the log that contains the revoke.

There is no global revocation list and no transparency log in this
format. An out-of-band published head hash helps only the people who
have it.

The optional RFC 3161 sidecar depends on the chosen TSA. TSA signatures
today typically use RSA or ECDSA, which are also quantum-vulnerable.

An implementation MAY apply an additive `--trusted-keys` policy after
cryptographic verification. The receipt format does not change. Every
genesis signer MUST then match a pinned public key or a
`sha256:<hex>` fingerprint. A missing signer fails with
`untrusted_key`. Key pinning does not bind a key to a real
organisation.

A trust-store entry MAY carry `not_before` and `not_after`. A receipt
timestamp before `not_before` fails with `key_not_yet_valid`. A
timestamp after `not_after` fails with `key_expired`. Overlapping
windows let an operator rotate from an old key to a new key without
making handover receipts unverifiable.

Revocation in a trust store is distinct from a botvow/0.3 `revoke`
entry. `revoked: true` with no `revoked_at` rejects every timestamp
from that key with `key_revoked`. `revoked_at` rejects a receipt at
that instant or later, and a receipt strictly earlier than `revoked_at`
stays auditable. Immediate `revoked: true` is the fail-closed choice
when every receipt from the key must fail. `revoked_at` preserves
historical audit of receipts signed before the compromise time.

The repository runs continuous adversarial checks. The Go verifier
ships native fuzz targets `FuzzVerify` and `FuzzCanonicalize`. Python
and Node run shared adversarial suites that feed truncated JSON,
corrupt signatures, algorithm confusion, broken hash links and hostile
objects. A hostile document MUST be rejected with a structured error.

# IANA Considerations

This document has no IANA actions.

--- back

# Conformance Vectors

The BotVow repository publishes an offline conformance kit
{{BOTVOW-CONF}} with 38 vectors: 28 `verify` vectors and 10
`check-mandate` vectors. The vectors cover botvow/0.1, botvow/0.2,
botvow/0.3, revoke-after-seal, backdated entries, truncated copies,
and the purchase-mandate application profile.

A third-party verifier can load the same receipts and compare each
outcome with the expected result. No vector needs a private key or a
network call.

The vector files are licensed CC BY 4.0. They are listed in
`conformance/manifest.json` in the BotVow repository.

# Implementation Status

This section records the implementation status of this document at the
time of writing, in the manner of {{RFC7942}}. It is informational.

Note to RFC Editor: please remove this section before publication.

The implementations listed here are in the BotVow repository at
https://github.com/Santiago1971/botvow. Receipt wire formats remain
botvow/0.1, botvow/0.2 and botvow/0.3. The current package release is
v0.6.1.

Python:
: The reference signer, verifier, CLI and MCP adapters. The commands
  `python3 tools/botvow.py verify` and `check-mandate` are the
  reference verification commands. Licence: Apache-2.0.

Go:
: `go/botvow` is a standard-library signer, verifier and chain
  auditor that does not use CGO, with a static CLI. Licence:
  Apache-2.0.

Node.js:
: `js/` contains the Node.js verifier, TypeScript declarations, and
  a Node.js command-line verifier (`node js/cli.mjs`). Licence: Apache-2.0.

Rust:
: `rust/botvow` is a pure-Rust signer, verifier and chain auditor.
  It generates keys and signs botvow/0.1 and botvow/0.3 receipts.
  `audit_chain` checks hash continuity, forks, duplicates, time order
  and optional `--trusted-keys` lifecycle errors. Licence: Apache-2.0.

Rust to WASM browser verifier:
: `rust/botvow-wasm` binds the Rust verifier for the browser. The
  page https://botvow.org/verify/ loads that module and uses the
  JavaScript verifier if WebAssembly is unavailable. Licence:
  Apache-2.0.

Coverage checked in CI:

- 38/38 offline conformance vectors {{BOTVOW-CONF}} in Python,
  Node.js, Go, Rust and the WASM verifier
- 25 valid and 7 reject RFC 8785 JCS vectors {{BOTVOW-JCS}}
- 9/9 trust-store lifecycle vectors {{BOTVOW-TRUST}}
- reproducible conformance benchmarks
- bidirectional interoperability: a receipt signed in Rust for
  botvow/0.1 and botvow/0.3 verifies in Python, Go, Node.js and Rust,
  and a 1-character tamper is rejected

Release v0.6.1 artifacts carry SLSA build provenance attestations
(GitHub artifact attestations). The GitHub Release also attaches
`botvow-go.intoto.jsonl` and `botvow-python.intoto.jsonl`.

The OpenSSF Scorecard score for
https://github.com/Santiago1971/botvow was 6.6/10 on 2026-12-30.

No implementation listed here needs a private key or a network call to
verify a receipt.

# Acknowledgements

This draft describes the BotVow format published at
https://botvow.org and https://github.com/Santiago1971/botvow.

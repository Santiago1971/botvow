# Key revocation for botvow/0.3

**Superseded by [SPEC.md section 12](../SPEC.md).** Section 12 is the normative rule and the reference verifier implements it. Where this note and section 12 differ, section 12 wins.

This file is the design note section 12 was written from. It is not normative. One decision section 12 makes, which this note left open: `botvow/0.3` is hybrid-only (the same Ed25519 and ML-DSA-87 keys as `botvow/0.2`). An Ed25519-only `botvow/0.3` receipt is not accepted.

`botvow/0.1` and `botvow/0.2` verifiers still reject a `revoke` entry and still reject `spec` `"botvow/0.3"`. Unknown entry types are rejected (SPEC.md section 6). Unknown `spec` values are rejected (SPEC.md section 11.1).

The words MUST and MAY below are the proposal this note made. They are not a second specification.

BotVow records what was authorised and delivered. A revoke entry, if this draft were
ever implemented, would be one more entry in one log. It would not control token spending
or compute spending, and it would not reach out and stop a running agent.

## 1. What the entry is

A `revoke` entry is a normal entry in the hash-chained log. It uses the same members as
SPEC.md section 1: `spec`, `chain_id`, `seq`, `prev_hash`, `ts`, `type`, `author`,
`content`, `signatures`, `entry_hash`. No new top-level fields.

- `spec` is `"botvow/0.3"` on **every** entry of that log, including genesis.
- `type` is `"revoke"`.
- `seq` and `prev_hash` place it in the chain, the same way as any other entry.
- `content` has exactly two fields:
  - `revoked_kid`: the key id of a party listed in the genesis of **this** log.
  - `effect`: the exact string `from_this_entry_on_this_key_authorises_nothing`.

That string is the whole statement. There is no free-text summary and no payload hash
on a revoke entry, so the entry is not a place to store a message.

From that entry on, in that log, the named key authorises nothing. Entries **before**
the revoke stay as they are. Revocation is not retroactive. It does not rewrite the
agreement, the delivery, or the seal.

## 2. Who signs

The revoked key signs its own revoke entry.

- `author` MUST equal `content.revoked_kid`.
- `revoked_kid` MUST be a party in the genesis.
- That key MUST sign the entry. In an Ed25519-only log, that is one Ed25519 signature.
  In a hybrid log, both signatures are required (section 6 below).
- A party can revoke only its own key. The other party MAY revoke **its own** key, by
  appending its own `revoke` entry, signed by its own key. It MUST NOT put the first
  party's key id in `revoked_kid`.
- No other signer is accepted on a revoke entry. There is no operator key, no recovery
  key, and no signature from the other party on a key it does not hold.

Each party chooses whether to revoke itself. A log with no `revoke` entry means neither
key has been revoked in that log.

## 3. What a verifier would reject

A future `botvow/0.3` verifier would keep the current checks for hashes, signatures,
canonical form, same rules, and unknown fields, with two changes that section 8 states:
a `revoke` entry may follow the seal, and the log may end on a `revoke` rather than on
the seal. On top of that:

- Any entry after the revoke (higher `seq`, linked by `prev_hash`) that is signed by
  `revoked_kid` MUST be rejected. "Signed by" means the entry carries a signature object
  whose `kid` is the revoked key. The verifier MUST NOT look at `ts` to decide this.
- A second `revoke` for the same `revoked_kid` MUST be rejected. The key already
  authorises nothing, so it cannot sign again, including to revoke itself twice.
- An entry that tries to cancel, replace, or contradict an earlier revoke MUST be
  rejected. There is no `unrevoke` type. Unknown types are still rejected.
- A revoke entry whose `effect` is any other string, or whose `revoked_kid` does not
  match `author`, MUST be rejected.
- A log that mixes `botvow/0.1`, `botvow/0.2` and `botvow/0.3` MUST be rejected.
  `spec` is inside the signed body, as it is today, so editing it breaks the signatures.

Order is the chain. `seq` increases by 1. `prev_hash` of each entry is the `entry_hash`
of the entry before it. Two entries are not ordered by sorting `ts`.

## 4. Revocation cannot be undone inside a log

Inside the log that contains the revoke entry:

- Nothing later removes it.
- Editing or deleting it changes `entry_hash`. Every later `prev_hash` then fails, and
  the verifier rejects the file.
- The revoked key cannot sign a later "I take it back" entry. That signature is itself
  a reason to reject.

Giving someone a **different file** that stops before the revoke is not an undo of the
log that still contains it. Holders of the full log can show the revoke. Section 5 is
about everyone else.

## 5. No server, no blockchain, no global list

This draft adds no server, no blockchain, and no global revocation list. BotVow does not
run a lookup service, and this note does not propose one.

The limit is this: the revoke entry is visible only to holders of a copy of **that** log
which includes the entry. A person who is shown a shorter copy, ending at the seal, sees
a chain that still verifies and does not see the revocation. Dropping a trailing revoke
does not break the hashes of the entries before it.

An out-of-band published head hash can help, and only that far. It is the same check the
tools already have: `botvow verify LOG.json --head <hex>`, and the same idea as a hash
published under `anchors/`. A verifier that is given the head hash of the log **with**
the revoke reports a mismatch on the shorter copy. People who never received that hash
learn nothing. The hash does not distribute the revoke, and it does not notify holders
of the public key.

A key id is not bound to an organisation (SPEC.md section 9). Revoking a kid in one log
says nothing about another log that used the same public key, and nothing about a person
or a company. The same key can go on signing other receipts. This draft does not change that.

## 6. Hybrid keys (botvow/0.2)

`botvow/0.2` gives every party an Ed25519 key and an ML-DSA-87 key. The key id (`bv2:…`)
is a hash of both public keys. A party counts as having signed only if **both** signatures
verify (SPEC.md section 11.4).

Proposed rule for a hybrid `botvow/0.3` log (genesis parties carry `pq_pubkey` and
`pq_alg` `"ML-DSA-87"`):

- The revoke entry MUST carry both an Ed25519 signature and an ML-DSA-87 signature from
  the revoked kid, over the same body. One of the two does not revoke the key. An entry
  with only one of them is invalid, and the whole log is rejected, as an invalid entry
  is rejected today (SPEC.md section 8).
- Both signatures cover `spec`, so a hybrid signature from a `botvow/0.2` receipt does
  not verify over a `botvow/0.3` body.
- Proposed ML-DSA context string: the ASCII bytes `botvow/0.3` (0.2 uses `botvow/0.2`).
  This is open; see section 9. The `spec` field already separates the two bodies.
- A later entry that carries either signature algorithm from the revoked kid MUST be
  rejected, including an entry that is also invalid for missing the other algorithm.
- Ed25519-only parties and hybrid parties MUST NOT be mixed in one log.
- An Ed25519-only `botvow/0.3` log (no `pq_pubkey` in genesis) uses one Ed25519 signature
  on the revoke entry. It does not invent an ML-DSA key.

`botvow/0.1` receipts stay Ed25519-only. This draft does not upgrade them.

## 7. `ts` is still a claim, so backdating does not move the revoke

`ts` is an RFC 3339 UTC time claimed by the author (SPEC.md section 1). It is not a
trusted timestamp (section 9). Whoever holds the private key can write any `ts`.

A verifier MUST order entries by chain position, not by `ts`.

- An entry that sits **before** the revoke in the chain still counts, even if its `ts`
  is later than the revoke entry's `ts`.
- An entry that sits **after** the revoke and is signed by the revoked key is rejected,
  even if its `ts` is earlier than the revoke entry's `ts`.

The threat this leaves open: someone who still holds the private key can build a second
chain that branches off **before** the revoke, and put old dates on the new entries.
That second chain does not contain the revoke. It does not erase the revoke in a log
that already has it. There is no network that picks a winner. Holders of the first log,
or of a head hash of that log published while the key was still trusted, can show they
were given a different chain. Holders of only the backdated chain cannot see the revoke.
That is the same limit as section 5. This draft does not add trusted timestamps, and it
does not close the fork by itself.

## 8. The seal

Today, nothing may follow a seal, the last entry must be the seal, and the seal must be
signed by every party (SPEC.md section 5). A sealed receipt is the common case: when both
keys are present, the reference tool seals in one step.

Proposed placement: a `revoke` entry MAY follow the seal. It would be the only type
allowed to follow a seal. Each party may append its own, so both revoke entries may sit
after the seal. The second one is signed by the key that has not revoked yet. A key that
already revoked cannot sign the later one (section 3). The seal's `content.entries` still
counts the entries **before** the seal, not the revoke entries after it. That count is
inside the seal, which is already signed, so the revoke does not change it. The seal
still closes the agreement. The revoke does not rewrite it.

That placement is what makes section 5's limit concrete. A file that stops at the seal
still ends on a valid seal. Only the head hash of the longer file shows that a revoke
was appended.

A `revoke` **before** the seal is a worse fit and is not the proposal. The revoked key
would be forbidden to sign the later seal, but today's seal rule says every party signs
it. Changing that rule so that only keys which are still live sign the seal would bind
the revoke into the seal's hash (a shortened file would then fail). It would also leave
an open case: if both keys revoke before any seal, the log has no seal, and today's
verifiers treat a log that does not end in a seal as truncated. Section 9 records that
alternative. It is not the rule this draft proposes.

## 9. Open questions

These are undecided. The proposed answers above are a starting point, not a vote that
has happened.

1. **One spec string or two.** Proposed: a single `"botvow/0.3"`. Hybrid or Ed25519-only
   is decided from the genesis keys (section 6), not from a second version string.
2. **ML-DSA context string.** Proposed: `botvow/0.3`. Keeping `botvow/0.2` would also
   fail a cross-version replay, because `spec` is inside the signed body. The context
   string is extra separation, not the only one.
3. **Revoke after the seal, or only before it.** Proposed: after the seal (section 8).
   The before-the-seal alternative binds the revoke into the seal and needs a new rule
   for who signs that seal.
4. **What the other party may still append** after one key is revoked and before a seal.
   Proposed: an entry signed only by the live key, of a type that key may author alone,
   still verifies. `agreement` and `seal` would need every key that has not been revoked,
   and MUST NOT carry the revoked key's signature. If this question is decided the other
   way, several test vectors below flip.
5. **A log where both keys revoked and there is no seal.** Open. This draft does not call
   that log complete.
6. **A witness signature** from the other party on someone else's revoke entry. Proposed:
   not allowed. The other party uses its own revoke entry for its own key.
7. **Key rotation.** Out of scope here. Revocation is not a new key and not a link to a
   replacement receipt. Binding a kid to an organisation is also still out of scope
   (SPEC.md section 9).
8. **The same key in two logs.** Proposed: a revoke in one log has no effect on the other.

## 10. Test vectors to add later

No vectors are added in this change. There is no `botvow/0.3` code to run them against.
When a verifier exists, these files would belong under `tests/vectors/`, with the
expected result under the **proposed** rules. Vectors marked "depends" change if the
open question named next to them is decided the other way.

| Vector | Expected result under this draft |
|---|---|
| `v03-self-revoke-after-seal` | Party A appends a revoke of A's own kid after the seal, signed by A. The log verifies. A later entry signed by A is rejected. |
| `v03-other-party-revokes-own-key` | Party B appends a revoke of B's own kid, signed by B. The log verifies. |
| `v03-counterparty-names-other-kid` | B signs a revoke whose `revoked_kid` is A's kid. Rejected. |
| `v03-revoke-missing-signature` | The revoke entry is not signed by the revoked kid. Rejected. |
| `v03-second-revoke-same-kid` | A second revoke for the same kid. Rejected. |
| `v03-undo-type` | A later entry of an unknown type, or any entry that contradicts the effect. Rejected. |
| `v03-ts-earlier-after-revoke` | An entry after the revoke in the chain, signed by the revoked key, with `ts` earlier than the revoke. Rejected. Chain position wins. |
| `v03-ts-later-before-revoke` | An entry before the revoke in the chain, with `ts` later than the revoke. That entry still verifies. The revoke still verifies. |
| `v03-prefix-drops-trailing-revoke` | The file ends at the seal; the revoke that followed it is missing. The chain and the seal still verify. `verify --head` with the head hash of the full log reports a mismatch. |
| `v03-backdated-fork` | A second chain branches before the revoke and carries earlier `ts` values. That file can be a valid chain of its own. It is not the log that contains the revoke. `verify --head` with the head hash of the revoked log reports a mismatch. |
| `v03-live-party-entry-before-seal` | After A revokes and before the seal, an entry signed only by B, of a type B may author alone. Verifies. **Depends on open question 4.** |
| `v03-seal-after-one-revoke` | A seal after A's revoke, signed only by B. Verifies under the adjusted seal rule. A seal that also carries A's signature is rejected. **Depends on open questions 3 and 4.** The proposed placement is a revoke **after** a seal that both keys signed while both were still live, which is `v03-self-revoke-after-seal`. |
| `v03-hybrid-revoke-both-sigs` | Hybrid parties. The revoke entry has a valid Ed25519 signature and a valid ML-DSA-87 signature. The log verifies. A later entry signed by that kid is rejected. |
| `v03-hybrid-revoke-one-sig` | Hybrid revoke with only one of the two algorithms. Rejected. The log does not partly verify. |
| `v03-hybrid-later-either-sig` | A valid hybrid revoke, then a later entry that carries either algorithm from the revoked kid. Rejected. |
| `v03-spec-downgrade` | The same body with `spec` changed to `botvow/0.1` or `botvow/0.2`. Rejected. Signatures break, and those versions also reject type `revoke`. |
| `v03-mixed-parties` | One party has an ML-DSA-87 key and the other does not. Rejected. |
| `v03-unknown-to-todays-verifier` | A plausible `botvow/0.3` log. Today's verifier rejects it as an unknown spec. This vector locks "not implemented" until a verifier is deliberately changed. |

## 11. What this draft does not change

- No code, no schema, no new dependency, no new entry type in the verifier.
- No trusted timestamps. `ts` stays the author's claim.
- No binding of keys to organisations, domains, or agent cards beyond the optional
  `agent_card` URL the format already allows, which is not checked as identity.
- No encryption, no third party, no global list.
- `botvow/0.1` and `botvow/0.2` receipts verify exactly as they do now.

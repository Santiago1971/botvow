Write an independent BotVow verifier in a repository that is not `Santiago1971/*`.

Run that verifier over the 38 published test vectors. Clone https://github.com/Santiago1971/botvow and work from the repository root.

- Manifest: https://github.com/Santiago1971/botvow/blob/main/conformance/manifest.json
- Vector files: https://github.com/Santiago1971/botvow/tree/main/conformance/vectors

There are 28 `verify` vectors and 10 `check-mandate` vectors. Public keys are inside each receipt. No vector needs a private key or a network call. Verification is offline.

The vector files are CC BY 4.0, as recorded in https://github.com/Santiago1971/botvow/blob/main/LICENSE-docs and in the manifest. Attribution: BotVow (https://github.com/Santiago1971/botvow).

Compare each result with the committed expect file https://github.com/Santiago1971/botvow/blob/main/docs/challenge/expect.json, which maps each vector id to `VALID` or `REJECTED`.

Instructions: https://github.com/Santiago1971/botvow/blob/main/docs/challenge/README.md

Implementer's guide (INFORMATIVE; SPEC.md wins): https://github.com/Santiago1971/botvow/blob/main/docs/implementers-guide.md

Score an independent verifier with:

```bash
python3 docs/challenge/check.py --verifier 'COMMAND'
```

`check.py` needs only the Python 3 standard library. `COMMAND` is invoked once per vector:

```text
COMMAND verify FILE [--head HEX]
COMMAND check-mandate FILE [FILE...]
```

Print one of these as the first non-empty stdout line:

- `VALID`, `VERIFY OK` or `MANDATE OK` (all count as `VALID`)
- `REJECTED`

Or print a JSON object: `{"result":"VALID"}` or `{"result":"REJECTED"}` (`status` is accepted as an alias of `result`).

A matching run exits 0 and prints this success line:

```text
EXPECT OK 38
```

A mismatch exits 1 and prints `EXPECT MISMATCH`, then one line per vector in this format:

```text
- vector-id: expected 'REJECTED' got 'VALID'
```

The default run `python3 docs/challenge/check.py` uses the Python reference verifier, needs ML-DSA-87 (`cryptography>=48`) for the hybrid vectors, and also prints `EXPECT OK 38` on success.

Submit an entry with the External verifier challenge entry form: https://github.com/Santiago1971/botvow/issues/new?template=challenge_entry.yml

Include the repository URL outside `Santiago1971/*`, the language, the output of `python3 docs/challenge/check.py --verifier ...`, and the licence.

Write an independent BotVow verifier in a repository that is not `Santiago1971/*`.

Run that verifier over the 38 published test vectors:

- Manifest: `conformance/manifest.json`
- Vector files: `conformance/vectors/`

The vector files are CC BY 4.0, as recorded in `LICENSE-docs` and in `conformance/manifest.json`. Attribution: BotVow (https://github.com/Santiago1971/botvow).

Compare each result with the committed expect file `docs/challenge/expect.json`, which maps vector id to `VALID` or `REJECTED`.

Reproduce the committed expect file from the BotVow repository root:

```bash
python3 docs/challenge/check.py
```

The default run uses the Python reference verifier and needs ML-DSA-87 (`cryptography>=48`) for the hybrid vectors. To score an independent verifier:

```bash
python3 docs/challenge/check.py --verifier 'COMMAND'
```

`COMMAND` is called as `COMMAND verify FILE [--head HEX]` or `COMMAND check-mandate FILE [FILE...]`. Print `VALID` or `REJECTED` (or `VERIFY OK` / `MANDATE OK`) as the first output line, or JSON `{"result":"VALID"}` / `{"result":"REJECTED"}`.

A matching independent verifier reports the same 38 `VALID` / `REJECTED` results. Verification is offline. No vector needs a private key or a network call.

Submit an entry with the External verifier challenge entry form: https://github.com/Santiago1971/botvow/issues/new?template=challenge_entry.yml (`.github/ISSUE_TEMPLATE/challenge_entry.yml`). Include the repository URL outside `Santiago1971/*`, the language, the output of `python3 docs/challenge/check.py --verifier ...`, and the licence.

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

A matching independent verifier reports the same 38 `VALID` / `REJECTED` results. Verification is offline. No vector needs a private key or a network call.

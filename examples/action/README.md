# GitHub Action sample receipts

These files are **fictional** samples for the composite action in [`action.yml`](../../action.yml). The parties and keys are demo material and must never be used for a real vow.

- [`valid.json`](valid.json) is a sealed `botvow/0.3` receipt created with the `botvow` CLI.
- [`tampered.json`](tampered.json) is the same receipt after one summary character was changed. Verification prints `REJECTED`.
- [`a.pub.json`](a.pub.json) and [`b.pub.json`](b.pub.json) are the public party files. Pass the directory as `trusted-keys` if you want to pin those signers.

Private keys were generated in a temporary directory and were not committed.

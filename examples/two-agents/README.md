# Two-agent delivery example

A fictional inspector bot delivers `inspection-report.txt` to a fictional client bot.
Each bot keeps its own private key in a separate directory. The receipt is the proof;
the report itself is not stored, only its SHA-256.

```bash
./examples/two-agents/run.sh
```

The script generates throwaway keys under a temporary directory, which is deleted at the end.
Never commit a `.key.json` file.

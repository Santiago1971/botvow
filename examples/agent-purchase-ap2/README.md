# Fictional purchase, referenced by hash

A fictional buyer bot and a fictional shop bot co-sign a botvow/0.3 receipt. The agreement says the mug that a mandate authorised was delivered. The mandate file in this directory is **not** an AP2 object. The receipt stores its SHA-256 and the label `ap2.intent_mandate`. BotVow does not parse the file.

This example is compatible by reference with Google's AP2 (now at FIDO Alliance). AP2 is still changing, which is why only the hash and a label are stored.

Demo keys are derived from fixed public seeds when the script runs. They are fictional. Never use them for a real vow, and do not commit a `.key.json` file.

```bash
./examples/agent-purchase-ap2/run.sh
```

The script needs `cryptography>=48` (`pip install "botvow[pq]"`). Without it, the script prints SKIP and exits 0, because botvow/0.3 is hybrid-only.

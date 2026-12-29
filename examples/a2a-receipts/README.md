# A2A receipts over loopback HTTP

Two fictional agents exchange an A2A JSON-RPC 2.0 `tasks/send` request on `127.0.0.1`. The task metadata carries a signed BotVow receipt. The receiving agent verifies that receipt offline before it accepts the task and returns a result receipt. The caller verifies the result receipt offline before it accepts the result. A one-character tamper is rejected on the wire.

This is an independent open-source example of the public A2A JSON-RPC pattern. It is not affiliated with or endorsed by Google or the Linux Foundation.

`profile="auto"` writes hybrid `botvow/0.3` when ML-DSA-87 is available (`pip install "botvow[pq]"`) and classic `botvow/0.1` otherwise. The demo uses the Python standard library only (`http.server`, `urllib.request`). No paid API keys. Keys are generated in a temporary directory and deleted on exit. Never commit a `.key.json` file.

From the repository root:

```bash
python3 examples/a2a-receipts/demo.py
```

Expected lines include `VERIFY OK`, `tampered receipt REJECTED over the wire`, and the non-affiliation note.

A receipt is technical evidence, with no guaranteed legal value.

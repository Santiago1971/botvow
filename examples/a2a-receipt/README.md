# First-contact A2A receipt

Two fictional agents meet with no shared account. They co-sign a botvow/0.3 receipt of the agreed A2A task and its result, seal it, and verify it offline. `--head` compares the last `entry_hash` with a published head, so a truncated copy is rejected.

Fictional keys are generated in a temporary directory and deleted on exit. Never commit a `.key.json` file. botvow/0.3 is hybrid-only (`cryptography>=48`).

From the repository root:

```bash
python3 examples/a2a-receipt/run.py
```

The same steps, copy-paste:

```bash
WORKDIR=$(mktemp -d)
python3 tools/botvow.py keygen --pq --kind agent --name "Agent A Demo (fictional)" --out "$WORKDIR/a.key.json"
python3 tools/botvow.py keygen --pq --kind agent --name "Agent B Demo (fictional)" --out "$WORKDIR/b.key.json"
python3 tools/botvow.py create \
  --key "$WORKDIR/a.key.json" --key "$WORKDIR/b.key.json" \
  --spec botvow/0.3 --purpose a2a-task \
  --payload examples/two-agents/inspection-report.txt \
  --summary "Agent A Demo (fictional) and Agent B Demo (fictional) co-sign the first-contact A2A task and its result." \
  --out "$WORKDIR/receipt.json"
HEAD=$(python3 tools/botvow.py verify "$WORKDIR/receipt.json" | awk '/^head /{print $2}')
python3 tools/botvow.py verify "$WORKDIR/receipt.json" --head "$HEAD"
node --input-type=module -e '
import { readFileSync } from "node:fs";
import { verifyReceipt } from "./js/botvow.mjs";
const receipt = JSON.parse(readFileSync(process.argv[1], "utf8"));
const r = verifyReceipt(receipt, { expectedHead: process.argv[2] });
if (!r.ok) { console.error(r.errors.join("\n")); process.exit(1); }
console.log("NODE VERIFY OK");
' "$WORKDIR/receipt.json" "$HEAD"
```

`run.py` also writes a truncated copy (the chain without its seal) and checks that `verify --head` rejects it. The script makes no network call.

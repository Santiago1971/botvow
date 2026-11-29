# Agent-purchase example

A fictional buyer bot purchases a mug from a fictional shop bot, within a budget authorised by the buyer's owner. The co-signed receipt records the authorisation (maximum amount, deadline, and an opaque `authorized_by` reference — never a name or other personal data), the order (item, price, currency, shop), the delivery, and the final seal. Amounts are integer EUR cents, so the record stays inside BotVow's no-floats rule. Demo keys are derived from fixed public seeds, as in the other sample logs; private keys are never written to the receipt or the repository.

```bash
./examples/agent-purchase/run.sh
```

The script rebuilds `receipt.json`, verifies the Ed25519 co-signatures, and checks that the price is at most the authorised budget and that the agreement and delivery fall before the deadline. The packing slip itself is not stored, only its SHA-256.

## What each protocol proves

[Web Bot Auth](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/) (Cloudflare) and the [Trusted Agent Protocol](https://developer.visa.com/docs/trusted-agent-protocol/trusted-agent-protocol-specifications) (Visa) prove *who* the agent is when it makes an HTTP request. BotVow proves *what* was authorised, purchased and delivered.

Cloudflare's Web Bot Auth integration tells operators to generate an Ed25519 key and states that Cloudflare supports and accepts valid Ed25519 keys. The IETF protocol draft, [draft-ietf-webbotauth-httpsig-protocol-01](https://datatracker.ietf.org/doc/html/draft-ietf-webbotauth-httpsig-protocol-01), includes Ed25519 directory and signature examples (`kty: OKP`, `crv: Ed25519`, `alg="ed25519"`) and defines `keyid` for ed25519 as a JWK thumbprint. That draft does not limit the protocol to Ed25519: it also includes test vectors for other HTTP Message Signature algorithms, such as `rsa-pss-sha512`.

Visa's TAP specification describes the agent-recognition signature as RFC 9421 HTTP Message Signatures, "aligned with web-bot-auth", and its browsing and checkout examples set `alg="Ed25519"`.

The pages cited here do not require, or describe, a single shared key across Web Bot Auth and TAP. Both documented agent-identity flows use Ed25519, which is also the algorithm BotVow uses on receipts, so an Ed25519 key pair is compatible with all three. Signature `tag` and `keyid` conventions still differ (`web-bot-auth` versus TAP's `agent-browser-auth` / `agent-payer-auth`).

All names, items and keys in this example are fictional. Never commit a `.key.json` file.

# Where BotVow fits

**BotVow is not a payment protocol and does not use blockchain.** It records a co-signed JSON receipt of what two bots or agents agreed, authorised or delivered. There is no account and no central server. Anyone with a copy of the receipt and the public keys listed in it can verify the signatures and the hash chain, including offline, with the open verifier.

This note places BotVow next to four agent-commerce efforts, using only what their official sources state. It was checked on 7 December 2026. It does not claim an official integration with any of them, and it does not invent capabilities.

A worked BotVow receipt for a fictional purchase (owner authorisation, order, delivery, seal) is in [`examples/agent-purchase`](../examples/agent-purchase/). Framework wiring for `create_vow` and `verify_vow` is in [`examples/frameworks`](../examples/frameworks/).

## Agent Payments Protocol (AP2, Google)

botvow/0.3 can record a hash of a mandate or a receipt inside `content.refs`. That use is compatible by reference with Google's AP2 (now at FIDO Alliance). Buyer and seller co-sign that what the referenced mandate authorised was delivered. AP2 is still changing, which is why BotVow stores only the SHA-256 of the exact bytes and a label, and does not parse or validate the object. A worked fictional example is in [`examples/agent-purchase-ap2`](../examples/agent-purchase-ap2/).

AP2 is an open protocol “designed to enable secure, reliable, and interoperable agent commerce for developers, merchants, and the payments industry.” The official documentation presents it as an extension for the Agent2Agent (A2A) protocol and the Universal Commerce Protocol (UCP), with more integrations in progress. The Google Cloud announcement also describes AP2 as usable as an extension of A2A and of the Model Context Protocol (MCP).

Trust in AP2 is built with verifiable digital credentials. The public documentation describes two primary mandate types, each in open and closed stages:

- a **Checkout Mandate**, which captures the items and purchase details negotiated with the merchant;
- a **Payment Mandate**, which authorises a payment against a specific payment instrument and is shared with the credential provider, networks and the merchant payment processor.

The official site states that the initial version supports common “pull” payment methods such as credit and debit cards, and that the roadmap includes e-wallets, “push” payments such as real-time bank transfers, and digital currencies. The site also lists sample flows, including a human-not-present x402 sample. Standardisation of the specification is described as continuing in FIDO working groups.

Sources:

- [AP2 documentation](https://ap2-protocol.org/)
- [AP2 specification](https://ap2-protocol.org/ap2/specification/)
- [AP2 GitHub repository](https://github.com/google-agentic-commerce/AP2)
- [Google Cloud announcement, 16 September 2025](https://cloud.google.com/blog/products/ai-machine-learning/announcing-agents-to-payments-ap2-protocol)

## Agentic Commerce Protocol (ACP, OpenAI and Stripe)

The [Agentic Commerce Protocol](https://agenticcommerce.dev/) is an open standard “for programmatic commerce flows between buyers, AI agents, and businesses.” The official site states that Stripe and OpenAI developed ACP to define a common language for how agents and businesses transact, including coordinating checkout and securely sharing payment credentials. Stripe’s documentation describes ACP as an open standard created by Stripe, OpenAI and Meta, and points to agenticcommerce.dev for the full specification. The public GitHub repository states that the specification is currently maintained by OpenAI and Stripe.

According to those official pages, ACP covers agentic checkout (create, update and complete checkout sessions), cart and product-feed flows, delegated payment tokens, delegated authentication, and order webhooks. Businesses remain the merchant of record. Payment credentials are passed without exposing the underlying credentials. Stripe is described as the first compatible payment service provider, with a Shared Payment Token. OpenAI is described as the first AI platform to implement ACP, with ChatGPT. Implementing the specification does not, by itself, list a merchant in any particular agent: each platform has its own participation process.

Sources:

- [ACP site](https://agenticcommerce.dev/)
- [Stripe: Agentic Commerce Protocol](https://docs.stripe.com/agentic-commerce/acp)
- [ACP GitHub repository](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol)

## Visa Trusted Agent Protocol (TAP)

Visa’s Trusted Agent Protocol is a cryptographic standard that helps merchants “differentiate legitimate agents from nefarious bots or web crawlers” and “securely recognize and transact with Visa-approved AI agents.” The official getting-started page describes it as a verifiable standard whose core is an HTTP message signature on the agent’s request, using RFC 9421. Merchants reconstruct the signature base and verify it with the agent’s public key. The protocol also “describes signatures to enable consumer recognition and payment.”

Visa’s public GitHub README states that a trusted agent presents a secure digital signature with every interaction so a merchant can verify that the agent is legitimate and has the user’s permission to act. It lists merchant capabilities such as cryptographically verifying agent intent, confirming transaction-specific authorisation (browsing or payment), and receiving consented user or payment identifiers (for example Payment Account References for cards on file). Signatures are bound to the merchant’s domain and the specific operation, and include time-sensitive elements intended to prevent replay.

The existing BotVow agent-purchase example already notes that Visa’s TAP specification describes the agent-recognition signature as RFC 9421 HTTP Message Signatures, “aligned with web-bot-auth,” and that its browsing and checkout examples set `alg="Ed25519"`.

Sources:

- [Visa TAP getting started](https://developer.visa.com/docs/trusted-agent-protocol)
- [Visa TAP specifications](https://developer.visa.com/docs/trusted-agent-protocol/trusted-agent-protocol-specifications/)
- [visa/trusted-agent-protocol on GitHub](https://github.com/visa/trusted-agent-protocol)
- [Visa press release, 14 October 2025](https://usa.visa.com/about-visa/newsroom/press-releases.releaseId.21716.html)

## Mastercard Agent Pay and Verifiable Intent

Mastercard documents Agent Pay as its programme for agent-initiated payments, alongside other network programmes, in its merchant guidance on agentic commerce. That guidance treats Agent Pay as part of the payment-network layer for agents that buy, and points developers to Mastercard’s Agent Pay documentation.

On 5 March 2026 Mastercard published **Verifiable Intent**, described as “a new, standards-based trust paradigm for agentic commerce, co-developed with Google.” The article states that Verifiable Intent is aligned with Google’s Agent Payments Protocol (AP2) and Universal Commerce Protocol (UCP) and is designed to be protocol-agnostic. It “creates a tamper-resistant record of what a user authorized when an AI agent acts on their behalf” and “provides cryptographic proof of authorization that consumers, merchants, and issuers can rely on.” It links identity, intent and action, uses selective disclosure so only the minimum necessary information is shared, and is described as built on specifications from the FIDO Alliance, EMVCo, the IETF and the W3C.

Mastercard says Verifiable Intent “will be integrated directly into Mastercard Agent Pay’s intent APIs,” and that “when integrated into Mastercard Agent Pay, it serves as the heart of a system providing clear proof of authorization, accountability, and recourse.” The same article says Mastercard is open-sourcing the specification and a reference implementation on GitHub and at verifiableintent.dev, and that API specifications and developer tools for using Verifiable Intent with Mastercard Agent Pay “will be available soon on Mastercard Developers.” This note does not treat those forthcoming APIs as already published.

Sources:

- [Mastercard: How Verifiable Intent builds trust in agentic AI commerce, 5 March 2026](https://www.mastercard.com/us/en/news-and-trends/stories/2026/verifiable-intent.html)
- [Mastercard Developers: Preparing for Agentic Commerce](https://developer.mastercard.com/merchant-cloud/documentation/tutorials-and-guides/agentic-commerce-guide)
- [Mastercard Developers: Agent Pay](https://developer.mastercard.com/mastercard-checkout-solutions/documentation/use-cases/agent-pay)
- [Verifiable Intent site](https://verifiableintent.dev)
- [agent-intent/verifiable-intent on GitHub](https://github.com/agent-intent/verifiable-intent)

## What BotVow does, and what it does not

The table below is a factual comparison of *roles*, not a claim that the systems are interchangeable or officially combined.

| Role described by the official sources | Who describes themselves in that role | What BotVow does |
|---|---|---|
| Recognise a trusted agent on an HTTP request to a merchant | Visa TAP (RFC 9421 message signatures; also compared with Web Bot Auth in BotVow’s agent-purchase notes) | Does not identify an agent to a merchant website |
| Run checkout and pass payment credentials between buyer, agent and business | ACP | Does not process payments, cards or payment tokens |
| Authorise a payment with mandates or network credentials | AP2 mandates; Mastercard Agent Pay, with Verifiable Intent described as a trust layer for Agent Pay | Does not move money and is not a card-network mandate |
| Keep a co-signed, later-verifiable receipt of what two bots or agents agreed and delivered | — | This is BotVow’s job |

They can sit next to each other in a larger flow — for example TAP or Web Bot Auth to prove who called, AP2, ACP or Agent Pay to authorise or complete a payment, and BotVow to keep a receipt that both parties can verify later — but this repository does not implement those other protocols.

BotVow receipts can include an application-level authorisation (maximum amount, deadline, an opaque `authorized_by` reference) as in the agent-purchase example. That is a record inside the receipt. It is not an AP2 mandate, not a Visa TAP signature, not an ACP checkout session, and not a Mastercard Agent Pay or Verifiable Intent credential.

A second application profile, [purchase mandates](purchase-mandates.md), records a human's spending limit and the purchase result as botvow/0.3 receipts. The worked fictional example is in [`examples/agent-purchase-mandate`](../examples/agent-purchase-mandate/). `check-mandate` is a read-only check. The profile does not call Stripe, Visa, Mastercard or AP2, and it does not move money.

Again: **BotVow is not a payment protocol and does not use blockchain.** If an independent date for a receipt’s head hash is needed, the project documents an optional RFC 3161 trusted timestamp, not a chain of blocks. See [POLICY.md](../POLICY.md).

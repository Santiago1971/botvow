# Design note: BotVow and managed agents on Amazon Bedrock

**Status: design note, informative, no code yet.** Implementation only after the BotVow Board of 14 January 2027. This note is not affiliated with Amazon Web Services (AWS) or Anthropic. It does not describe a product integration that exists today. Receipt wire formats `botvow/0.1`, `botvow/0.2` and `botvow/0.3` are unchanged. [SPEC.md](../../SPEC.md) stays the normative source.

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This note is CC BY 4.0 ([LICENSE-docs](../../LICENSE-docs)).

Until the Board of 14 January 2027, this repository does not add a new language, adapter, or example. This page is documentation only.

Related: [mcp-a2a-middleware.md](mcp-a2a-middleware.md) documents the MCP, A2A, and HTTP receipt hooks that already exist in this repository.

Product names below are used only to describe public AWS documentation. Where a name or a preview feature is uncertain, the text says "the managed agent service".

## 1. Where the customer's code runs, and where a person confirms

This section restates public AWS pages. It does not add behaviour that those pages do not describe.

### Amazon Bedrock Agents: action groups, return of control, user confirmation

Amazon Bedrock Agents can fulfil an action group in more than one way ([Handle fulfillment of the action](https://docs.aws.amazon.com/bedrock/latest/userguide/action-handle.html)):

- Pass the elicited parameters to an AWS Lambda function that the customer creates. That function holds the business logic. The customer operates the function; the managed agent service invokes it.
- Skip Lambda and **return control** to the agent developer. The predicted action and its parameters come back in the `InvokeAgent` response (`invocationInputs`, plus an `invocationId`). The customer's application then invokes the API or function and sends the result in a later `InvokeAgent` request, in `sessionState.returnControlInvocationResults`, with the same `invocationId` ([Return control to the agent developer](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-returncontrol.html)).
- Enable **user confirmation** on a specific action (`requireConfirmation`). The application user is asked to CONFIRM or DENY before that action is implemented. The later result carries `confirmationState`. CONFIRM means the function or API is implemented. DENY means it is not ([Get user confirmation before invoking action group function](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-userconfirmation.html)).

Return of control is set on the action group (`customControl` = `RETURN_CONTROL`). User confirmation is set per function ([Add an action group to your agent](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-action-add.html)).

The AWS Well-Architected Agentic AI Lens describes the same split: user confirmation returns the function name and parameters so the calling application can present a yes/no choice; return of control returns the function call itself so the application can present it, validate it, change parameters, or reject it. Both patterns put the approval screen in the customer's application ([AGENTSEC04-BP02](https://docs.aws.amazon.com/wellarchitected/latest/agentic-ai-lens/agentsec04-bp02.html)).

On this path, the command that touches customer systems runs in the customer's Lambda function or in the customer's own application after return of control. The model loop stays in the managed agent service.

### Amazon Bedrock AgentCore Runtime

Amazon Bedrock AgentCore Runtime hosts agent or tool code. Public documentation describes two compute types ([Host agent or tools with Amazon Bedrock AgentCore Runtime](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agents-tools-runtime.html)):

- **microVMs:** fully managed, serverless sessions. Each user session runs in a dedicated microVM.
- **Instances:** Amazon EC2 managed instances that AgentCore provisions and operates **inside the customer's AWS account**. Data stays in that account. Sessions can last up to 14 days ([Instances](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-instances-how-it-works.html)).

AgentCore Runtime can run agents or tools and speak MCP or A2A. This note does not treat AgentCore Runtime as a BotVow component.

### Claude Managed Agents for Amazon Bedrock (preview)

AWS documents **Claude Managed Agents for Amazon Bedrock** as a preview. The service runs the agent loop and calls the model. Built-in tools such as `bash` and the file tools run in an environment in the customer's AWS account or on a machine the customer controls ([Claude Managed Agents for Amazon Bedrock (preview)](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html)).

Where each part runs, according to that page:

| Part | Where it runs |
| --- | --- |
| API and agent loop | Amazon Bedrock, operated by AWS |
| Model inference | Amazon Bedrock, called as the customer's session role |
| `bash` and file tools | The customer's environment: an AgentCore Runtime sandbox in the customer's account, or a self-hosted machine |
| MCP tools | The customer's AgentCore Gateway and the tools behind it |
| Custom tools | The customer's application |

A **self-hosted** tool runner starts on a machine the customer owns, connects out to the service, and does not listen on a port. For each tool call, the service sends the call to that runner, which runs it on the customer's machine and returns the result ([Run the tool runner in a self-hosted environment](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-self-hosted.html)). The same page states that a `bash` command runs as the tool runner's operating-system user, with that user's files, network, and credentials.

Human confirmation on this offering is a **permission policy**, not a BotVow feature ([Add tools and skills](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-tools.html); [sessions, events, and results](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-sessions.html)):

- `always_allow`: the call runs without asking.
- `always_ask`: the turn stops before the call runs and waits for a `user.tool_confirmation` event with `result` `allow` or `deny`.
- `auto`: the service checks the call with a Claude model, then runs it, refuses it, or waits. AWS states that `auto` is not a human review. A person who must approve a tool's calls sets `always_ask`.

Custom tools run in the customer's application. The session goes idle with `requires_action`; the application runs the tool and returns `user.custom_tool_result`.

AWS states that Claude Managed Agents is Third-Party Content provided by Anthropic, and that the preview API can change. This note does not rely on unpublished behaviour.

## 2. The idea (after the Board; not implemented)

A small module would run **on the customer's machines**, next to the code that actually executes the agent's command: the return-of-control handler, the Lambda function the customer wrote, the self-hosted tool runner host, or the application that runs a custom tool. Call that module the **executor**.

The executor would append **one `botvow/0.3` receipt entry per executed command**, and **one entry per human approval or denial**. It would use only entry types and fields that [SPEC.md](../../SPEC.md) already defines for `botvow/0.3`. It would not add a signed field, a new entry type, or a verifier rule.

### Parties and signatures

Two parties, as SPEC.md already allows (at least two parties in the genesis):

| Party | Role in this note | Typical genesis `kind` |
| --- | --- | --- |
| Executor | The module that sees the command, runs it or refuses to run it, and hashes the input and output | `bot` or `agent` |
| Approver | The human (or the customer's approval application holding that human's key) who allows or denies | `bot` |

`kind` is descriptive only. Both parties follow the same rules.

Existing signing rules (SPEC.md sections 5 and 12):

- The **author** signs the entry.
- `genesis`, `agreement`, and `seal` are signed by **every** party: the executor key and the approver key.
- An `amendment` (or `proposal`, `counter`, `termination`) is signed by its author. A human approval or denial would be authored by the **approver key**. An executed-command record would be authored by the **executor key**.
- A `revoke` entry is signed only by the key it names.

If the two private keys are not on the same machine, the existing incomplete-receipt path applies: one party writes the entry, the other co-signs `genesis`, `agreement`, and `seal` later. Private keys stay on the owner's machine. They never go in the receipt.

The current reference CLI (`create` / `create_vow`) writes `genesis`, `proposal`, `agreement`, and `seal`. SPEC.md already lists `amendment`. Whether a later executor may append one `amendment` per command or per decision, and then `seal`, is an implementation question for the Board. It is not a request to change SPEC.md.

### What goes in the receipt

SPEC.md section 7: raw messages are not stored. Use hashes.

For each approval or denial, and for each executed command, the receipt would carry only fields that already exist:

- `spec`: `botvow/0.3`
- `chain_id`, `seq`, `prev_hash`, `entry_hash`
- `ts`: RFC 3339 UTC claimed by the author (not a trusted timestamp)
- `type`: an existing type (`amendment` is the candidate for a later per-command or per-decision line; `agreement` remains the co-signed statement of the session or of the delivery)
- `author`: the `bv2:` key id of the executor or of the approver
- `content.payload_sha256`: SHA-256 of the exact command or tool **input** bytes, or of the **output** bytes, or of the approval or denial record. Not the raw command, not a secret, not personal data.
- `content.refs` (optional, `botvow/0.3`): each item has `type` (a non-empty label) and `sha256` (64 lowercase hex). Optional `id`, `vct`, `media_type`. A ref is a label and a hash. BotVow does not fetch or parse the referenced object.
- `signatures`: Ed25519 and ML-DSA-87 for each signer, as `botvow/0.3` already requires
- `content.summary` only with `consent_to_publish_summary` true and a matching `summary_sha256`, and only if the summary holds no personal data

Hash references tie a command result to its approval:

1. The approver's entry stores `payload_sha256` of the approval or denial record, and a ref whose `sha256` is the hash of the proposed command input.
2. If the decision is allow, the executor runs the command and appends an entry whose `payload_sha256` is the hash of the output, and whose `content.refs` includes the SHA-256 of the approval record (or of the approval entry's `entry_hash`, if the Board prefers that existing hash). The ref `type` is a label the parties choose. SPEC.md section 12.4 gives examples; the list is not closed.
3. If the decision is deny, the executor does not run the command. The denial entry is still appended. There is no output hash for a command that did not run.

The customer keeps the raw command, the raw output, and the raw approval record. An auditor who later holds those bytes can recompute SHA-256 and compare. `check-ref` already reports which ref a file's SHA-256 matches.

A `summary` may name the tool in generic terms. It must not hold secrets, tokens, or personal data ([POLICY.md](../../POLICY.md)).

### What this module would not do

- It would not sit inside the managed agent service.
- It would not replace IAM, CloudWatch, CloudTrail, or the service's own session events.
- It would not prove what the model intended.
- It would not run a command that the customer application or the permission policy refused.

## 3. Flow

```mermaid
sequenceDiagram
    participant User
    participant Service as Managed agent service
    participant Executor as Customer executor module
    participant Approver as Human approver
    participant Auditor

    User->>Service: request
    Service->>Executor: return of control or tool call
    Executor->>Approver: command or tool input for approval
    Approver->>Executor: allow or deny
    Executor->>Executor: append receipt entry for the approval or denial
    alt allowed
        Executor->>Executor: execute the command
        Executor->>Executor: append receipt entry for the command result
        Executor->>Service: result
    else denied
        Executor->>Service: denial, command not run
    end
    Service->>User: response
    Note over Auditor: later, offline
    Auditor->>Auditor: botvow verify FILE with public keys only
```

The same sketch covers Amazon Bedrock Agents return of control, a customer Lambda that fulfils an action group, a Claude Managed Agents tool runner on a customer machine, and a custom tool that runs in the customer's application. The managed agent service still owns the model loop. The executor owns the bytes it hashed and signed.

## 4. Offline verification

Verification needs the receipt file and the public keys already listed in it. It does not need an AWS account, a network call, or a private key.

Existing command lines:

```bash
botvow verify FILE
botvow verify FILE --trusted-keys PATH
botvow verify FILE --head HEX
python3 tools/botvow.py verify FILE
python3 tools/botvow.py verify FILE --trusted-keys PATH
python3 tools/botvow.py check-ref FILE REFBYTES
node js/cli.mjs verify FILE
node js/cli.mjs verify FILE --trusted-keys PATH
```

`--trusted-keys PATH` is an additive policy. Cryptographic verification still runs first. An unlisted genesis signer fails with `untrusted_key`. `PATH` is a JSON trust store or a directory of public-key files.

The same receipts are checked by the verifiers already in this repository:

- Python: `python3 tools/botvow.py verify FILE` and `python3 conformance/run.py`
- Node: `node js/cli.mjs verify FILE` and `node conformance/run.mjs` (see [js/README.md](../../js/README.md))
- Go: from [go/botvow](../../go/botvow/), `./botvow verify FILE` after the documented `go build` ([go/botvow/README.md](../../go/botvow/README.md))
- Rust: from [rust/botvow](../../rust/botvow/), `./target/release/botvow-verify verify FILE` ([rust/botvow/README.md](../../rust/botvow/README.md))

A valid result reports `VERIFY OK` and the head hash. `REJECTED` prints a `[BV-…]` code ([docs/errors.md](../errors.md)). Anyone can also check a receipt in the browser at [https://botvow.org/verify](https://botvow.org/verify). That page is offline and client-side.

## 5. Limits

Same spirit as [What this does not protect](https://botvow.org/dev/#limits):

- The receipt records what the **executor module** saw and signed. It does not prove what the model intended.
- A stolen signing key lets an attacker append valid receipts.
- BotVow does not prevent attacks and does not replace the managed agent service's own logging, session events, or IAM.
- It is not incident response and not a DORA control.
- Receipts contain hashes. The customer keeps the raw command, output, and approval bytes.
- Nothing requires an AWS account to verify a receipt.
- There is no blockchain.
- A receipt is technical evidence, with no guaranteed legal value.
- `ts` is the author's claim. A key id is not bound to a real organisation or a real person (SPEC.md section 9).
- A `revoke` entry is visible only to holders of a copy of the log that includes it. It does not stop a running agent (SPEC.md section 12.5).
- On a self-hosted tool runner, AWS documents that a model command can read the files and credentials of the runner's user. A BotVow key stored on that same host is in that blast radius. Key storage is an open question below.

## 6. Open questions for the Board

These are questions. They are not spec changes.

1. **Key storage on customer hosts.** Where do the executor key and the approver key live when the tool runner's user can read the machine? A hardware token, a separate OS user, or a key that never sits on the runner are operational choices, not new receipt fields.
2. **Approver identity binding.** A `bv2:` kid is a hash of two public keys. Binding that kid to a named human, an IAM principal, or a corporate directory is outside SPEC.md today. Should a later application profile record only a hash of an out-of-band identity document in `content.refs`?
3. **Batching.** One entry per command and one per approval can make a long session large. Should a later module seal one chain per session, one chain per command, or hash a batch of commands into one `payload_sha256`? Batching would lose per-command sequence unless each command still has its own entry.
4. **Size of hybrid ML-DSA receipts per command.** `botvow/0.3` requires Ed25519 and ML-DSA-87 on every signature. A 4-entry, two-party `botvow/0.2` receipt measured 55,454 bytes (`botvow/0.1`: 4,839 bytes). One extra co-signed entry per command grows quickly. Is that acceptable for a busy tool runner?
5. **Which existing entry type for each line.** `amendment` exists in SPEC.md. The current reference CLI seals after `agreement` and does not append a per-command loop. Should a later implementation use `amendment`, a new sealed chain per command, or only the existing one-shot `create` path?
6. **Which hash a result ref should name.** The approval record bytes, or the approval entry's `entry_hash`? Both are hashes the customer can already store in `content.refs.sha256`.
7. **Commands that never reach the customer executor.** Memory tools on Claude Managed Agents run in the service. MCP tools run through the customer's AgentCore Gateway, not through the tool runner. Should a later design record only commands the customer executor actually saw?
8. **`auto` and `always_allow`.** Those policies can run a call with no human decision. Should the executor still append a command-result entry, with no approval entry, and say so in the open?
9. **Denial without a command.** Confirm that a denial is one approver-authored entry and that the executor must not invent an output hash.
10. **Preview APIs.** Claude Managed Agents for Amazon Bedrock is documented as preview. Any later implementation would have to follow the public API as it stands after the Board, not this note.

## Sources (public AWS documentation)

Checked for this note:

- [Handle fulfillment of the action](https://docs.aws.amazon.com/bedrock/latest/userguide/action-handle.html)
- [Return control to the agent developer](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-returncontrol.html)
- [Get user confirmation before invoking action group function](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-userconfirmation.html)
- [Add an action group to your agent in Amazon Bedrock](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-action-add.html)
- [AGENTSEC04-BP02 Human-in-the-loop for critical decisions](https://docs.aws.amazon.com/wellarchitected/latest/agentic-ai-lens/agentsec04-bp02.html)
- [Host agent or tools with Amazon Bedrock AgentCore Runtime](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agents-tools-runtime.html)
- [Instances — Amazon Bedrock AgentCore](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-instances-how-it-works.html)
- [Claude Managed Agents for Amazon Bedrock (preview)](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html)
- [Run the tool runner in a self-hosted environment](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-self-hosted.html)
- [Work with Claude Managed Agents sessions, events, and results](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-sessions.html)
- [Add tools and skills](https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-tools.html)

BotVow: [SPEC.md](../../SPEC.md) sections 5, 7, 9 and 12; [POLICY.md](../../POLICY.md); [What this does not protect](https://botvow.org/dev/#limits).

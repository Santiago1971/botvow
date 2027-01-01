# npm publish checklist

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This note is CC BY 4.0 (LICENSE-docs).

This page is the maintainer checklist for publishing the Node package `botvow`. It does **not** publish anything. Do not run `npm publish` from a laptop as part of this checklist unless the GitHub Actions path below cannot run. Do not create tokens in this repository.

Package version: **0.6.1**, kept in sync with [`pyproject.toml`](../../pyproject.toml). Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.

As of 1 January 2027, [https://registry.npmjs.org/botvow](https://registry.npmjs.org/botvow) returns 404. Visible `npm install` / `npx botvow` promises stay in comments until the package is on the registry.

## What is ready

- Root [`package.json`](../../package.json): name `botvow`, Apache-2.0, `type: module`, Node `>=20`, zero runtime dependencies.
- Main export: [`js/botvow.mjs`](../../js/botvow.mjs) with types [`js/botvow.d.mts`](../../js/botvow.d.mts).
- CLI bins: [`js/cli.mjs`](../../js/cli.mjs) (`botvow verify`, `inspect`, `demo`) and [`js/cli-verify.mjs`](../../js/cli-verify.mjs).
- Tarball allowlist: [`js/npm-pack-allowlist.txt`](../../js/npm-pack-allowlist.txt). The pack includes the vendored `@noble/post-quantum` 0.7.1 copy and its MIT LICENSE files. [`NOTICE`](../../NOTICE) records that attribution.
- Dry-run CI: [`.github/workflows/npm-pack.yml`](../../.github/workflows/npm-pack.yml).
- Publish workflow: [`.github/workflows/npm-publish.yml`](../../.github/workflows/npm-publish.yml). It runs only on `workflow_dispatch`. A GitHub Release trigger is present and commented out.

Local dry-run, from a clone, with Node 20+:

```bash
node tools/check_npm_pack.mjs
```

That command packs the tarball, checks the allowlist, installs the tarball in a temp directory, and runs `npx --no-install botvow verify` on three conformance receipts. It does not publish.

## When to publish

After **02/01/2027 19:30**, a maintainer can publish in one GitHub Actions run. Do this only after `main` contains this checklist and the publish workflow.

## Two authentication paths

Preferred path: **npm Trusted Publishing (OIDC)**. The workflow job has `id-token: write`. No long-lived token is stored in the repository.

Fallback path: GitHub Actions secret `NPM_TOKEN`. The workflow reads that secret if it is present.

npm Trusted Publishing is configured on an existing package page. npm has no pending-publisher step for a name that still returns 404, so the **first** publish of `botvow` may need `NPM_TOKEN`. Later publishes can use OIDC only.

Trusted Publishing needs npm CLI 11.5.1 or later and Node 22.14.0 or later. The publish workflow installs `npm@11.21.3` on Node 24.

New trusted-publisher configs created after 3 September 2026 default to `npm stage publish` only. Enable the allowed action **npm publish** or the workflow will fail.

A new trusted-publisher config expires if its first successful publish does not happen within 2 days.

## Tomorrow: first publish

1. Confirm `main` is green, including `npm pack dry-run`, Docs commands, CodeQL, and the five required jobs.
2. Confirm versions match:

   ```bash
   python3 -c "import json,re; print(json.load(open('package.json'))['version']); print(re.search(r'(?m)^version = \"([^\"]+)\"', open('pyproject.toml').read()).group(1))"
   ```

   Both lines must print `0.6.1`.

3. Confirm the name is still free:

   ```bash
   npm view botvow
   ```

   A 404 is expected before the first publish. If a version already exists, stop.

4. Log in to [https://www.npmjs.com](https://www.npmjs.com) as the maintainer who owns the `botvow` name. This repository does not create the account.

5. First-publish authentication, pick one:
   - **Token fallback (likely needed while the name is unpublished):** create a granular npm token with publish rights for `botvow`. In GitHub, open Santiago1971/botvow → Settings → Secrets and variables → Actions, and add secret `NPM_TOKEN`. Do not paste the token into a commit, issue, or chat.
   - **Trusted Publishing:** if npmjs.com already lets you attach a publisher to the unpublished name, use step 6 now. Otherwise publish once with the token, then do step 6 for later versions.

6. After the package exists, open the `botvow` package on npmjs.com → Settings → Trusted Publisher → GitHub Actions:
   - Organization or user: `Santiago1971`
   - Repository: `botvow`
   - Workflow filename: `npm-publish.yml`
   - Environment name: leave empty
   - Allowed actions: enable **npm publish**

7. In GitHub, open Actions → **Publish to npm** → Run workflow. Set `confirm` to `0.6.1`. The workflow refuses to run if `confirm` does not match `package.json`, or if `botvow@0.6.1` is already on the registry.

8. Verify the published package:

   ```bash
   npm view botvow name version license dist.tarball
   npm view botvow@0.6.1 dist.attestations.provenance.predicateType
   ```

   The provenance predicate should be `https://slsa.dev/provenance/v1`. On the npm package page, version 0.6.1 should show the provenance badge.

9. Verify the CLI from a clean directory, outside this clone:

   ```bash
   mkdir /tmp/botvow-npm-smoke && cd /tmp/botvow-npm-smoke
   npm init -y
   npm install botvow@0.6.1
   npx --no-install botvow verify /path/to/botvow/conformance/vectors/v01-valid-sealed.json
   npx --no-install botvow verify /path/to/botvow/conformance/vectors/v03-valid-sealed-refs.json
   npx --no-install botvow demo
   ```

   The valid receipts must print `VERIFY OK`. `demo` must print `VERIFY OK` and then `REJECTED`.

10. After provenance is visible, remove `NPM_TOKEN` from GitHub secrets if Trusted Publishing works. On npmjs.com, prefer "Require two-factor authentication and disallow tokens" once OIDC publishes succeed.

## Follow-up PR: enable visible npm lines

Do this only after `npm view botvow` shows 0.6.1. Until then, nothing visible may promise `npm install` or `npx`.

Keep [`docs/AGENTS.md`](../AGENTS.md) byte-identical to [`AGENTS.md`](../../AGENTS.md), and [`docs/llms.txt`](../llms.txt) byte-identical to [`llms.txt`](../../llms.txt).

### Home page: [`docs/index.html`](../index.html)

Replace the commented hero block:

```html
      <!--
      TODO: enable when botvow is published on npm
      npx botvow demo
      npm install botvow
      -->
```

with:

```html
      <pre><code>npx botvow demo
npm install botvow</code></pre>
```

### README: [`README.md`](../../README.md)

Uncomment the Quickstart block so it reads:

    npx botvow demo
    npm i botvow

and replace the commented Node CLI sentence with:

    The Node CLI is `npx botvow verify receipt.json`, `npx botvow inspect receipt.json` and `npx botvow demo`.

Keep the existing clone form `node js/cli.mjs …` as well.

### [`AGENTS.md`](../../AGENTS.md) and [`docs/AGENTS.md`](../AGENTS.md)

In **Quickstart (60 seconds)**, after the Python block, add:

    Node 20 or later, after the npm package is published:

    npx botvow demo
    npm install botvow

In **Install**, add:

    npm install botvow
    npx botvow verify receipt.json

### [`llms.txt`](../../llms.txt) and [`docs/llms.txt`](../llms.txt)

In **Quickstart (60 seconds)**, after the Python block, add:

    Node 20 or later:

    npx botvow demo
    npm install botvow

In **CLI**, add:

    npm install botvow
    npx botvow verify examples/bot2bot-log.json

### Optional: [`docs/dev/index.html`](../dev/index.html)

The same TODO comments already hide `npx botvow` lines on the developer page. Uncomment those three blocks in the same follow-up PR if the page should show the published CLI.

## Tests that ban visible npm text

These tests currently pass because the public pages keep npm promises in comments, and because `AGENTS.md` / `llms.txt` do not mention npm:

- [`tests/test_dev_page.py`](../../tests/test_dev_page.py) `test_no_visible_npm_install_or_npx_botvow` strips HTML comments, then bans `npm install` and `npx botvow` in `README.md`, `docs/index.html`, `docs/dev/index.html`, `docs/js/strings.js`, `docs/criar/index.html`, `docs/verify/index.html`, `docs/spec/index.html` and `docs/schemas/index.html`.
- [`tests/test_docs_sync.py`](../../tests/test_docs_sync.py) bans `npm install` and `npx` in `AGENTS.md`, `docs/AGENTS.md`, `llms.txt` and `docs/llms.txt`.
- [`tests/test_contributing.py`](../../tests/test_contributing.py) still bans those phrases in contributing and issue-form copy. Leave that ban in place unless those files change.
- [`tests/test_implementers_guide.py`](../../tests/test_implementers_guide.py) still bans `npm install` and `npx ` in the implementer's guide. Leave that ban in place.

Relax the first two tests in the follow-up PR, after the package is published:

1. In `tests/test_dev_page.py`, either delete `test_no_visible_npm_install_or_npx_botvow`, or keep it and allow the phrases only on the files the follow-up PR edits.
2. In `tests/test_docs_sync.py`, remove `"npm install"` and `"npx"` from `BANNED_AGENT_PHRASES`. Keep the two cryptographic-disclaimer bans already in that list.
3. Add positive assertions that the home page, README, `AGENTS.md` and `llms.txt` now show the published Node commands.

Do not relax those tests in the publish-readiness PR.

## Later: publish on GitHub Release tags

After the first npm publish succeeds, a later change can uncomment the `release: published` trigger in [`.github/workflows/npm-publish.yml`](../../.github/workflows/npm-publish.yml). The workflow already refuses a `v*` tag whose version does not match `package.json`, and it already refuses a version that is already on npm. Keep `workflow_dispatch` as the manual path.

## Limits

- This checklist does not publish to npm, PyPI, or GitHub Releases.
- Verification stays offline. There is no blockchain.
- A stolen signing key lets an attacker append valid receipts.
- Demo keys in `examples/` and `conformance/` are fictional.

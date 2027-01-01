# npm publish checklist

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This note is CC BY 4.0 (LICENSE-docs).

This page is the maintainer checklist for publishing the Node package `botvow`. It does **not** publish anything. The first publish of `botvow` 0.6.1 is a local step on the maintainer's Mac. Later publishes go through GitHub Actions with npm Trusted Publishing (OIDC). Do not create or store an npm token in GitHub.

Package version: **0.6.1**, kept in sync with [`pyproject.toml`](../../pyproject.toml). Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.

As of 1 January 2027, [https://registry.npmjs.org/botvow](https://registry.npmjs.org/botvow) returns 404. Visible `npm install` / `npx botvow` promises stay in comments until the package is on the registry.

## What is ready

- Root [`package.json`](../../package.json): name `botvow`, Apache-2.0, `type: module`, Node `>=20`, zero runtime dependencies.
- Main export: [`js/botvow.mjs`](../../js/botvow.mjs) with types [`js/botvow.d.mts`](../../js/botvow.d.mts).
- CLI bins: [`js/cli.mjs`](../../js/cli.mjs) (`botvow verify`, `inspect`, `demo`) and [`js/cli-verify.mjs`](../../js/cli-verify.mjs).
- Tarball allowlist: [`js/npm-pack-allowlist.txt`](../../js/npm-pack-allowlist.txt). The pack includes the vendored `@noble/post-quantum` 0.7.1 copy and its MIT LICENSE files. [`NOTICE`](../../NOTICE) records that attribution.
- Dry-run CI: [`.github/workflows/npm-pack.yml`](../../.github/workflows/npm-pack.yml).
- Publish workflow: [`.github/workflows/npm-publish.yml`](../../.github/workflows/npm-publish.yml). It runs only on `workflow_dispatch`, uses npm Trusted Publishing (OIDC) only, and is for publishes **after** the package exists. A GitHub Release trigger is present and commented out.

Local dry-run, from a clone, with Node 20+:

```bash
node tools/check_npm_pack.mjs
npm pack --dry-run
```

That pack check packs the tarball, checks the allowlist, installs the tarball in a temp directory, and runs `npx --no-install botvow verify` on three conformance receipts. It does not publish.

## When to publish

After **02/01/2027 19:30 Lisbon**, the maintainer can publish `botvow` 0.6.1 locally. Do this only after `main` contains this checklist and the publish workflow, and after that merged `main` SHA is green.

## Authentication plan

1. **First publish (0.6.1):** local, on the maintainer's Mac, from a clean checkout in `~/BotVow-npm`. Log in with `npm login --auth-type=web` (browser + Touch ID / passkey), then `npm publish --access public`.
2. **After the package exists:** configure npm Trusted Publishing (OIDC) for `Santiago1971/botvow` and workflow `npm-publish.yml`.
3. **Later publishes:** run that workflow. It uses OIDC and attaches provenance.

A local publish cannot attach npm provenance. Provenance needs a CI OIDC identity. Say so on the first package page if asked: 0.6.1 will not show a provenance badge. Later versions published by `npm-publish.yml` will.

`package.json` sets `publishConfig.provenance` to `true` for those later CI publishes. If the local `npm publish --access public` refuses because npm cannot generate provenance on this Mac, run `npm publish --access public --provenance=false` once for 0.6.1.

Trusted Publishing needs npm CLI 11.5.1 or later and Node 22.14.0 or later. The publish workflow installs `npm@11.21.3` on Node 24.

New trusted-publisher configs created after 3 September 2026 default to `npm stage publish` only. Enable the allowed action **npm publish** or the workflow will fail.

A new trusted-publisher config expires if its first successful publish does not happen within 2 days. Configure it after 0.6.1 is on the registry, then run the workflow for the next version when that version is ready.

## First publish: local, on the maintainer's Mac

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

4. Record the merged `main` SHA and make a clean checkout in `~/BotVow-npm`:

   ```bash
   MERGED_SHA=$(git ls-remote https://github.com/Santiago1971/botvow.git refs/heads/main | awk '{print $1}')
   echo "${MERGED_SHA}"
   git clone https://github.com/Santiago1971/botvow.git ~/BotVow-npm
   cd ~/BotVow-npm
   git checkout "${MERGED_SHA}"
   git status
   git rev-parse HEAD
   ```

   `HEAD` must equal the merged `main` SHA. The working tree must be clean.

5. Use Node 20 or later. Install lockfile packages only if `node_modules` is missing:

   ```bash
   node -v
   npm -v
   npm ci
   ```

   `npm ci` is needed only when the checkout has no `node_modules`. The pack check itself has no runtime dependencies.

6. Dry-run the tarball:

   ```bash
   node tools/check_npm_pack.mjs
   npm pack --dry-run
   ```

   The pack check must print `NPM PACK CHECK OK`, `VERIFY OK` and `REJECTED`.

7. Log in to npm from this Mac. Use the browser login (Touch ID / passkey). This repository does not create the npm account.

   ```bash
   npm login --auth-type=web
   npm whoami
   ```

   `npm whoami` must print the maintainer account that will own `botvow`.

8. Publish 0.6.1 from that clean checkout:

   ```bash
   npm publish --access public
   ```

   This local publish has no provenance.

9. Verify the published package:

   ```bash
   npm view botvow
   npm view botvow name version license dist.tarball
   ```

   Version 0.6.1 must be listed. A missing provenance badge is expected for this first local publish.

10. Verify the CLI from a clean directory, outside this clone:

    ```bash
    mkdir /tmp/botvow-npm-smoke && cd /tmp/botvow-npm-smoke
    npm init -y
    npm install botvow@0.6.1
    npx --no-install botvow verify /path/to/BotVow-npm/conformance/vectors/v01-valid-sealed.json
    npx --no-install botvow verify /path/to/BotVow-npm/conformance/vectors/v03-valid-sealed-refs.json
    npx --no-install botvow demo
    ```

    The valid receipts must print `VERIFY OK`. `demo` must print `VERIFY OK` and then `REJECTED`.

## After the package exists: Trusted Publishing

Do this only after `npm view botvow` shows 0.6.1.

1. Open the `botvow` package on [https://www.npmjs.com](https://www.npmjs.com) → Settings → Trusted Publisher → GitHub Actions:
   - Organization or user: `Santiago1971`
   - Repository: `botvow`
   - Workflow filename: `npm-publish.yml`
   - Environment name: leave empty
   - Allowed actions: enable **npm publish**

2. Later versions: in GitHub, open Actions → **Publish to npm** → Run workflow. Set `confirm` to the `package.json` version. The workflow refuses to run if `confirm` does not match `package.json`, or if that version is already on the registry. It publishes with `npm publish --provenance --access public` using OIDC only.

3. After a workflow publish, check provenance:

   ```bash
   npm view botvow@VERSION dist.attestations.provenance.predicateType
   ```

   The provenance predicate should be `https://slsa.dev/provenance/v1`. On the npm package page, that later version should show the provenance badge.

4. On npmjs.com, prefer "Require two-factor authentication and disallow tokens" once OIDC publishes succeed.

Do not create or store an npm token in GitHub. Do not add a GitHub Actions secret for npm publish.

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

### [`js/README.md`](../../js/README.md) and [`ROADMAP.md`](../../ROADMAP.md)

Restore these in the same post-publish PR:

- In [`js/README.md`](../../js/README.md), replace the clone form `node js/cli.mjs verify|inspect|demo` with the commented `npx botvow verify|inspect|demo` sentence, and keep the clone form as well.
- In [`ROADMAP.md`](../../ROADMAP.md), restore the v0.5.1 item to `Node CLI \`npx botvow\``.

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

- [`tests/test_dev_page.py`](../../tests/test_dev_page.py) `test_no_visible_npm_install_or_npx_botvow` strips HTML comments, then bans `npm install` and `npx botvow` in `README.md`, `docs/index.html`, `docs/dev/index.html`, `docs/js/strings.js`, `docs/criar/index.html`, `docs/verify/index.html`, `docs/spec/index.html`, `docs/schemas/index.html`, `js/README.md` and `ROADMAP.md`.
- [`tests/test_docs_sync.py`](../../tests/test_docs_sync.py) bans `npm install` and `npx` in `AGENTS.md`, `docs/AGENTS.md`, `llms.txt` and `docs/llms.txt`.
- [`tests/test_contributing.py`](../../tests/test_contributing.py) still bans those phrases in contributing and issue-form copy. Leave that ban in place unless those files change.
- [`tests/test_implementers_guide.py`](../../tests/test_implementers_guide.py) still bans `npm install` and `npx ` in the implementer's guide. Leave that ban in place.

Relax the first two tests in the follow-up PR, after the package is published:

1. In `tests/test_dev_page.py`, either delete `test_no_visible_npm_install_or_npx_botvow`, or keep it and allow the phrases only on the files the follow-up PR edits.
2. In `tests/test_docs_sync.py`, remove `"npm install"` and `"npx"` from `BANNED_AGENT_PHRASES`. Keep the two cryptographic-disclaimer bans already in that list.
3. Add positive assertions that the home page, README, `AGENTS.md` and `llms.txt` now show the published Node commands.

Do not relax those tests in the publish-readiness PR.

## Later: publish on GitHub Release tags

After Trusted Publishing works, a later change can uncomment the `release: published` trigger in [`.github/workflows/npm-publish.yml`](../../.github/workflows/npm-publish.yml). The workflow already refuses a `v*` tag whose version does not match `package.json`, and it already refuses a version that is already on npm. Keep `workflow_dispatch` as the manual path.

## Limits

- This checklist does not publish to npm, PyPI, or GitHub Releases.
- Verification stays offline. There is no blockchain.
- A stolen signing key lets an attacker append valid receipts.
- Demo keys in `examples/` and `conformance/` are fictional.

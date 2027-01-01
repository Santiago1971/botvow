# GitHub Marketplace listing checklist

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This note is CC BY 4.0 (LICENSE-docs).

This page is a checklist for a **future** listing of the root action **BotVow Verify**. It does **not** list the action, draft a release, or publish to the Marketplace. The maintainer lists it later, on a GitHub Release, with the Marketplace checkbox.

Action docs: [`docs/github-action.md`](../github-action.md). Metadata: [`action.yml`](../../action.yml).

## Ready in the repository

- Root [`action.yml`](../../action.yml) is the single Marketplace metadata file.
- `name`: `BotVow Verify`.
- `description` is shorter than 125 characters.
- `branding`: Feather icon `check-circle`, color `green`.
- Inputs and outputs are unchanged: `files`, `mandate`, `result`, `strict`, `trusted-keys`; `valid`, `checked`, `summary`, `verified`, `rejected`.
- The Action self-test job exercises the documented workflow inputs and outputs.

## Maintainer steps, later

Do these only when the maintainer decides to list the action. This checklist does not run them.

1. Confirm `main` is green, including Action self-test, Docs commands, CodeQL, and the five required jobs.
2. Confirm [`action.yml`](../../action.yml) still meets Marketplace rules: unique `name`, description under 125 characters, allowed branding icon and color, no third-party trademarks in the name or description.
3. On GitHub, draft a **new release** for the version to list. Creating that release is a maintainer action.
4. Check **Publish this Action to the GitHub Marketplace**. That checkbox is required. The account that owns the repository must already have accepted the Marketplace Developer Agreement.
5. Choose a primary category, set the tag and title, and publish the release.
6. Confirm the listing shows **BotVow Verify** and the copy-paste snippet in [`docs/github-action.md`](../github-action.md).

Do not list the action from this pull request. Do not create a tag or a release as part of this checklist.

## Limits

- This checklist does not publish to the Marketplace, npm, PyPI, or GitHub Releases.
- Verification stays offline. There is no blockchain.
- A stolen signing key lets an attacker append valid receipts.

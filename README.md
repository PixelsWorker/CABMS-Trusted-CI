# CABMS Trusted CI controller — source for independent review

**State: draft, not deployed, not independently reviewed, and not an acceptance result.**

This folder contains a concrete Cloudflare Worker controller and a protected control-repository workflow draft. It contains no App key, webhook secret, callback secret, installation ID, live endpoint, or deployable production binding. Rockson must create the private control repository and GitHub App, retain all secrets in owner-controlled stores, and approve any deployment separately.

## Trust flow

1. The Worker verifies GitHub's HMAC signature on `pull_request` webhooks and accepts any open pull request in `PixelsWorker/CABMS` targeting `dev`. It does not hard-code a PR number, so the required check can run on future PRs.
2. It re-reads the pull request through GitHub's API, creates a `Gate 1` check using the GitHub App, and dispatches a request to the fixed control repository. GitHub's required-check identity is expected to be `CABMS Trusted CI / Gate 1`; the check's numeric App ID is verified on creation and during recovery. The actual identity must still be confirmed on a disposable PR after the owner creates the App.
3. The control workflow is sourced from the protected control repository's default branch. The candidate is fetched by immutable SHA and evaluated using the byte-pinned v3 archive (`edeefa0007401688ff489ad77c361334f25fee3c5b7d6abae78118d177d63d6d`).
4. Candidate commands execute only inside a pinned container job as UID/GID 65534 with all Linux capabilities dropped, no secrets, no GitHub token in the candidate environment, no Docker socket, and no host checkout credentials. Root is used only for container preparation and evidence sanitation. The run uses `npm ci` from the candidate checkout with its committed lockfile. A separate trusted reporting job receives only the sandbox job result and calls the controller with a control-repository secret.
5. The Worker correlates the callback to the stored PR/head/check, re-reads the PR to reject stale results, and completes the App check. It never accepts a conclusion from candidate code.

The workflow pins the Microsoft Playwright Linux AMD64 manifest by digest, verifies the Node binary and AQA archive, and explicitly passes the expected v3 digest through the policy runner input. Do not install it or make its check required before manager review and owner setup. See `RUNNER-IMAGE-PROVENANCE.md` for registry inspection details and limits.

## Required review before setup

- Manager reviews webhook authentication, fixed repository/branch scope, GitHub App permissions, callback handling, concurrency/idempotency, sandbox boundary and all workflow actions.
- Owner creates the App and private control repository; records the numeric App ID and the single account installation ID in private owner records; provisions secrets; and separately approves deployment.
- Both repositories belong to the same `PixelsWorker` account, so one account-level GitHub App installation can select exactly `CABMS` and `CABMS-Trusted-CI`. Its App-level permissions must include `Checks: write`, `Pull requests: read`, and `Contents: write` for repository dispatch. GitHub does not grant those App-level permissions separately per repository; the controller therefore mints a CABMS-only token scoped to Checks write + Pull requests read, and a control-repository-only token scoped to Contents write. The code never requests a Contents-write token for CABMS. Because the App's private key could technically mint a broader allowed token, Rockson must explicitly accept this App-level permission blast radius; if policy requires the App itself to have no Contents-write capability on CABMS, use a separate dispatcher App limited to the control repository.
- The control repository must have protected default-branch review, immutable action references, pinned container digest, and no candidate-controlled workflow edits. The current workflow uses the fixed CABMS repository and `dev` base but accepts every PR number, so the required check applies to future PRs as well as #37.
- Recovery: a definite dispatch rejection is retryable. A network loss or 5xx response is ambiguous and held; the controller does not resend. An owner-controlled operator must inspect the control repository's workflow history and, only after confirming no run exists for that attempt, POST `/v1/reconcile-dispatch` with the completion secret and `outcome: "confirmed_not_started"`; then redeliver the signed pull-request webhook. The endpoint refuses other outcomes.
- The final sandbox must be tested adversarially, including attempted access to environment variables, metadata credentials, host filesystem, network egress, process capabilities, and Docker socket.

## Owner-side configuration names

Cloudflare Worker secrets (values stay with Rockson): `APP_ID` (numeric ID), `APP_PRIVATE_KEY`, one account-installation ID as `APP_INSTALLATION_ID`, `WEBHOOK_SECRET`, and `COMPLETION_SECRET`. Configure the GitHub App webhook for `pull_request` events and point it to the Worker `/github/webhook` path. The App name must be `CABMS Trusted CI` for the expected required-check context `CABMS Trusted CI / Gate 1`.

Private control repository settings: variable `CABMS_TRUSTED_CI_CALLBACK_URL`; secret `CABMS_TRUSTED_CI_CALLBACK_SECRET`. Set the URL only after the reviewed Worker is deployed. No secret values belong in this ZIP or the candidate repository.

## Local draft checks

`node --check src/index.mjs` and `node --test controller.test.mjs` cover signature gating, token scopes, check ownership, duplicate webhook handling, base refresh, definite dispatch failure retry, ambiguous dispatch hold/reconciliation, and callback completion. A focused `nektos/act` fixture exercises the disposable candidate container, workspace selection, lockfile install, unprivileged execution, and sanitized text/PNG failure evidence. These local checks do not establish Cloudflare deployment correctness, live App permissions, exact GitHub check identity, network egress isolation, independent enforcement, or successful check delivery. A disposable live PR must verify the actual App ID/name before the owner adds the check as required.

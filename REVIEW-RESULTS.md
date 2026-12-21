# CABMS Trusted CI controller correction review

**State (2026-12-21):** Trusted CI v4 promotion is accepted. The local v5 remediation candidate remains uncommitted, unpublished, unpromoted, and undeployed pending independent manager review.

## 2026-12-20 v4 provenance approval and preparation

- Preserved the v3 archive unchanged and prepared a deterministic v4 archive with an exact 42-file inventory derived from accepted CABMS `dev` commit `407357c4b737efe01f84484e797e850152a47ca4`.
- Rockson's explicit conditional approval (2026-12-20) is satisfied: the exact diff for `7aabc8b69288613575e2dc38e5f9213d5377a180` removes only the final empty line from `0032`; the SQL bytes and statements are unchanged. The parent blob hash is `1f9b3906a94a508e188e507b22ea3aa1674b1cf45722b2c3a8d98e96131ab65e` (5,097 bytes); the resulting accepted-`dev` blob is `f4984d5a63231ae2d390d5ed74b8fdecdf4e2401d555adbc8ccec2e4d7f9ec5e` (5,096 bytes). The v4 pin is approved for the trusted inventory; this is not publication or deployment approval. The prior 2026-12-13 reconciliation addendum records the `1f9...` pin; original receipt copies hash to `05ff456ee061a4c98b38c7f8487cb02ea1a217c87cae949c1a7487ec6168b742` and have CRLF endings on their final lines. The dated provenance record is preserved separately.
- The sanitizer output directory is initialized and verified as a root-owned mode-0700 directory before input download or preparation. Both workflow copies remain identical.
- No migration was executed, no secret store or deployed Worker was changed, and v4 has not been published or deployed.

## Corrected items

- Candidate checkout and all QA/test commands use `/tmp/candidate`; `npm ci` reads the candidate's committed package lock.
- The proposed v4 archive's trusted migration verifier runs against the clean fetched head before `npm ci` or any candidate dependency lifecycle script. The candidate `.git` directory is root-owned and read-only during dependency installation. After `npm ci`, the trusted workflow confirms the commit SHA and tracked source are unchanged, then reruns the exact 42-migration verifier before AQA. The existing disposable receipts cover lifecycle-migration and tracked-source rewrite rejection; v4's exact inventory and hash rejection were separately retested.
- Container preparation runs as root with only `CHOWN`, `KILL`, `SETUID`, `SETGID`, and `SETPCAP`. Candidate commands run as UID/GID 65534 with all capabilities dropped and `env -i` plus an explicit non-secret allowlist. During the candidate step, the runner workspace, temp/tool cache and GitHub command/home mounts are temporarily made root-only, then their original owner and mode are restored before the step exits. A preflight checks common Docker socket paths, readable runner mounts and readable runner-process credential variables; any exposure fails the job before candidate scripts run. The production workflow retains `--read-only` and a bounded `/tmp` tmpfs.
- The eight-check trusted AQA invocation remains. The operational supplemental suites remain: concurrency; exact migration/enrollment; and integrated client journey. Independent suites continue after an AQA policy failure; all non-zero results fail the job.
- AQA JSON/Markdown and text browser receipts pass through the trusted, bounded sanitizer before upload. Browser PNG failure screenshots are preserved after stripping ancillary metadata chunks. Candidate processes are killed before sanitization and artifact upload. Symlinks are rejected; file count, per-file size, total bytes and traversal depth are bounded; sensitive keys, inline credentials, GitHub tokens, private key blocks and candidate absolute paths are redacted.
- Check creation is recovered by stable external ID and exact GitHub App numeric ID. Duplicate active checks are refused. A base SHA change for the same PR head starts a new attempt; stale callbacks cannot complete the new attempt.
- A completed failure can be retried for the same head/base only from a signed `check_run` `rerequested` event that names the expected check and App ID. Ordinary PR webhook redelivery stays idempotent; a duplicate rerequest during the new attempt does not dispatch twice.
- A single account-level App installation is used for both repositories. Each minted token is restricted to a single repo and the minimum operation-specific permissions.
- App-level permissions are not separately configurable per selected repository. `Contents: write` is needed for repository dispatch and is therefore available to the App across its installation; the controller only mints a control-repository-scoped Contents-write token. Owner approval must explicitly accept this credential blast radius. A separate dispatcher App is required if the App itself must not have Contents-write capability on CABMS.
- A definite repository-dispatch rejection is retryable. A network loss or HTTP 5xx is marked ambiguous and held. The controller does not automatically resend an ambiguous dispatch. Owner-side reconciliation requires confirming that no control workflow run exists for the attempt before retrying.

## Current observed Trusted CI system (2026-12-20)

- Check-run `156281496858` is `Gate 1`, currently `in_progress`, created by GitHub App `CABMS Trusted CI` (App ID `6178034`), with external ID `cabms-gate1:63:21aca87300e201ecebe7bc3e67129d00ffa60417`.
- Hosted workflow run `50647564319` completed with failure. Trusted inputs passed; trusted policy/toolchain preparation failed; the eight-check execution was skipped; failure sanitization and reporting to the controller failed. This confirms hosted execution and check creation, not successful trusted evaluation.
- The GitHub callback secret remains write-only; Cloudflare secret state and original attempt-ID recovery are separate, unresolved tasks. No callback or direct check mutation was made.

## Historical controller review receipts (earlier review)

The following receipts and limitations describe the system at the time of that earlier review. They are retained as historical evidence and are not statements of current deployment or execution status.

| Check | Result |
| --- | --- |
| `node --check src/index.mjs` | PASS |
| `node --check controller.test.mjs` | PASS |
| `node --test controller.test.mjs` | 16 passed, 0 failed, 0 skipped |
| Controller CI workflow under `act` | PASS; source manifest (20 entries), registered workflow copies, syntax and 16 tests all passed |
| Python syntax compile for `src/sanitize-evidence.py` | PASS |
| YAML parse of `control-workflow.yml` | PASS |
| `act --list` | PASS; registered controller CI, Gate 1, local smoke and hosted probe workflows parsed |
| `nektos/act` disposable workflow smoke | PASS; trusted tamper rejected before preinstall, post-install migration and tracked-source tampering rejected, valid locked install, clean candidate environment, UID 65534, root-only Git objects, runner/trusted fixture access denied, sanitized report |
| Hosted isolation probe | Registered at `.github/workflows/hosted-isolation-probe.yml` on review branch; actual GitHub-hosted run NOT RUN until default-branch publication |
| Production workflow shell parsing | YAML parse plus `bash -n` passed for all 5 run blocks in a local Linux Playwright container |
| Manual hosted isolation probe shell parsing | YAML parse plus `bash -n` passed for all 3 run blocks in a local Linux Playwright container |
| Direct Docker smoke using production read-only/capability options | PASS; same fixture assertions and sanitizer succeeded |
| `git diff --check` in the disposable fixture repository | PASS |

The `act` executable was `nektos/act v0.2.99`; the downloaded Windows x86-64 release ZIP SHA-256 was verified against GitHub's release metadata: `f65de87205f8a45bf73d8fc63819cab65f60195f1e815a4c472e944af723d6a6`. No secrets or production resources were configured in `act`.

The Act smoke used the locally cached `mcr.microsoft.com/playwright:v1.50.0-noble` image tag. The production workflow still pins the separately approved runner digest `sha256:eca62849301a02179d9bbfdf341a7f0814a0ce8aea8404e48178421617e8804e`; the smoke is not a registry-provenance verification of that pinned manifest.

`act` could not start the smoke job with a read-only root because Act writes its own event files under `/var/run/act`. The disposable Act fixture therefore omitted `--read-only`; a separate direct Docker run with the production read-only option passed. The actual production workflow retains `--read-only`.

## Historical limitations at time of earlier review

- No standalone GitHub-hosted isolation probe had been performed. At that time, the probe was a non-active workflow fixture and the GitHub App was not installed. This is superseded by the current hosted Gate 1 run and observed check-run above; it does not establish that the separate isolation probe has since run.
- At the earlier review, the numeric App ID, display name, installation permissions, and required-check context had not been observed live. The current check confirms App ID `6178034`, name `CABMS Trusted CI`, and check name `Gate 1`; installation permissions and required branch-protection context remain unverified.
- At the earlier review, no live Worker/webhook/check creation or hosted Gate 1 execution had been observed. The current run supersedes those limitations for dispatch and check creation, but a successful callback, branch-protection enforcement, external-egress attack test, and independent trusted-enforcement result remain unestablished.
- Application regression and MYOB worktree checks were not repeated. The approved v3 archive bytes were preserved unchanged.


The controller repository CI is a separate check from Gate 1. It verifies source hashes, registered workflow copies, controller syntax/tests, and sanitizer/hash-verifier Python syntax. The protected Gate 1 workflow remains the only workflow that evaluates CABMS candidate acceptance with AQA v0.4.0.

## Current v4 package validation (2026-12-20)

| Check | Result |
| --- | --- |
| `node --test controller.test.mjs` | PASS; 16 passed, 0 failed |
| Exact migration verification from extracted v4 archive | PASS; 42 canonical hashes verified against the accepted CABMS checkout |
| Adversarial migration inventory tests from extracted v4 archive | PASS; 8 passed |
| Source hash verifier | PASS; 22 manifest entries in a temporary LF-canonical checkout projection |
| Registered workflow parity and embedded v4 digest | PASS; both copies match; archive SHA-256 `15211f11a187bccb8fa3f2a436b8eddfdcd6ceb1f21a46acda5c257c5dd4aaa7` |
| Python syntax, `git diff --check` | PASS |

The local Windows checkout uses CRLF conversion for text files; the source-hash check was therefore run against a temporary LF-canonical projection matching the Git blobs and hosted Linux runner. No repository files were normalized for that check. The v3 archive remains unchanged at SHA-256 `a4bb67c9000c6306e65d6d073e66933fdd3b379de452244e95379d36eb16493b`.

The callback URL variable is present as an HTTPS base URL and the workflow appends `/v1/complete`. The GitHub callback secret is write-only and no authoritative secret value is accessible; Wrangler is unavailable, so Cloudflare secret state could not be verified or changed. The original controller attempt ID is absent from the failed run logs and check-run metadata; no completion callback was sent. Credential synchronization and failure reconciliation remain blocked.

The callback and promotion notes above record the 2026-12-20 state and were superseded by subsequent accepted recovery and v4 promotion. They are retained as historical evidence; they do not describe the current v5 candidate.

## 2026-12-21 local v5 remediation

- Confirmed the v4 mandatory whitespace failure under the pinned Linux image and actual unprivileged checkout model: UID/GID 65534, root-owned read-only `.git`, dropped candidate capabilities, read-only container root, and a bounded writable `/tmp`. The built-in Git check passed; the v4 check failed with exit 129 because AQA's scrubbed environment removed the fixed `GIT_CONFIG_*` variables. The stderr began `warning: Not a git repository`.
- The v5 policy changes only the mandatory command to `git -c safe.directory=/tmp/candidate diff --check {base}...HEAD`. The setting is controller-owned, exact-path only, and does not permit wildcard or arbitrary Git configuration passthrough. A clean candidate passes; a disposable commit with deliberate trailing whitespace still fails with exit 2.
- The trusted sanitizer now derives check names, commands, working directories, and log paths from the root-owned policy and fixed report layout. It rejects unsafe paths, symlinks, special files, and oversized inputs; limits failed-check output to 64 KiB per file, 1 MiB aggregate, and 32 files; strips terminal controls; and redacts common credential patterns. Diagnostics are explicitly labeled as untrusted report/log content.
- v3 (`a4bb67c9000c6306e65d6d073e66933fdd3b379de452244e95379d36eb16493b`) and v4 (`15211f11a187bccb8fa3f2a436b8eddfdcd6ceb1f21a46acda5c257c5dd4aaa7`) remain unchanged. The deterministic v5 successor is pinned at `a5654024cb258cb022e78ceb60af103b75f59dcc3e2a6405d377a2adc20953cf`; its exact 42-migration inventory, accepted `0032` provenance, and `0036` exclusion are retained.
- Pinned-container controller suite: 17 passed, 0 failed on Node v24.15.0 / Python 3.12.3.
- Canonical-LF source manifest verification: all 24 listed files passed, including the immutable v3/v4 archives and v5 digest.
- Pinned-container sanitizer integration: actionable failure output retained; secret values and terminal controls removed; an attacker-supplied traversal path and symlink were not copied; output remained root-owned mode 0700 with files mode 0600.
- Pinned-container migration validation: 42 canonical hashes verified; 8 adversarial inventory tests passed; the eight required checks and policy provenance verified; 3 approved fixture files verified.
- No application candidate was edited, and no commit, push, merge, promotion, deployment, migration execution, credential change, or hosted Gate 1 re-run was performed. v5 remains for separate publication and promotion approval.

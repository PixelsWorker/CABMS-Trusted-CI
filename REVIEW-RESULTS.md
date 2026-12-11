# CABMS Trusted CI controller correction review

**State: draft for manager review; not deployed and not independently enforced.**

## Corrected items

- Candidate checkout and all QA/test commands use `/tmp/candidate`; `npm ci` reads the candidate's committed package lock.
- The independently hashed v3 archive's trusted migration verifier runs against the clean fetched head before `npm ci` or any candidate dependency lifecycle script. The candidate `.git` directory is root-owned and read-only during dependency installation. After `npm ci`, the trusted workflow confirms the commit SHA and tracked source are unchanged, then reruns the 29-migration verifier before AQA. Disposable tests prove both a lifecycle migration rewrite and tracked-source rewrite are rejected.
- Container preparation runs as root with only `CHOWN`, `KILL`, `SETUID`, `SETGID`, and `SETPCAP`. Candidate commands run as UID/GID 65534 with all capabilities dropped and `env -i` plus an explicit non-secret allowlist. During the candidate step, the runner workspace, temp/tool cache and GitHub command/home mounts are temporarily made root-only, then their original owner and mode are restored before the step exits. A preflight checks common Docker socket paths, readable runner mounts and readable runner-process credential variables; any exposure fails the job before candidate scripts run. The production workflow retains `--read-only` and a bounded `/tmp` tmpfs.
- The eight-check trusted AQA invocation remains. The operational supplemental suites remain: concurrency; exact migration/enrollment; and integrated client journey. Independent suites continue after an AQA policy failure; all non-zero results fail the job.
- AQA JSON/Markdown and text browser receipts pass through the trusted, bounded sanitizer before upload. Browser PNG failure screenshots are preserved after stripping ancillary metadata chunks. Candidate processes are killed before sanitization and artifact upload. Symlinks are rejected; file count, per-file size, total bytes and traversal depth are bounded; sensitive keys, inline credentials, GitHub tokens, private key blocks and candidate absolute paths are redacted.
- Check creation is recovered by stable external ID and exact GitHub App numeric ID. Duplicate active checks are refused. A base SHA change for the same PR head starts a new attempt; stale callbacks cannot complete the new attempt.
- A completed failure can be retried for the same head/base only from a signed `check_run` `rerequested` event that names the expected check and App ID. Ordinary PR webhook redelivery stays idempotent; a duplicate rerequest during the new attempt does not dispatch twice.
- A single account-level App installation is used for both repositories. Each minted token is restricted to a single repo and the minimum operation-specific permissions.
- App-level permissions are not separately configurable per selected repository. `Contents: write` is needed for repository dispatch and is therefore available to the App across its installation; the controller only mints a control-repository-scoped Contents-write token. Owner approval must explicitly accept this credential blast radius. A separate dispatcher App is required if the App itself must not have Contents-write capability on CABMS.
- A definite repository-dispatch rejection is retryable. A network loss or HTTP 5xx is marked ambiguous and held. The controller does not automatically resend an ambiguous dispatch. Owner-side reconciliation requires confirming that no control workflow run exists for the attempt before retrying.

## Focused receipts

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

## Explicitly not established

- No GitHub-hosted isolation run was performed. The repository exists and contains the reviewed r4 branch; the probe remains a non-active workflow fixture, and the GitHub App is not installed. The probe must be added through reviewed control-repository publication and run manually before relying on its runner mount assumptions.
- The actual numeric App ID, App display name, installation permissions, and required-check context have not been observed live. The source checks the owner-supplied numeric ID and emits check name `Gate 1`; owner must name the App `CABMS Trusted CI` and verify `CABMS Trusted CI / Gate 1` on a disposable PR before enforcing it.
- No Cloudflare deployment, live webhook, callback, GitHub check creation, branch protection, external egress attack test, or independent trusted-enforcement result was performed. The App display name, numeric ID and live check context are not yet observed.
- Application regression and MYOB worktree checks were not repeated. The approved v3 archive bytes were preserved unchanged.


The controller repository CI is a separate check from Gate 1. It verifies source hashes, registered workflow copies, controller syntax/tests, and sanitizer/hash-verifier Python syntax. The protected Gate 1 workflow remains the only workflow that evaluates CABMS candidate acceptance with AQA v0.4.0.

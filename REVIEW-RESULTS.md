# CABMS Trusted CI controller correction review

**State: draft for manager review; not deployed and not independently enforced.**

## Corrected items

- Candidate checkout and all QA/test commands use `/tmp/candidate`; `npm ci` reads the candidate's committed package lock.
- Container preparation runs as root with only `CHOWN`, `KILL`, `SETUID`, `SETGID`, and `SETPCAP`. Candidate commands run as UID/GID 65534 with the entire capability bounding set dropped, no secrets, no Docker socket, and no GitHub token passed into the candidate process environment. The production workflow retains `--read-only` and a bounded `/tmp` tmpfs.
- The eight-check trusted AQA invocation remains. The operational supplemental suites remain: concurrency; exact migration/enrollment; and integrated client journey. Independent suites continue after an AQA policy failure; all non-zero results fail the job.
- AQA JSON/Markdown and text browser receipts pass through the trusted, bounded sanitizer before upload. Browser PNG failure screenshots are preserved after stripping ancillary metadata chunks. Candidate processes are killed before sanitization and artifact upload. Symlinks are rejected; file count, per-file size, total bytes and traversal depth are bounded; sensitive keys, inline credentials, GitHub tokens, private key blocks and candidate absolute paths are redacted.
- Check creation is recovered by stable external ID and exact GitHub App numeric ID. Duplicate active checks are refused. A base SHA change for the same PR head starts a new attempt; stale callbacks cannot complete the new attempt.
- A single account-level App installation is used for both repositories. Each minted token is restricted to a single repo and the minimum operation-specific permissions.
- App-level permissions are not separately configurable per selected repository. `Contents: write` is needed for repository dispatch and is therefore available to the App across its installation; the controller only mints a control-repository-scoped Contents-write token. Owner approval must explicitly accept this credential blast radius. A separate dispatcher App is required if the App itself must not have Contents-write capability on CABMS.
- A definite repository-dispatch rejection is retryable. A network loss or HTTP 5xx is marked ambiguous and held. The controller does not automatically resend an ambiguous dispatch. Owner-side reconciliation requires confirming that no control workflow run exists for the attempt before retrying.

## Focused receipts

| Check | Result |
| --- | --- |
| `node --check src/index.mjs` | PASS |
| `node --check controller.test.mjs` | PASS |
| `node --test controller.test.mjs` | 13 passed, 0 failed, 0 skipped |
| Python syntax compile for `src/sanitize-evidence.py` | PASS |
| YAML parse of `control-workflow.yml` | PASS |
| `act -W control-workflow.yml --list` | PASS; three expected jobs parsed |
| `nektos/act` disposable workflow smoke | PASS; fixture lockfile install, `/tmp/candidate` working directory, UID 65534, denied write to trusted fixture, sanitized report |
| Direct Docker smoke using production read-only/capability options | PASS; same fixture assertions and sanitizer succeeded |
| `git diff --check` in the disposable fixture repository | PASS |

The `act` executable was `nektos/act v0.2.99`; the downloaded Windows x86-64 release ZIP SHA-256 was verified against GitHub's release metadata: `f65de87205f8a45bf73d8fc63819cab65f60195f1e815a4c472e944af723d6a6`. No secrets or production resources were configured in `act`.

The Act smoke used the locally cached `mcr.microsoft.com/playwright:v1.50.0-noble` image tag. The production workflow still pins the separately approved runner digest `sha256:eca62849301a02179d9bbfdf341a7f0814a0ce8aea8404e48178421617e8804e`; the smoke is not a registry-provenance verification of that pinned manifest.

`act` could not start the smoke job with a read-only root because Act writes its own event files under `/var/run/act`. The disposable Act fixture therefore omitted `--read-only`; a separate direct Docker run with the production read-only option passed. The actual production workflow retains `--read-only`.

## Explicitly not established

- No GitHub-hosted control workflow run was performed; the private control repository and App do not exist yet.
- The actual numeric App ID, App display name, installation permissions, and required-check context have not been observed live. The source checks the owner-supplied numeric ID and emits check name `Gate 1`; owner must name the App `CABMS Trusted CI` and verify `CABMS Trusted CI / Gate 1` on a disposable PR before enforcing it.
- No Cloudflare deployment, live webhook, callback, GitHub check creation, branch protection, external egress attack test, or independent trusted-enforcement result was performed.
- Application regression and MYOB worktree checks were not repeated. The approved v3 archive bytes were preserved unchanged.

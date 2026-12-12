# Disposable Act and Docker Verification

**Current R5 source:** `410906f5d9f825524dfbc4543c3ffa7a5e36788b` (the next commit is limited to verification-record updates and the source hash manifest).

## Local tools and fixtures

- `nektos/act`: 0.2.99.
- Docker Engine: 29.7.2, Linux AMD64.
- Local workflow image: `mcr.microsoft.com/playwright:v1.50.0-noble`, digest `sha256:e46352b075b3c97e226ad9ed27d6999dbc6e7f021ba94b30d833136fcee349f1`.
- Production probe image: `mcr.microsoft.com/playwright/python:v1.50.0-noble@sha256:eca62849301a02179d9bbfdf341a7f0814a0ce8aea8404e48178421617e8804e`.
- Node 24.15.0 archive SHA-256: `44836872d9aec49f1e6b52a9a922872db9a2b02d235a616a5681b6a85fec8d89`.
- Approved AQA v3 bundle SHA-256: `edeefa0007401688ff489ad77c361334f25fee3c5b7d6abae78118d177d63d6d`.

The synthetic candidate uses a lockfile and an offline `preinstall` marker. No App secrets, real CABMS candidate, production database, or live GitHub API is used in local Act/Docker runs.

## Verification results

| Check | Result | Evidence |
|---|---|---|
| Controller syntax and unit suite | **PASS** ? 16 passed, 0 failed, 0 skipped | `node --check src/index.mjs`; `node --check controller.test.mjs`; `node --test controller.test.mjs` |
| Source hashes and bundle pin | **PASS** ? 20 manifest entries; v3 archive digest unchanged | `python scripts/verify-source-hashes.py` |
| Registered workflows | **PASS** ? Act parsed controller CI, Gate 1, and hosted probe | `act --list --workflows .github/workflows` |
| Controller CI under Act | **PASS** ? 16 tests under UID 65534; verifier scripts compiled; registered sources matched | Act run on the current workflow/test logic; local simulation, not hosted CI |
| Disposable control workflow smoke under Act | **PASS** ? migration tamper rejected before install; trusted source/policy protected; locked install and evidence sanitization exercised | Previously recorded in this PR; fixture workflow unchanged by the latest path-lock correction |
| Candidate toolchain Docker regression | **PASS** ? offline `npm ci` and Node 24.15.0 ran as UID/GID 65534 with zero capabilities and clean environment on `exec` tmpfs | Direct local Docker test; cached Playwright tag digest above, not the production image digest |
| Actual GitHub-hosted disposable isolation probe | **PASS** on `410906f5d9f825524dfbc4543c3ffa7a5e36788b` | [Run 48886106471](https://github.com/PixelsWorker/CABMS-Trusted-CI/actions/runs/48886106471) |
| GitHub-hosted controller PR CI | **PASS** on `410906f5d9f825524dfbc4543c3ffa7a5e36788b` | [Run 48886106485](https://github.com/PixelsWorker/CABMS-Trusted-CI/actions/runs/48886106485) |
| GitHub-hosted controller push CI | **PASS** on `410906f5d9f825524dfbc4543c3ffa7a5e36788b` | [Run 48886099904](https://github.com/PixelsWorker/CABMS-Trusted-CI/actions/runs/48886099904) |
| Local Act run of the hosted probe | **NOT RUN** to completion | Act stalled pulling the pinned production image; the real hosted probe subsequently passed |

The hosted synthetic probe verified candidate UID/GID 65534, zero effective/bounding capabilities, an explicit clean environment, no readable protected runner process variables, no connection to known Docker/container sockets, no access to `/github/home`, `/github/workflow`, `/__w`, `/__t` or a root-only fixture mount, and `/__e` mounted read-only. It verified that migration tampering is rejected before `npm ci`, valid migrations pass, sanitized text evidence is redacted, and PNG ancillary metadata is removed. No candidate receives App credentials or a GitHub token.

## Diagnosed and corrected hosted failures

Earlier hosted attempts exposed real runner integration problems: missing `DAC_OVERRIDE` for checkout command files; missing `xz`; archive owner restoration; attempts to modify the read-only `/github` parent; execution from an implicitly `noexec` tmpfs; and substring matching that treated `/__w/<workspace>` as a match for `/__w`. Each was corrected in trusted setup, with candidate execution still unprivileged. The latest hosted probe passed these checks. `ACT-VERIFICATION.md` and `ISOLATION-VERIFICATION-ADDENDUM-20261212.md` retain the concise run history.

## Limits

- **NOT RUN:** network-egress restriction/allowlisting. The candidate has no trusted credentials, but can reach network endpoints permitted by the hosted container.
- **NOT RUN:** GitHub App installation, live App callback/check creation, actual numeric App ID/check context verification, Cloudflare deployment, or branch-protection enforcement.
- The hosted probe uses a synthetic candidate and proves the runner boundary assertions in that workflow. It does not by itself authorize promotion of the Gate 1 policy or establish a required protected check.

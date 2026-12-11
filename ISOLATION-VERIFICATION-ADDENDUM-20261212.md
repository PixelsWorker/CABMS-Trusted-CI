# Trusted CI isolation verification addendum — 2026-12-12

**State:** controller CI passes; the hosted probe exposed several runner integration issues and is being corrected with narrowly scoped trusted setup changes; a fresh hosted probe and independent enforcement remain pending.

## Corrections prepared

- The trusted migration checker from the unchanged, hash-verified v3 archive now runs on the exact fetched candidate before `npm ci`. The candidate cannot run lifecycle scripts until the trusted manifest has accepted all 29 migration bytes and the complete inventory.
- The same trusted checker runs again after `npm ci` and before AQA or supplemental test code. The disposable install-script fixture verifies a migration mutation made during `preinstall` is rejected at this second boundary.
- The fetched commit must be clean before verification. Its `.git` directory is made root-owned and read-only during dependency installation. After `npm ci`, the workflow verifies the commit SHA and tracked working-tree diff before rerunning migration verification. The Act fixture proves a tracked-file rewrite from `preinstall` is rejected.
- Candidate commands now use `env -i` with an explicit non-secret allowlist. The workflow temporarily restricts the runner workspace, file-command, home, temporary, tool-cache and known GitHub runner mount paths while the unprivileged candidate runs. It restores recorded modes and owners before the step exits and has an `always()` cleanup fallback.
- A candidate preflight fails closed before dependency scripts if protected runner environment variables, readable runner process environments, known Docker sockets, or readable runner mounts are visible.
- A completed failed Gate 1 check for the same head/base can be retried only by a signed `check_run` `rerequested` event for the expected check name and App ID. Ordinary PR webhook redelivery remains a no-op; duplicate rerequests while an attempt is active do not dispatch twice.
- `.github/workflows/hosted-isolation-probe.yml` is registered in this review branch as a manual disposable workflow using the production container digest. It checks child and readable process environments, Docker/container sockets, and runner-mount read/write access. It has no App secrets or callback.

## Local receipts

- Controller syntax: `node --check src/index.mjs`, `node --check controller.test.mjs` — PASS.
- Controller and workflow guard tests: `node --test controller.test.mjs` — **16 passed, 0 failed, 0 skipped**.
- `act` parsed the control workflow (3 jobs) and the hosted probe (1 job) — PASS.
- Disposable Act workflow: PASS. An initially tampered synthetic migration was rejected before the fixture `preinstall` marker appeared; the valid fixture passed the pre-install check, ran locked `npm ci`, and passed the post-install recheck. A separate disposable install script then changed a migration and the post-install check rejected it. Candidate ran as UID 65534 with no effective/bounding capabilities, clean environment, no Docker socket, no access to the root-only runner-path fixture, and no write access to trusted policy. Sanitized text evidence and a screenshot with stripped PNG metadata remained available.
- The registered controller CI workflow completed under Act after the local correction: source hashes, registered-workflow comparisons, 16 unprivileged controller tests, and Python compilation all passed.
- A separate local Act run of the GitHub-hosted isolation-probe workflow did not advance beyond the pinned Playwright/Python image pull in approximately 90 seconds; it was stopped cleanly. The disposable Act smoke and controller CI run are complete, but they do not replace the actual GitHub-hosted probe.
- YAML parsing and `bash -n` passed for all 5 production control-workflow run blocks and all 3 hosted-probe run blocks in a local Linux Playwright container.
- The local Act smoke used a disposable Docker container and synthetic data. It does **not** establish the visibility of actual GitHub-hosted runner mounts, environment variables, process environments or sockets.

## GitHub-hosted verification plan

The probe has a `pull_request` trigger and will run on the R5 review PR using only a disposable candidate and read-only `GITHUB_TOKEN` permission; no default-branch merge or App credentials are needed for this one hosted isolation test. After the workflow reaches the default branch, owner may also use `workflow_dispatch` for controlled repeats. It will check the actual runner mounts and process environment, verify socket denial, test the migration-before-install barrier and restore temporary mount permissions. Do not enable or require the Gate 1 App check until this run and a disposable App check-identity check pass.

The first R5 GitHub-hosted attempts were made on the pull request. Runs `48877249115` (hosted probe), `48877248817` (controller pull request), and `48877194849` (controller push) all reported `EACCES` writing `/__w/_temp/_runner_file_commands/save_state_*`. The setup containers had dropped `DAC_OVERRIDE`, which GitHub's mounted runner file-command directory requires for root in the container. The sanitizer then also failed because checkout never populated `GITHUB_WORKSPACE`.

The follow-up adds `DAC_OVERRIDE` to trusted setup containers only, keeps candidate child processes at UID/GID 65534 with all capabilities dropped and `env -i`, and makes the controller CI Python cache writable to its unprivileged test user. Controller CI passed on GitHub for both events on the preceding commit: PR run `48879938174` and push run `48879930941`; current commit checks are also passing. Hosted probe run `48881238180` passed checkout and Node archive checksum verification but failed because GNU tar tried to restore the archive's `iojs` owners and exact modes without `CAP_FOWNER`. The setup now uses `tar --no-same-owner --no-same-permissions`; local extraction of the downloaded official Node 24.15.0 gzip archive in the pinned Playwright image returned `v24.15.0`. The archive SHA-256 is `44836872d9aec49f1e6b52a9a922872db9a2b02d235a616a5681b6a85fec8d89`. Reviewing the still-unexecuted probe tail also revealed a missing `python3` here-document command for its PNG fixture; that command is added and guarded by a controller regression assertion. Hosted run `48881759182` then failed while preparing runner mounts: it attempted to modify the read-only `/github` parent and failed restoring the workspace directory metadata. The follow-up limits changes to writable runner mount targets (`/__w`, `/__t`, `/github/home`, `/github/workflow`), verifies `/__e` remains a read-only mount, and adds `CAP_FOWNER` only to trusted root setup so recorded runner directory metadata can be restored. Hosted run `48883075873` then passed mount setup but npm could not execute from `/tmp`. The initial explanation blamed umask and file readability; later local mount inspection identified the actual cause as Docker tmpfs defaulting to `noexec`. The workflow now mounts this disposable candidate scratch space with `exec` while preserving UID/capability/environment isolation. A local Docker check reproduced restrictive `umask 077` extraction and then successfully ran `npm --version` (`11.12.1`) and `node --version` (`v24.15.0`) as UID 65534 with zero capabilities and a clean environment. The candidate still drops all capabilities. The candidate-isolation assertions have not yet passed on GitHub. The repository default branch remains `controller-review/r4`; the R5 pull request can rerun the disposable probe without the App. The App has not been installed, so its actual numeric ID, display name and resulting check context have not been observed.

## Minimum App permissions for owner review

- `Checks: write` on `CABMS` to create and update the independent check.
- `Pull requests: read` on `CABMS` to re-read the candidate PR and base.
- `Contents: write` on `CABMS-Trusted-CI` to dispatch the protected workflow.
- Subscribe to `pull_request` and `check_run` webhook events.

The controller requests a CABMS-scoped token with only Checks write and Pull requests read, and a control-repository-scoped token with only Contents write. GitHub App permissions are granted at the installation level, not independently per selected repository; the App's private key can mint a broader token within those granted permissions. The owner must accept this blast radius or use a separate dispatch App. The workflow's separate `GITHUB_TOKEN` scopes are `contents: read` for trusted-source checkout and `actions: read` for same-run artifact download; candidate child processes receive neither.

The actual minimum endpoint permissions are documented by GitHub: Checks write for check-run creation and updates, Contents write for `repository_dispatch`, and Pull requests read for PR reads ([Checks API](https://docs.github.com/en/rest/checks/runs), [repository dispatch](https://docs.github.com/en/rest/repos/repos), [installation token scoping](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)).

## Remaining blockers

- The GitHub-hosted disposable probe must run and pass. The actual runner mount lock and restoration logic has only been source-reviewed and syntax-checked locally.
- The control repository now exists, but the probe is not on its default branch. A reviewed bootstrap change must place the manual probe workflow on the default branch before GitHub permits the owner to dispatch it; this pass has not modified the default branch.
- The owner must create/install the App and verify the numeric App ID, display name `CABMS Trusted CI`, and required check `CABMS Trusted CI / Gate 1` on a disposable PR.
- Protected default-branch review, independent controller deployment, required-check enforcement and branch protection remain separately authorized owner actions.
- Network-egress isolation was not established by this focused pass.

### Latest hosted correction

Run 48883719873 failed to execute npm from `/tmp`. Local Docker inspection confirmed Docker mounted `/tmp` as `noexec` by default; the official Node archive files had executable permissions. The trusted candidate containers now explicitly mark only the disposable `/tmp` mount `exec`. The candidate still has UID/GID 65534, zero capabilities and a clean environment; it receives no runner socket or credentials. Extraction retains an isolated `umask 022`. A direct Docker test on the cached Playwright v1.50.0 Noble tag ran offline `npm ci` and Node 24.15.0 under outer umask 077, UID/GID 65534 and zero capabilities. The exact production image digest and fresh hosted probe remain unverified.


The latest hosted probe `48885630876` passed checkout, fixture setup, trusted migration rejection/acceptance, and lockfile installation. Candidate execution reached its isolation checks but found `/__w` readable. The mount-lock deduplication was using substring grep: a prior nested `/__w/...` entry falsely matched the parent path. The trusted workflow and hosted probe now use exact equality on the recorded mount-path field; a controller regression asserts exact matching and forbids the substring implementation. A fresh hosted probe is required to verify the parent mount is inaccessible.

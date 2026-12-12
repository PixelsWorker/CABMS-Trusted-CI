# Trusted CI Isolation Verification Addendum ? 2026-12-12

## Current state

**R5 review branch:** `controller-review/r5-isolation`
**Verified implementation commit:** `410906f5d9f825524dfbc4543c3ffa7a5e36788b`
**PR:** [#1](https://github.com/PixelsWorker/CABMS-Trusted-CI/pull/1), targeting `controller-review/r4`
**Controller CI:** PASS (push and pull request)
**GitHub-hosted synthetic isolation probe:** PASS
**Independent App enforcement:** BLOCKED pending owner-controlled App setup and protected settings.

## Hosted probe result

[GitHub-hosted probe run 48886106471](https://github.com/PixelsWorker/CABMS-Trusted-CI/actions/runs/48886106471) passed all steps on the implementation commit. It used the pinned production probe image and a disposable fixture, without App secrets or callbacks. It verified the Node 24.15.0 lockfile install, pre-install migration rejection and post-install integrity, candidate UID/GID 65534, zero candidate capabilities, environment/process isolation, known socket denial, runner mount inaccessibility, read-only runner externals, and sanitized text/PNG evidence.

The probe also caught and drove correction of the `/__w` parent-path lock bug. A nested path had matched its parent because the deduplication used substring matching. Gate 1 and the probe now use exact equality for the recorded path field. The final probe passing at `410906f` is the verification for that correction.

Previous hosted failures are recorded in the history below. The final hosted pass supersedes those failures for the corrected synthetic fixture. It does not establish network-egress isolation or a live App check.

## Trusted policy and migration inventory

- AQA CLI/CI v0.4.0 SHA-256 remains pinned to `b8e535a15e5986ff3da0470147f1f024616c74daabf5344c22d501b40ebef0ce`.
- Eight mandatory AQA checks and supplemental operational suites are retained.
- The v3 bundle SHA-256 remains `edeefa0007401688ff489ad77c361334f25fee3c5b7d6abae78118d177d63d6d`.
- The bundle contains 29 approved migration entries: 0001?0027 and 0030?0031. Reserved 0028 and 0029 are absent.
- Source hash verification reports 20 package entries and confirms the approved bundle digest.
- The verifier tests cover modified, missing and unexpected migration entries independently from the candidate application manifest. Disposable Act/Docker smoke rejects tampering before candidate lifecycle scripts and rejects post-install migration mutation.

## Minimum App permission and owner setup

The proposed GitHub App is `CABMS Trusted CI`, with required check identity `CABMS Trusted CI / Gate 1`.

- On `PixelsWorker/CABMS`: Checks write and Pull requests read.
- On `PixelsWorker/CABMS-Trusted-CI`: Contents write for `repository_dispatch`.
- Webhook events: `pull_request` and `check_run`.
- Workflow `GITHUB_TOKEN` permissions remain separately limited to trusted-source contents read and same-run artifact actions read. The candidate child process receives neither.

One App installed on both repositories has an app-level union of permissions. The owner must accept that permission blast radius or use separate Apps for the CABMS check writer and trusted-repository dispatch. Rockson retains the private key and installation credentials. Owner must create/install the App, record its numeric App ID, and confirm the emitted check name on a disposable PR. No credentials were written to source, ZIP, logs, or artifacts.

## Remaining owner-only and independent-review steps

1. Review this exact controller PR and approve the hosted isolation evidence.
2. Create/install the GitHub App under owner control, or decide on separate Apps; keep private-key credentials owner-held.
3. Confirm the actual App ID and exact check context `CABMS Trusted CI / Gate 1` on a disposable PR.
4. Review and merge the archive-only bootstrap PR through the approved process so the workflow is present on the trusted default branch.
5. Deploy the controller only after source review and separate deployment approval; keep secrets in owner-controlled Cloudflare/GitHub secret stores.
6. Refresh CABMS PR #37 to the `dev` base, then verify AQA deterministic CI and the independent App check on the final candidate.
7. Configure required-check and administrator enforcement only after the actual check identity has been observed and exact branch protection is approved.
8. Reply to the three remaining CABMS PR #37 trusted-CI review comments only after independent enforcement and migration transition are verified.

**No default branch, branch protection, production deployment, App installation, or CABMS PR was modified or merged by this implementation pass.**

## Earlier hosted failure history

- `48877249115`, `48877248817`, `48877194849`: setup lacked `DAC_OVERRIDE`; checkout could not write runner command files.
- `48879938110`: no `xz` in pinned image; switched to Node gzip archive and pinned digest.
- `48881238180`: tar tried restoring archive ownership; added `--no-same-owner --no-same-permissions`.
- `48881759182`: mount setup targeted read-only `/github` and restoration failed; narrowed to writable mounts and added trusted-setup `CAP_FOWNER`.
- `48883075873` and `48883719873`: npm could not execute from `/tmp`; Docker tmpfs defaulted to `noexec`. Explicit `exec` is confined to disposable candidate scratch mounts; candidate UID/capability/environment controls remain.
- `48885630876`: candidate found `/__w` readable due prefix-based lock deduplication; exact path-field matching corrected this.
- `48886106471`: final hosted synthetic isolation probe passed.

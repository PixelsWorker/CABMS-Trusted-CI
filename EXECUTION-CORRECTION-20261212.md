# Gate 1 execution correction — 2026-12-12

## Change

The candidate checkout is owned by UID 65534 while its `.git` metadata remains root-owned and read-only. Git's default dubious-ownership check rejected reads in both execution contexts. Gate 1 now grants Git trust only for `/tmp/candidate`: candidate child processes receive one `safe.directory` entry through a clean environment, and root-side post-install integrity checks use a per-command `-c safe.directory=/tmp/candidate` option. The registered workflow remains byte-identical to `control-workflow.yml`.

The hosted disposable isolation probe and local Act fixture now exercise `rev-parse` and `diff` as UID 65534 and as root against that ownership layout. No wildcard safe-directory setting or metadata permission change is used.

## Verification

- GitHub-hosted controller CI on correction head `7e71c8ba120aef243590147aae5cb9ee0da8eec2`: **PASS**, workflow run `48925441833`.
- GitHub-hosted hosted isolation probe on correction head `7e71c8ba120aef243590147aae5cb9ee0da8eec2`: **PASS**, workflow run `48925441782`. The new split-ownership `rev-parse` and `diff` assertions passed for UID 65534 and root.
- Focused local Act rerun after this correction: **BLOCKED** because this workstation has no Docker connection; `act` opened its default-image prompt and exited before starting the job.
- Independent Gate 1 application execution: **BLOCKED** until owner-controlled App installation, controller deployment, check identity confirmation, and branch protection are completed.

## Trust boundary

Candidate Git metadata remains root-owned and read-only; candidate execution remains UID/GID 65534 with no capabilities, an environment allowlist, no runner credentials, and no accessible Docker socket. This correction permits Git reads for the single disposable checkout path only.

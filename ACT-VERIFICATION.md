# Disposable `act` workflow verification

**Scope:** focused controller workflow smoke only. No App secrets, production resources, CABMS application suite, or live GitHub endpoint were used.

## Tool and fixture

- `nektos/act` version: `0.2.99`.
- Downloaded release asset: `act_Windows_x86_64.zip`.
- SHA-256: `f65de87205f8a45bf73d8fc63819cab65f60195f1e815a4c472e944af723d6a6`; matched the digest in the GitHub release API metadata.
- Docker Engine: `29.7.2`.
- Smoke container: local `mcr.microsoft.com/playwright:v1.50.0-noble` tag, registry digest `sha256:e46352b075b3c97e226ad9ed27d6999dbc6e7f021ba94b30d833136fcee349f1`.
- Candidate fixture is synthetic with a minimal `package.json` and committed `package-lock.json`; `npm ci` ran offline.
- The smoke verifies `/tmp/candidate` as working directory, UID/GID 65534, zero effective/bounding Linux capabilities, no `GITHUB_TOKEN` or Actions runtime token in candidate environment, no Docker socket mounted, inability to modify a root-owned trusted policy fixture, text-secret redaction, and PNG screenshot retention with ancillary metadata removed.

## Results

1. `act -W control-workflow.yml --list` parsed the actual control workflow and listed `trusted-inputs`, `isolated-candidate`, and `trusted-report`.
2. `act` ran the disposable `control-workflow-smoke.yml` fixture with all three fixture steps passing. It completed lockfile install, identity/capability checks, trusted-policy write denial, and text/PNG sanitization. The smoke used `--bind` and a temporary local Git repository because Act requires a Git workspace for mounted fixture files.
3. A separate direct Docker smoke used the production container flags, including `--read-only`, bounded `/tmp`, capability drop, and no-new-privileges. Lockfile installation, unprivileged candidate assertions, trusted-file write denial, and evidence sanitizer all passed.

The Act execution used `-W .github/workflows/control-workflow-smoke.yml workflow_dispatch -P ubuntu-24.04=mcr.microsoft.com/playwright:v1.50.0-noble --container-architecture linux/amd64 --bind --container-daemon-socket - --container-options-policy allow` from the temporary fixture repository. The fixture was local and isolated; only the already-cached container image was used. Act's host Docker daemon remained available to the Act process, but its socket was explicitly not mounted into the job container.

Act itself fails before a job step when its fixture container has a read-only root because Act writes event data under `/var/run/act`. The disposable Act workflow omits only `--read-only`; the separate Docker smoke exercises that production option. `control-workflow.yml` retains `--read-only`.

The local smoke image tag is not a substitute for verifying the production runner manifest. The actual workflow remains pinned to the previously reviewed digest in `RUNNER-IMAGE-PROVENANCE.md`. No production GitHub-hosted workflow execution is claimed.

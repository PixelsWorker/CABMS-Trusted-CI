# Disposable `act` workflow verification

**Scope:** focused controller workflow smoke only. No App secrets, production resources, CABMS application suite, or live GitHub endpoint were used.

## Tool and fixture

- `nektos/act` version: `0.2.99`.
- Downloaded release asset: `act_Windows_x86_64.zip`.
- SHA-256: `f65de87205f8a45bf73d8fc63819cab65f60195f1e815a4c472e944af723d6a6`; matched the digest in the GitHub release API metadata.
- Docker Engine: `29.7.2`.
- Smoke container: local `mcr.microsoft.com/playwright:v1.50.0-noble` tag, registry digest `sha256:e46352b075b3c97e226ad9ed27d6999dbc6e7f021ba94b30d833136fcee349f1`.
- Candidate fixture is synthetic with a minimal `package.json` and committed `package-lock.json`; `npm ci` ran offline.
- The smoke verifies `/tmp/candidate` as working directory, UID/GID 65534, zero effective/bounding Linux capabilities, a clean environment, no Docker socket connection, no access to a root-only runner-path fixture, pre-install and post-install migration verification, inability to modify trusted policy, text-secret redaction, and PNG screenshot retention with ancillary metadata removed.

## Results

1. `act --list` parsed the registered controller CI, Gate 1, disposable smoke, and hosted probe workflows. Controller CI is a separate controller-quality workflow. Registered Gate 1 and hosted probe files are tested byte-for-byte against their review sources.
2. `act` ran the disposable `control-workflow-smoke.yml` fixture with all three fixture steps passing. It completed the locked offline install, rejected a tampered migration before the preinstall marker, passed a valid migration after install, rejected a migration mutation made by a separate install script, confirmed the Git checkout is read-only, rejected tracked-source mutation by an install script, checked candidate identity/capabilities and runner isolation, denied trusted-policy writes, and sanitized text/PNG evidence. The smoke used `--bind` and a temporary local Git repository because Act requires a Git workspace for mounted fixture files.
3. A separate direct Docker smoke used the production container flags, including `--read-only`, bounded `/tmp`, capability drop, and no-new-privileges. Lockfile installation, unprivileged candidate assertions, trusted-file write denial, and evidence sanitizer all passed.
4. `act -W .github/workflows/controller-ci.yml pull_request ...` completed after the corrected job setup: workflow-source comparisons passed, all 16 controller tests passed under UID 65534, and the Python compile step passed. This is a local action-runner simulation, not a GitHub-hosted result.

The Act execution used `-W .github/workflows/control-workflow-smoke.yml workflow_dispatch -P ubuntu-24.04=mcr.microsoft.com/playwright:v1.50.0-noble --container-architecture linux/amd64 --bind --container-daemon-socket - --container-options-policy allow` from the temporary fixture repository. The fixture was local and isolated; only the already-cached container image was used. Act's host Docker daemon remained available to the Act process, but its socket was explicitly not mounted into the job container.

Act itself fails before a job step when its fixture container has a read-only root because Act writes event data under `/var/run/act`. The disposable Act workflow omits only `--read-only`; the separate Docker smoke exercises that production option. `control-workflow.yml` retains `--read-only`.

The local smoke image tag is not a substitute for verifying the production runner manifest. The actual workflow remains pinned to the previously reviewed digest in `RUNNER-IMAGE-PROVENANCE.md`.

## GitHub-hosted probe status

R5 GitHub-hosted attempts `48877249115` (isolation probe), `48877248817` (controller PR run), and `48877194849` (controller push run) initially failed before their substantive steps. `actions/checkout` could not write a runner command file under `/__w/_temp/_runner_file_commands` because the setup container had dropped `DAC_OVERRIDE`. The hosted probe's `always()` sanitizer also could not find the workspace because checkout had failed. These runs provide no candidate-isolation evidence.

After adding `DAC_OVERRIDE` only to the trusted root setup containers, both controller workflow runs passed (`48879938174` pull request and `48879930941` push). The hosted probe passed checkout but then failed extracting Node because the pinned base image has no `xz` executable (`48879938110`). Its candidate assertions still did not run. The follow-up changes the Node 24.15.0 archive format to gzip and pins its official SHA-256; the downloaded archive was independently hash-checked locally. Candidate commands remain in `setpriv` processes with UID/GID 65534, no capabilities, and a clean environment. A fresh GitHub-hosted probe is still required to establish runner isolation.

The next hosted attempt (`48881238180`) passed checkout and archive verification but failed because tar tried to restore the archive's `iojs` ownership and modes without `CAP_FOWNER`. The trusted setup now extracts with `--no-same-owner --no-same-permissions`, keeping the candidate's exact Node binary digest while avoiding another capability. Local extraction from the verified archive in the pinned Linux image returned `v24.15.0`. During review of the probe's unexecuted tail, a missing `python3` here-document command before the PNG fixture was also identified and corrected; a controller regression assertion requires that command block.

The following hosted run (`48881759182`) reached runner-mount preparation and failed on the read-only `/github` parent and restoration of the workspace directory. The follow-up touches only writable runner mount targets (`/__w`, `/__t`, `/github/home`, `/github/workflow`), verifies `/__e` is kernel-mounted read-only, and grants `CAP_FOWNER` to the trusted setup root only so it can restore the runner directory metadata. Candidate subprocesses still clear the bounding/effective capabilities. Actual candidate isolation remains unverified pending the next hosted probe.

Hosted run `48883075873` passed mount preparation but `npm ci` could not execute `/tmp/node-toolchain/.../bin/npm` as UID 65534 because the base umask left the root-owned extracted toolchain unreadable to that user. The setup now applies `chmod -R a+rX` to the trusted Node directory before candidate execution; it remains root-owned and non-writable by the candidate.

A local Docker check repeated extraction with `umask 077`, applied the same permission correction, and ran `npm --version` (`11.12.1`) and `node --version` (`v24.15.0`) as UID 65534 with zero capabilities and a clean environment. The next GitHub-hosted probe must confirm the full fixture behavior.

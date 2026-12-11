# Trusted Gate 1 runner image provenance

The workflow pins the Linux AMD64 platform manifest for Microsoft's official Playwright Python image:

```text
mcr.microsoft.com/playwright/python:v1.50.0-noble@sha256:eca62849301a02179d9bbfdf341a7f0814a0ce8aea8404e48178421617e8804e
```

Registry inspection with `docker buildx imagetools inspect` on 2026-12-11 returned:

- Multi-platform index: `sha256:706130e55f22d2c81e272e0bf987be194bbbca232ab554b440f3116e74b00b60`
- Linux AMD64 manifest (pinned in workflow): `sha256:eca62849301a02179d9bbfdf341a7f0814a0ce8aea8404e48178421617e8804e`
- Linux ARM64 manifest: `sha256:8b4b57a9dfbfcb79a4c69c2bf1b0a9c27c722a44d390363d6ff98446be6e65e5`

Microsoft publishes this image for Playwright browser testing. Its documentation says the image includes Playwright browsers and browser system dependencies; the Python Playwright package must be installed separately. The control workflow does that with `playwright==1.50.0`, matching the image browser release. The image is used directly; no custom image was built or published.

The workflow also downloads Node.js `v24.15.0` from `nodejs.org` and verifies the official SHASUMS256 entry before extraction:

```text
node-v24.15.0-linux-x64.tar.xz
SHA-256 472655581fb851559730c48763e0c9d3bc25975c59d518003fc0849d3e4ba0f6
```

Other trusted inputs are pinned and verified before handoff:

- v3 trusted QA archive SHA-256: `edeefa0007401688ff489ad77c361334f25fee3c5b7d6abae78118d177d63d6d`
- AQA v0.4.0 archive SHA-256: `b8e535a15e5986ff3da0470147f1f024616c74daabf5344c22d501b40ebef0ce`
- Python version: 3.12, asserted at runtime.

This is artifact provenance, not a Microsoft build attestation. The digest pins the exact registry manifest bytes. Manager review must decide whether this upstream image provenance and the described container controls satisfy the CABMS threat model. No controller deployment or repository setting change is authorized here.


## Controller CI and local fixture image

The controller-only quality workflow uses the Microsoft Playwright Node image, which includes Node v22.13.1 and Python 3.12.3 as observed locally on 2026-12-12. It is pinned to the Linux AMD64 registry manifest:

```text
mcr.microsoft.com/playwright:v1.50.0-noble@sha256:e46352b075b3c97e226ad9ed27d6999dbc6e7f021ba94b30d833136fcee349f1
```

`docker buildx imagetools inspect` on 2026-12-12 returned that multi-platform index digest, with Linux AMD64 manifest `sha256:d94ffb32aa7f6041e1e1660c5aeede782c17fe065038938efb5b5d7527862a5c` and Linux ARM64 manifest `sha256:416810b51b701172aaeba539be5b2f0830747a9e9bf9b182f595d87a814bf440`. This image supports controller CI and local Act fixtures; it is separate from the Python runner image used for CABMS Gate 1.

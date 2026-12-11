#!/usr/bin/env bash
set -euo pipefail
mkdir -p /tmp/candidate /tmp/trusted /tmp/aqa /tmp/browser /tmp/sanitized /tmp/npm-cache
cp -R /fixture/. /tmp/candidate/
printf '{"policy":"unchanged"}\n' > /tmp/trusted/policy.json
chmod 444 /tmp/trusted/policy.json
chmod 555 /tmp/trusted
chown -R 65534:65534 /tmp/candidate /tmp/aqa /tmp/browser /tmp/npm-cache
chown root:root /tmp/sanitized
chmod 700 /tmp/sanitized
cd /tmp/candidate
run_candidate() { setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp/candidate-home npm_config_cache=/tmp/npm-cache "$@"; }
run_candidate npm ci --offline --ignore-scripts --no-audit --no-fund
run_candidate node -e 'const fs=require("node:fs");if(process.getuid()!==65534)process.exit(2);const s=fs.readFileSync("/proc/self/status","utf8");if(!/^CapEff:\s+0+$/m.test(s)||!/^CapBnd:\s+0+$/m.test(s))process.exit(3);fs.writeFileSync("/tmp/aqa/report.json",JSON.stringify({token:"disposable-secret",cwd:process.cwd()}))'
if run_candidate sh -c 'echo BAD >> /tmp/trusted/policy.json'; then exit 21; fi
pkill -KILL -u 65534 || true
python3 /sanitize-evidence.py /tmp/aqa /tmp/browser /tmp/sanitized
grep -q '\[REDACTED\]' /tmp/sanitized/report.json
! grep -q disposable-secret /tmp/sanitized/report.json
test "$(cat /tmp/trusted/policy.json)" = '{"policy":"unchanged"}'
echo 'read-only Docker isolation smoke PASS'

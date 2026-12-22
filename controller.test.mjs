import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { GateState, route } from "./src/index.mjs";
import { createHash, createHmac, generateKeyPairSync } from "node:crypto";

test("trusted workflow verifies migration bytes before candidate install scripts and isolates runner inputs", () => {
  const workflow = readFileSync(fileURLToPath(new URL("./control-workflow.yml", import.meta.url)), "utf8").replace(/\r\n/g, "\n");
  const registeredWorkflow = readFileSync(fileURLToPath(new URL("./.github/workflows/gate1.yml", import.meta.url)), "utf8").replace(/\r\n/g, "\n");
  assert.equal(registeredWorkflow, workflow, "registered GitHub workflow must match the reviewed source");
  const bundlePath = ".ci/trusted-qa/cabms-trusted-ci-gate1-v8.tar.gz";
  const bundle = readFileSync(fileURLToPath(new URL(bundlePath, import.meta.url)));
  const bundleDigest = createHash("sha256").update(bundle).digest("hex");
  assert.ok(workflow.includes(`BUNDLE=${bundlePath}`));
  assert.ok(workflow.includes(`BUNDLE_SHA256=${bundleDigest}`), "workflow must pin the exact v8 bundle bytes");
  for (const [path, expected] of [
    [".ci/trusted-qa/cabms-trusted-ci-gate1-v3.tar.gz", "a4bb67c9000c6306e65d6d073e66933fdd3b379de452244e95379d36eb16493b"],
    [".ci/trusted-qa/cabms-trusted-ci-gate1-v4.tar.gz", "15211f11a187bccb8fa3f2a436b8eddfdcd6ceb1f21a46acda5c257c5dd4aaa7"],
    [".ci/trusted-qa/cabms-trusted-ci-gate1-v5.tar.gz", "a5654024cb258cb022e78ceb60af103b75f59dcc3e2a6405d377a2adc20953cf"],
  ]) {
    const bytes = readFileSync(fileURLToPath(new URL(path, import.meta.url)));
    assert.equal(createHash("sha256").update(bytes).digest("hex"), expected, `${path} must remain immutable`);
  }
  const extractedPolicy = spawnSync("tar", ["-xOzf", bundlePath, "policy.linux-ci.json"], {
    cwd: fileURLToPath(new URL(".", import.meta.url)),
    encoding: "utf8",
  });
  assert.equal(extractedPolicy.status, 0, extractedPolicy.stderr);
  const policy = JSON.parse(extractedPolicy.stdout);
  const requiredChecks = policy.checks.filter((check) => check.required !== false).map((check) => check.name);
  assert.deepEqual(requiredChecks, [
    "migration-byte-integrity",
    "whitespace-validation",
    "typecheck",
    "standard-regression",
    "production-build",
    "worker-d1-r2-chrome",
    "local-permission-boundaries",
    "production-dependency-advisories",
  ]);
  const whitespaceCheck = policy.checks.find((check) => check.name === "whitespace-validation");
  assert.deepEqual(whitespaceCheck.argv, [
    "git", "-c", "safe.directory=/tmp/candidate", "diff", "--check", "{base}...HEAD",
  ]);
  assert.deepEqual(whitespaceCheck.env_passthrough || [], []);
  assert.deepEqual(whitespaceCheck.env || {}, {});
  const sanitizerInit = workflow.indexOf("name: Initialize root-owned sanitizer output");
  const artifactDownload = workflow.indexOf("name: Download verified inputs from this workflow run");
  assert.ok(sanitizerInit >= 0 && sanitizerInit < artifactDownload, "sanitizer output must exist before preparation can fail");
  assert.match(workflow, /install -d -o root -g root -m 700 "\$path"/);
  assert.match(workflow, /stat -c '%u:%g:%a' "\$path"[\s\S]*0:0:700/);
  assert.doesNotMatch(workflow, /mkdir -p \/tmp\/cabms-sanitized/);
  assert.match(workflow, /name: Stop candidate processes and sanitize failure evidence\n        if: always\(\)/);
  assert.match(workflow, /policy=\/tmp\/cabms-trusted\/inputs\/policy\.linux-ci\.json/);
  assert.match(workflow, /merge-base "\$BASE_SHA" "\$HEAD_SHA"/);
  assert.match(workflow, /sanitize-evidence\.py[\s\S]*"\$policy" "\$MERGE_BASE"/);
  const firstMigrationCheck = workflow.indexOf("cabms_verify_migrations.py");
  const install = workflow.indexOf("run_candidate npm ci");
  assert.match(workflow, /--cap-drop ALL --cap-add DAC_OVERRIDE/);
  assert.match(workflow, /--cap-add FOWNER/);
  assert.match(workflow, /--tmpfs \/tmp:rw,exec,nosuid,nodev,size=4g/);
  const postInstallMigrationCheck = workflow.lastIndexOf("cabms_verify_migrations.py");
  assert.ok(firstMigrationCheck < install, "migration bytes must be checked before install scripts");
  assert.ok(postInstallMigrationCheck > install, "install scripts must not alter migrations before AQA");
  assert.match(workflow, /NODE_ARCHIVE=node-v24\.15\.0-linux-x64\.tar\.gz/);
  assert.match(workflow, /44836872d9aec49f1e6b52a9a922872db9a2b02d235a616a5681b6a85fec8d89/);
  assert.match(workflow, /\(umask 022; tar --no-same-owner --no-same-permissions -xzf "\/tmp\/\$NODE_ARCHIVE"/);
  assert.match(workflow, /chmod -R a\+rX \/tmp\/node-toolchain/);
  assert.ok(workflow.indexOf("chmod -R a-w /tmp/candidate/.git") < install, "candidate install scripts must not mutate the immutable Git checkout");
  assert.ok(workflow.indexOf('git -c safe.directory=/tmp/candidate -C /tmp/candidate diff --exit-code "$HEAD_SHA" --') > install, "tracked candidate source must remain the reviewed commit after npm ci");
  assert.match(workflow, /GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe\.directory GIT_CONFIG_VALUE_0=\/tmp\/candidate/);
  assert.match(workflow, /chown root:65534 \/tmp\/candidate[\s\S]*chmod 3770 \/tmp\/candidate/);
  assert.doesNotMatch(workflow, /safe\.directory=\*/);
  assert.match(workflow, /env -i HOME=\/tmp\/candidate-home CI=true/);
  assert.match(workflow, /lock_runner_path "\$GITHUB_WORKSPACE"/);
  assert.match(workflow, /awk -F '\\t' -v path="\$resolved" '\$3 == path \{ found=1 \} END \{ exit found \? 0 : 1 \}'/);
  assert.doesNotMatch(workflow, /grep -Fq .*mount_locks/);
  assert.match(workflow, /\/var\/run\/docker\.sock/);
  assert.match(workflow, /sha256sum -c -/);
  const hostedProbe = readFileSync(fileURLToPath(new URL("./act-verification/hosted-isolation-probe.yml", import.meta.url)), "utf8").replace(/\r\n/g, "\n");
  const registeredProbe = readFileSync(fileURLToPath(new URL("./.github/workflows/hosted-isolation-probe.yml", import.meta.url)), "utf8").replace(/\r\n/g, "\n");
  assert.equal(registeredProbe, hostedProbe, "registered disposable probe must match its reviewed source");
  assert.match(hostedProbe, /readable_processes/);
  assert.match(hostedProbe, /run\/containerd\/containerd\.sock/);
  assert.match(hostedProbe, /writable_runner_mounts/);
  assert.match(hostedProbe, /awk -F '\\t' -v path="\$resolved" '\$3 == path \{ found=1 \} END \{ exit found \? 0 : 1 \}'/);
  assert.doesNotMatch(hostedProbe, /grep -Fq .*mount_locks/);
  assert.match(hostedProbe, /--cap-drop ALL --cap-add DAC_OVERRIDE/);
  assert.match(hostedProbe, /--cap-add FOWNER/);
  assert.match(hostedProbe, /--tmpfs \/tmp:rw,exec,nosuid,nodev,size=512m/);
  assert.match(hostedProbe, /findmnt -n -o OPTIONS --target \/__e/);
  assert.doesNotMatch(hostedProbe, /for path in \/github \/github\/workspace/);
  assert.match(hostedProbe, /NODE_ARCHIVE=node-v24\.15\.0-linux-x64\.tar\.gz/);
  assert.match(hostedProbe, /44836872d9aec49f1e6b52a9a922872db9a2b02d235a616a5681b6a85fec8d89/);
  assert.match(hostedProbe, /\(umask 022; tar --no-same-owner --no-same-permissions -xzf "\/tmp\/\$NODE_ARCHIVE"/);
  assert.match(hostedProbe, /chmod -R a\+rX \/tmp\/node-toolchain/);
  assert.match(hostedProbe, /GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe\.directory GIT_CONFIG_VALUE_0=\/tmp\/candidate/);
  assert.match(hostedProbe, /chmod -R a-w \/tmp\/candidate\/\.git/);
  assert.match(hostedProbe, /chown root:65534 \/tmp\/candidate[\s\S]*chmod 3770 \/tmp\/candidate/);
  assert.match(hostedProbe, /os\.rename\(os\.path\.join\(repo, "\.git"\), os\.path\.join\(repo, "\.git-candidate-moved"\)\)/);
  assert.match(hostedProbe, /run_candidate python3 - <<'PY'[\s\S]*import struct, zlib[\s\S]*\/tmp\/browser\/failure\.png/);
  const controllerCi = readFileSync(fileURLToPath(new URL("./.github/workflows/controller-ci.yml", import.meta.url)), "utf8").replace(/\r\n/g, "\n");
  assert.match(controllerCi, /--cap-drop ALL[\s\S]*--cap-add DAC_OVERRIDE/);
  assert.match(controllerCi, /chown -R 65534:65534 \/tmp\/controller-home \/tmp\/controller-pycache/);
  assert.match(controllerCi, /setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all[\s\S]*--reuid=65534 --regid=65534 --clear-groups/);
  assert.match(controllerCi, /run_untrusted node --test controller\.test\.mjs/);
  assert.match(controllerCi, /env -i HOME=\/tmp\/controller-home CI=true/);
  assert.match(controllerCi, /name: Compile trusted sanitization and hash verifier scripts\n        shell: bash/);
  for (const suite of [
    "tests/workerd/f06_concurrency.test.ts",
    "tests/workerd/c1_exact_0014.test.ts",
    "tests/workerd/windows_local_enrollment.test.ts",
    "tests/workerd/wave1_2_client_journey.test.ts",
  ]) assert.ok(workflow.includes(suite), `missing supplemental suite ${suite}`);
});

test("failed-check sanitizer rejects unsafe evidence and bounds sanitized diagnostics", () => {
  const python = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
  const result = spawnSync(
    python,
    [fileURLToPath(new URL("./src/sanitize-evidence.test.py", import.meta.url))],
    { encoding: "utf8", timeout: 120000 },
  );
  assert.equal(result.error, undefined, result.error ? result.error.message : "");
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
});

test("webhook rejects an invalid signature before any GitHub call", async () => {
  const body = JSON.stringify({ action: "synchronize", repository: { full_name: "PixelsWorker/CABMS" } });
  const request = new Request("https://controller.invalid/github/webhook", {
    method: "POST",
    headers: { "x-github-event": "pull_request", "x-hub-signature-256": `sha256=${"0".repeat(64)}` },
    body,
  });
  const response = await route(request, { WEBHOOK_SECRET: "test-only" });
  assert.equal(response.status, 401);
});

test("signed non-pull_request actions are acknowledged without dispatch", async () => {
  const body = JSON.stringify({ action: "closed", repository: { full_name: "PixelsWorker/CABMS" } });
  const signature = createHmac("sha256", "test-only").update(body).digest("hex");
  const request = new Request("https://controller.invalid/github/webhook", {
    method: "POST",
    headers: { "x-github-event": "pull_request", "x-hub-signature-256": `sha256=${signature}` },
    body,
  });
  const response = await route(request, { WEBHOOK_SECRET: "test-only" });
  assert.equal(response.status, 202);
  assert.deepEqual(await response.json(), { accepted: false, reason: "event outside trusted scope" });
});

test("completion callback without owner-held secret is rejected", async () => {
  const request = new Request("https://controller.invalid/v1/complete", { method: "POST", body: "{}" });
  const response = await route(request, { COMPLETION_SECRET: "test-only" });
  assert.equal(response.status, 401);
});

function fakeDurableObjectStorage() {
  const values = new Map();
  let tail = Promise.resolve();
  let alarmAt = null;
  const read = async (key) => values.get(key);
  const write = async (key, value) => values.set(key, structuredClone(value));
  return {
    get: read,
    put: write,
    setAlarm: async (time) => { alarmAt = time; },
    delete: async (key) => values.delete(key),
    getAlarm: async () => alarmAt,
    transaction: async (callback) => {
      const previous = tail;
      let release;
      tail = new Promise((resolve) => { release = resolve; });
      await previous;
      try {
        return await callback({ get: read, put: write });
      } finally {
        release();
      }
    },
  };
}

async function stateCall(state, path, body) {
  return state.fetch(new Request(`https://state.invalid${path}`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
  }));
}

test("parallel duplicate webhook reservations create only one gate record", async () => {
  const state = new GateState({ storage: fakeDurableObjectStorage() });
  const args = { repository: "PixelsWorker/CABMS", number: 37, headSha: "a".repeat(40), attemptId: "attempt-one" };
  const responses = await Promise.all([
    stateCall(state, "/reserve", args),
    stateCall(state, "/reserve", { ...args, attemptId: "attempt-two" }),
  ]);
  const results = await Promise.all(responses.map((response) => response.json()));
  assert.equal(results.filter((result) => result.created).length, 1);
  assert.equal(results.filter((result) => !result.created).length, 1);
});

test("gate-state reservations schedule bounded metadata cleanup", async () => {
  const state = new GateState({ storage: fakeDurableObjectStorage() });
  const now = Date.now();
  const args = { repository: "PixelsWorker/CABMS", number: 37, headSha: "a".repeat(40), attemptId: "attempt-one" };
  assert.equal((await (await stateCall(state, "/reserve", args)).json()).created, true);
  const alarm = await state.ctx.storage.getAlarm();
  assert.ok(alarm >= now + 30 * 24 * 60 * 60 * 1000 - 10);
});

test("gate completion retries are idempotent and cannot change the claimed conclusion", async () => {
  const state = new GateState({ storage: fakeDurableObjectStorage() });
  const args = { repository: "PixelsWorker/CABMS", number: 37, headSha: "b".repeat(40), attemptId: "attempt-one" };
  assert.equal((await stateCall(state, "/reserve", args)).status, 200);
  assert.equal((await stateCall(state, "/attach", { attemptId: args.attemptId, checkRunId: 123 })).status, 200);
  assert.equal((await stateCall(state, "/mark-dispatched", { attemptId: args.attemptId })).status, 200);
  assert.equal((await stateCall(state, "/claim-completion", { attemptId: args.attemptId, conclusion: "success" })).status, 200);
  assert.equal((await stateCall(state, "/claim-completion", { attemptId: args.attemptId, conclusion: "success" })).status, 200);
  assert.equal((await stateCall(state, "/claim-completion", { attemptId: args.attemptId, conclusion: "failure" })).status, 409);
  assert.equal((await stateCall(state, "/mark-completed", { attemptId: args.attemptId, conclusion: "success" })).status, 200);
});

function controllerHarness({ currentPullRequest, dispatchFailures = 0, ambiguousDispatchFailures = 0, checkAppId = 12345 }) {
  const { privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const stores = new Map();
  const calls = [];
  let createdCheckRuns = 0;
  let patchedCheck;
  let remainingDispatchFailures = dispatchFailures;
  let remainingAmbiguousFailures = ambiguousDispatchFailures;
  const checkRuns = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(input);
    const method = init.method ?? "GET";
    calls.push({ path: url.pathname, method, redirect: init.redirect, body: init.body ? JSON.parse(init.body) : undefined });
    if (/^\/app\/installations\/111\/access_tokens$/.test(url.pathname) && method === "POST") {
      return Response.json({ token: "install-scoped" });
    }
    if (url.pathname === "/repos/PixelsWorker/CABMS/pulls/104" && method === "GET") {
      return Response.json(currentPullRequest);
    }
    if (url.pathname === "/repos/PixelsWorker/CABMS/commits/" + "d".repeat(40) + "/check-runs" && method === "GET") {
      return Response.json({ check_runs: structuredClone(checkRuns) });
    }
    if (url.pathname === "/repos/PixelsWorker/CABMS/check-runs" && method === "POST") {
      createdCheckRuns++;
      const check = { id: 9876 + createdCheckRuns - 1, name: JSON.parse(init.body).name,
        external_id: JSON.parse(init.body).external_id, status: "in_progress", app: { id: checkAppId } };
      checkRuns.push(check);
      return Response.json(check, { status: 201 });
    }
    if (url.pathname === "/repos/PixelsWorker/CABMS-Trusted-CI/dispatches" && method === "POST") {
      if (remainingDispatchFailures > 0) { remainingDispatchFailures--; return Response.json({ message: "fixture failure" }, { status: 422 }); }
      if (remainingAmbiguousFailures > 0) { remainingAmbiguousFailures--; throw new Error("fixture network loss after dispatch"); }
      return new Response(null, { status: 204 });
    }
    if (/^\/repos\/PixelsWorker\/CABMS\/check-runs\//.test(url.pathname) && method === "PATCH") {
      patchedCheck = JSON.parse(init.body);
      const id = Number(url.pathname.split("/").at(-1));
      const existing = checkRuns.find((run) => run.id === id);
      if (existing && patchedCheck.status) existing.status = patchedCheck.status;
      if (existing && patchedCheck.conclusion) existing.conclusion = patchedCheck.conclusion;
      return Response.json({ id, status: patchedCheck.status });
    }
    throw new Error(`Unexpected mock GitHub request: ${method} ${url.pathname}`);
  };
  const env = {
    APP_ID: "12345",
    APP_PRIVATE_KEY: privateKey,
    APP_INSTALLATION_ID: "111",
    CONTROL_REPO: "PixelsWorker/CABMS-Trusted-CI",
    WEBHOOK_SECRET: "webhook-test-secret",
    COMPLETION_SECRET: "completion-test-secret",
    GATE_STATE: {
      idFromName: (name) => name,
      get: (id) => ({
        fetch: (input, init) => {
          if (!stores.has(id)) stores.set(id, fakeDurableObjectStorage());
          return new GateState({ storage: stores.get(id) }).fetch(new Request(input, init));
        },
      }),
    },
  };
  const eventBody = JSON.stringify({
    action: "opened",
    installation: { id: 111 },
    repository: { full_name: "PixelsWorker/CABMS" },
    pull_request: { number: 104, head: { sha: "d".repeat(40) } },
  });
  const signedRequest = () => {
    const signature = createHmac("sha256", env.WEBHOOK_SECRET).update(eventBody).digest("hex");
    return new Request("https://controller.invalid/github/webhook", {
      method: "POST",
      headers: { "x-github-event": "pull_request", "x-hub-signature-256": `sha256=${signature}` },
      body: eventBody,
    });
  };
  const signedCheckRunRerequest = (overrides = {}) => {
    const check = checkRuns.at(-1);
    const body = JSON.stringify({
      action: "rerequested",
      installation: { id: 111 },
      repository: { full_name: "PixelsWorker/CABMS" },
      check_run: {
        name: check.name,
        external_id: check.external_id,
        head_sha: "d".repeat(40),
        status: "completed",
        conclusion: "failure",
        app: { id: 12345 },
        ...overrides,
      },
    });
    const signature = createHmac("sha256", env.WEBHOOK_SECRET).update(body).digest("hex");
    return new Request("https://controller.invalid/github/webhook", {
      method: "POST",
      headers: { "x-github-event": "check_run", "x-hub-signature-256": `sha256=${signature}` },
      body,
    });
  };
  return {
    env, calls, signedRequest, signedCheckRunRerequest, originalFetch, currentPullRequest,
    get createdCheckRuns() { return createdCheckRuns; },
    get patchedCheck() { return patchedCheck; },
    get checkRuns() { return checkRuns; },
  };
}

test("controller dispatches a future dev PR and deduplicates webhook redelivery", async () => {
  const harness = controllerHarness({ currentPullRequest: {
    number: 104,
    state: "open",
    head: { sha: "d".repeat(40) },
    base: { ref: "dev", sha: "e".repeat(40) },
  } });
  try {
    const first = await route(harness.signedRequest(), harness.env);
    const duplicate = await route(harness.signedRequest(), harness.env);
    assert.equal(first.status, 202);
    assert.equal(duplicate.status, 202);
    assert.ok(harness.calls.length > 0);
    assert.ok(harness.calls.every((call) => call.redirect === "manual"));
    assert.deepEqual(await duplicate.json(), { accepted: true, duplicate: true });
    assert.equal(harness.createdCheckRuns, 1);
    assert.equal(harness.calls.filter((call) => call.path.endsWith("/dispatches")).length, 1);
    const create = harness.calls.find((call) => call.path.endsWith("/check-runs") && call.method === "POST");
    assert.equal(create.body.name, "Gate 1");
    assert.equal(create.body.head_sha, "d".repeat(40));
    assert.equal(create.body.external_id, `cabms-gate1:104:${"d".repeat(40)}`);
    const tokenRequests = harness.calls.filter((call) => call.path.endsWith("/access_tokens"));
    assert.deepEqual(tokenRequests.map((call) => call.body), [
      { repository_names: ["CABMS"], permissions: { checks: "write", pull_requests: "read" } },
      { repository_names: ["CABMS-Trusted-CI"], permissions: { contents: "write" } },
      { repository_names: ["CABMS"], permissions: { checks: "write", pull_requests: "read" } },
    ]);
  } finally {
    globalThis.fetch = harness.originalFetch;
  }
});

test("controller fails a result if the target PR base advanced during the run", async () => {
  const pullRequest = {
    number: 104,
    state: "open",
    head: { sha: "d".repeat(40) },
    base: { ref: "dev", sha: "e".repeat(40) },
  };
  const harness = controllerHarness({ currentPullRequest: pullRequest });
  try {
    const started = await route(harness.signedRequest(), harness.env);
    assert.equal(started.status, 202);
    const dispatch = harness.calls.find((call) => call.path.endsWith("/dispatches"));
    const completion = new Request("https://controller.invalid/v1/complete", {
      method: "POST",
      headers: { authorization: "Bearer completion-test-secret", "content-type": "application/json" },
      body: JSON.stringify({
        pr_number: 104,
        head_sha: "d".repeat(40),
        attempt_id: dispatch.body.client_payload.attempt_id,
        conclusion: "success",
      }),
    });
    pullRequest.base.sha = "f".repeat(40);
    const result = await route(completion, harness.env);
    assert.equal(result.status, 204);
    assert.equal(harness.patchedCheck.conclusion, "failure");
  } finally {
    globalThis.fetch = harness.originalFetch;
  }
});

test("controller completes a current PR check from the protected workflow result", async () => {
  const pullRequest = {
    number: 104,
    state: "open",
    head: { sha: "d".repeat(40) },
    base: { ref: "dev", sha: "e".repeat(40) },
  };
  const harness = controllerHarness({ currentPullRequest: pullRequest });
  try {
    assert.equal((await route(harness.signedRequest(), harness.env)).status, 202);
    const dispatch = harness.calls.find((call) => call.path.endsWith("/dispatches"));
    const completion = new Request("https://controller.invalid/v1/complete", {
      method: "POST",
      headers: { authorization: "Bearer completion-test-secret", "content-type": "application/json" },
      body: JSON.stringify({
        pr_number: 104,
        head_sha: "d".repeat(40),
        attempt_id: dispatch.body.client_payload.attempt_id,
        conclusion: "success",
      }),
    });
    const result = await route(completion, harness.env);
    assert.equal(result.status, 204);
    assert.equal(harness.patchedCheck.conclusion, "success");
  } finally {
    globalThis.fetch = harness.originalFetch;
  }
});

test("a completed failed Gate 1 can be safely re-requested for the same head and base", async () => {
  const pullRequest = {
    number: 104,
    state: "open",
    head: { sha: "d".repeat(40) },
    base: { ref: "dev", sha: "e".repeat(40) },
  };
  const harness = controllerHarness({ currentPullRequest: pullRequest });
  try {
    assert.equal((await route(harness.signedRequest(), harness.env)).status, 202);
    const firstDispatch = harness.calls.find((call) => call.path.endsWith("/dispatches")).body.client_payload;
    const failedCompletion = new Request("https://controller.invalid/v1/complete", {
      method: "POST",
      headers: { authorization: "Bearer completion-test-secret", "content-type": "application/json" },
      body: JSON.stringify({
        pr_number: 104,
        head_sha: "d".repeat(40),
        attempt_id: firstDispatch.attempt_id,
        conclusion: "failure",
      }),
    });
    assert.equal((await route(failedCompletion, harness.env)).status, 204);

    // A duplicate pull_request delivery does not silently restart a completed check.
    const duplicate = await route(harness.signedRequest(), harness.env);
    assert.deepEqual(await duplicate.json(), { accepted: true, duplicate: true });
    assert.equal(harness.calls.filter((call) => call.path.endsWith("/dispatches")).length, 1);

    // Only GitHub's signed rerequest for this App-owned failed Gate 1 creates a new attempt.
    assert.equal((await route(harness.signedCheckRunRerequest(), harness.env)).status, 202);
    const dispatches = harness.calls.filter((call) => call.path.endsWith("/dispatches"));
    assert.equal(dispatches.length, 2);
    assert.notEqual(dispatches[1].body.client_payload.attempt_id, firstDispatch.attempt_id);
    assert.equal(dispatches[1].body.client_payload.head_sha, "d".repeat(40));
    assert.equal(dispatches[1].body.client_payload.base_sha, "e".repeat(40));

    // A duplicate rerequest while the new attempt is active remains idempotent.
    const secondCheckRerequest = await route(harness.signedCheckRunRerequest(), harness.env);
    assert.deepEqual(await secondCheckRerequest.json(), { accepted: true, duplicate: true });
    assert.equal(harness.calls.filter((call) => call.path.endsWith("/dispatches")).length, 2);
  } finally { globalThis.fetch = harness.originalFetch; }
});

test("completed-check retries reject a different GitHub App identity", async () => {
  const harness = controllerHarness({
    currentPullRequest: { number: 104, state: "open", head: { sha: "d".repeat(40) }, base: { ref: "dev", sha: "e".repeat(40) } },
  });
  try {
    assert.equal((await route(harness.signedRequest(), harness.env)).status, 202);
    const dispatch = harness.calls.find((call) => call.path.endsWith("/dispatches")).body.client_payload;
    assert.equal((await route(new Request("https://controller.invalid/v1/complete", {
      method: "POST",
      headers: { authorization: "Bearer completion-test-secret", "content-type": "application/json" },
      body: JSON.stringify({ pr_number: 104, head_sha: "d".repeat(40), attempt_id: dispatch.attempt_id, conclusion: "failure" }),
    }), harness.env)).status, 204);
    assert.equal((await route(harness.signedCheckRunRerequest({ app: { id: 99999 } }), harness.env)).status, 400);
    assert.equal(harness.calls.filter((call) => call.path.endsWith("/dispatches")).length, 1);
  } finally { globalThis.fetch = harness.originalFetch; }
});

test("definite dispatch rejection is retryable without weakening check ownership", async () => {
  const harness = controllerHarness({
    currentPullRequest: { number: 104, state: "open", head: { sha: "d".repeat(40) }, base: { ref: "dev", sha: "e".repeat(40) } },
    dispatchFailures: 1,
  });
  try {
    assert.equal((await route(harness.signedRequest(), harness.env)).status, 502);
    assert.equal(harness.checkRuns[0].status, "completed");
    assert.equal((await route(harness.signedRequest(), harness.env)).status, 202);
    assert.equal(harness.createdCheckRuns, 2);
    assert.equal(harness.calls.filter((call) => call.path.endsWith("/dispatches")).length, 2);
    assert.ok(harness.checkRuns.every((check) => check.app.id === 12345));
  } finally { globalThis.fetch = harness.originalFetch; }
});

test("ambiguous dispatch outcome is held for reconciliation instead of resent", async () => {
  const harness = controllerHarness({
    currentPullRequest: { number: 104, state: "open", head: { sha: "d".repeat(40) }, base: { ref: "dev", sha: "e".repeat(40) } },
    ambiguousDispatchFailures: 1,
  });
  try {
    const failed = await route(harness.signedRequest(), harness.env);
    assert.equal(failed.status, 502);
    const { attempt_id: attemptId } = await failed.json();
    const repeat = await route(harness.signedRequest(), harness.env);
    assert.equal(repeat.status, 202);
    assert.equal((await repeat.json()).retry, false);
    assert.equal(harness.calls.filter((call) => call.path.endsWith("/dispatches")).length, 1);
    const reconciled = await route(new Request("https://controller.invalid/v1/reconcile-dispatch", {
      method: "POST",
      headers: { authorization: "Bearer completion-test-secret", "content-type": "application/json" },
      body: JSON.stringify({ pr_number: 104, head_sha: "d".repeat(40), attempt_id: attemptId, outcome: "confirmed_not_started" }),
    }), harness.env);
    assert.equal(reconciled.status, 200);
    assert.equal((await route(harness.signedRequest(), harness.env)).status, 202);
    assert.equal(harness.calls.filter((call) => call.path.endsWith("/dispatches")).length, 2);
  } finally { globalThis.fetch = harness.originalFetch; }
});

test("a refreshed base SHA starts a new attempt for the same head", async () => {
  const pullRequest = { number: 104, state: "open", head: { sha: "d".repeat(40) }, base: { ref: "dev", sha: "e".repeat(40) } };
  const harness = controllerHarness({ currentPullRequest: pullRequest });
  try {
    assert.equal((await route(harness.signedRequest(), harness.env)).status, 202);
    const first = harness.calls.find((call) => call.path.endsWith("/dispatches")).body.client_payload;
    pullRequest.base.sha = "f".repeat(40);
    assert.equal((await route(harness.signedRequest(), harness.env)).status, 202);
    const dispatches = harness.calls.filter((call) => call.path.endsWith("/dispatches"));
    assert.equal(dispatches.length, 2);
    assert.notEqual(dispatches[1].body.client_payload.attempt_id, first.attempt_id);
    assert.equal(dispatches[1].body.client_payload.base_sha, "f".repeat(40));
    assert.equal(harness.createdCheckRuns, 1);
  } finally { globalThis.fetch = harness.originalFetch; }
});

test("controller rejects a check created by the wrong GitHub App", async () => {
  const harness = controllerHarness({
    currentPullRequest: { number: 104, state: "open", head: { sha: "d".repeat(40) }, base: { ref: "dev", sha: "e".repeat(40) } },
    checkAppId: 99999,
  });
  try {
    const result = await route(harness.signedRequest(), harness.env);
    assert.equal(result.status, 502);
    assert.equal(harness.calls.filter((call) => call.path.endsWith("/dispatches")).length, 0);
  } finally { globalThis.fetch = harness.originalFetch; }
});

import test from "node:test";
import assert from "node:assert/strict";
import { GateState, route } from "./src/index.mjs";
import { createHmac, generateKeyPairSync } from "node:crypto";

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
    calls.push({ path: url.pathname, method, body: init.body ? JSON.parse(init.body) : undefined });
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
  return {
    env, calls, signedRequest, originalFetch, currentPullRequest,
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

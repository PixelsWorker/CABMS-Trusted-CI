const API = "https://api.github.com";
const TARGET_REPO = "PixelsWorker/CABMS";
const CONTROL_REPO = "PixelsWorker/CABMS-Trusted-CI";
const TARGET_BASE = "dev";
const CHECK_NAME = "Gate 1";
const EXPECTED_CHECK_IDENTITY = "CABMS Trusted CI / Gate 1";
const MAX_WEBHOOK_BYTES = 64 * 1024;
const MAX_CALLBACK_BYTES = 8 * 1024;
const ALLOWED_ACTIONS = new Set(["opened", "edited", "reopened", "synchronize", "ready_for_review"]);

const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
});

function b64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function decodeBase64(value) {
  const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function derLength(length) {
  if (length < 0x80) return Uint8Array.of(length);
  const bytes = [];
  for (let n = length; n; n >>>= 8) bytes.unshift(n & 0xff);
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

function der(tag, value) {
  const length = derLength(value.length);
  const output = new Uint8Array(1 + length.length + value.length);
  output[0] = tag;
  output.set(length, 1);
  output.set(value, 1 + length.length);
  return output;
}

function concat(...parts) {
  const output = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) { output.set(part, offset); offset += part.length; }
  return output;
}

function pkcs8FromPem(pem) {
  const match = /^-----BEGIN (RSA PRIVATE KEY|PRIVATE KEY)-----([\s\S]+?)-----END \1-----\s*$/.exec(pem.trim());
  if (!match) throw new Error("GitHub App private key must be PEM encoded");
  const key = decodeBase64(match[2].replace(/\s/g, ""));
  if (match[1] === "PRIVATE KEY") return key;
  const algorithm = Uint8Array.of(0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00);
  const privateKey = der(0x04, key);
  return der(0x30, concat(Uint8Array.of(0x02, 0x01, 0x00), algorithm, privateKey));
}

async function appJwt(env, nowSeconds = Math.floor(Date.now() / 1000)) {
  const header = b64url(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const payload = b64url(new TextEncoder().encode(JSON.stringify({
    iat: nowSeconds - 30,
    exp: nowSeconds + 8 * 60,
    iss: env.APP_ID,
  })));
  const input = `${header}.${payload}`;
  const key = await crypto.subtle.importKey("pkcs8", pkcs8FromPem(env.APP_PRIVATE_KEY), {
    name: "RSASSA-PKCS1-v1_5", hash: "SHA-256",
  }, false, ["sign"]);
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(input));
  return `${input}.${b64url(new Uint8Array(signature))}`;
}

async function github(env, path, { token, method = "GET", body } = {}) {
  const headers = new Headers({
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
    "user-agent": "cabms-trusted-ci-controller",
  });
  if (token) headers.set("authorization", `Bearer ${token}`);
  if (body !== undefined) headers.set("content-type", "application/json");
  const response = await fetch(`${API}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    // Workerd rejects redirect: "error" unless a compatibility flag is enabled.
    // Manual mode keeps redirects unfollowed; the !response.ok check below fails closed.
    redirect: "manual",
  });
  const text = await response.text();
  if (!response.ok) {
    const error = new Error(`GitHub API ${method} ${path} returned ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return text ? JSON.parse(text) : null;
}

async function installationToken(env, installationId, repositories, permissions) {
  const jwt = await appJwt(env);
  const result = await github(env, `/app/installations/${encodeURIComponent(installationId)}/access_tokens`, {
    token: jwt,
    method: "POST",
    body: { repository_names: repositories, permissions },
  });
  if (typeof result?.token !== "string") throw new Error("GitHub did not return an installation token");
  return result.token;
}

function secureEqual(left, right) {
  const encoder = new TextEncoder();
  const a = encoder.encode(left);
  const b = encoder.encode(right);
  let difference = a.length ^ b.length;
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index++) difference |= (a[index] ?? 0) ^ (b[index] ?? 0);
  return difference === 0;
}

export async function verifyWebhook(request, secret, rawBody) {
  const provided = request.headers.get("x-hub-signature-256") ?? "";
  if (!/^sha256=[0-9a-f]{64}$/.test(provided)) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, rawBody));
  const expected = `sha256=${[...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("")}`;
  return secureEqual(provided, expected);
}

async function readBounded(request, limit) {
  const declared = Number(request.headers.get("content-length") ?? 0);
  if (declared > limit) throw new Error("request too large");
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) {
        await reader.cancel();
        throw new Error("request too large");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return concat(...chunks);
}

function stateFor(env, pr, headSha) {
  const name = `gate1:${pr}:${headSha}`;
  return env.GATE_STATE.get(env.GATE_STATE.idFromName(name));
}

function checkExternalId(pr, headSha) { return `cabms-gate1:${pr}:${headSha}`; }

async function findOrCreateCheck(env, token, pr, headSha) {
  const externalId = checkExternalId(pr, headSha);
  const listing = await github(env,
    `/repos/${TARGET_REPO}/commits/${headSha}/check-runs?filter=all&per_page=100`, { token });
  const owned = (listing.check_runs ?? []).filter((run) =>
    run.name === CHECK_NAME && run.external_id === externalId && String(run.app?.id) === String(env.APP_ID));
  const inProgress = owned.filter((run) => run.status === "in_progress");
  if (inProgress.length > 1) throw new Error("multiple matching trusted checks are in progress");
  if (inProgress.length === 1) return inProgress[0];
  const created = await github(env, `/repos/${TARGET_REPO}/check-runs`, {
    token, method: "POST",
    body: {
      name: CHECK_NAME, head_sha: headSha, external_id: externalId,
      status: "in_progress", started_at: new Date().toISOString(),
      output: { title: "Trusted Gate 1 running", summary: `The independently controlled ${EXPECTED_CHECK_IDENTITY} policy is evaluating this exact pull request commit.` },
    },
  });
  if (created.name !== CHECK_NAME || String(created.app?.id) !== String(env.APP_ID)) {
    throw new Error("GitHub created a check with an unexpected name or App identity");
  }
  return created;
}

async function stateRequest(stub, path, body) {
  const response = await stub.fetch(`https://state.invalid${path}`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`gate state ${path} failed`);
  return response.json();
}

async function processPullRequestEvent(event, env, { retryCompletedFailure = false } = {}) {
  if (event?.repository?.full_name !== TARGET_REPO || event?.action && !ALLOWED_ACTIONS.has(event.action)) {
    return json({ accepted: false, reason: "event outside trusted scope" }, 202);
  }
  const pr = event?.pull_request;
  const number = pr?.number;
  const headSha = pr?.head?.sha;
  const installationId = event?.installation?.id;
  if (!Number.isSafeInteger(number) || !/^[0-9a-f]{40}$/.test(headSha ?? "") || !installationId ||
      String(installationId) !== String(env.APP_INSTALLATION_ID)) {
    return json({ error: "invalid pull request event" }, 400);
  }

  const targetToken = await installationToken(env, String(installationId), ["CABMS"], {
    checks: "write", pull_requests: "read",
  });
  const current = await github(env, `/repos/${TARGET_REPO}/pulls/${number}`, { token: targetToken });
  if (current.state !== "open" || current.head?.sha !== headSha || current.base?.ref !== TARGET_BASE) {
    return json({ accepted: false, reason: "pull request changed or base is unsupported" }, 202);
  }
  const attemptId = crypto.randomUUID();
  const state = stateFor(env, number, headSha);
  const reservation = await stateRequest(state, "/reserve", {
    repository: TARGET_REPO, number, headSha, baseSha: current.base.sha, attemptId, retryCompletedFailure,
  });
  if (!reservation.created) {
    if (reservation.phase === "dispatch_uncertain") {
      return json({ accepted: true, retry: false, reason: "dispatch outcome requires trusted reconciliation" }, 202);
    }
    return json({ accepted: true, duplicate: true }, 202);
  }

  let dispatchAccepted = false;
  try {
    const check = reservation.checkRunId
      ? await github(env, `/repos/${TARGET_REPO}/check-runs/${reservation.checkRunId}`, {
          token: targetToken, method: "PATCH",
          body: { status: "in_progress", output: { title: "Trusted Gate 1 running", summary: "The trusted check is being safely retried for this candidate and base." } },
        })
      : await findOrCreateCheck(env, targetToken, number, headSha);
    await stateRequest(state, "/attach", { attemptId, checkRunId: check.id });
    const controlToken = await installationToken(env, String(installationId), ["CABMS-Trusted-CI"], { contents: "write" });
    try {
      await github(env, `/repos/${CONTROL_REPO}/dispatches`, {
        token: controlToken,
        method: "POST",
        body: {
        event_type: "cabms_trusted_gate1",
        client_payload: {
          repository: TARGET_REPO,
          pr_number: number,
          head_sha: headSha,
          base_sha: current.base.sha,
          attempt_id: attemptId,
        },
        },
      });
      dispatchAccepted = true;
    } catch (dispatchError) {
      await stateRequest(state, "/mark-dispatch-failed", {
        attemptId, uncertain: !Number.isInteger(dispatchError.status) || dispatchError.status >= 500,
      });
      throw dispatchError;
    }
    await stateRequest(state, "/mark-dispatched", { attemptId });
    return json({ accepted: true }, 202);
  } catch (error) {
    // Fail closed. The reporter never receives or returns an App token.
    let snapshot = await stateRequest(state, "/get", { attemptId }).catch(() => null);
    if (snapshot && ["reserved", "pending"].includes(snapshot.phase)) {
      await stateRequest(state, "/mark-dispatch-failed", { attemptId, uncertain: dispatchAccepted }).catch(() => {});
      snapshot = await stateRequest(state, "/get", { attemptId }).catch(() => snapshot);
    }
    if (snapshot?.checkRunId) {
      const failureToken = await installationToken(env, String(installationId), ["CABMS"], { checks: "write" }).catch(() => null);
      if (failureToken) await github(env, `/repos/${TARGET_REPO}/check-runs/${snapshot.checkRunId}`, {
        token: failureToken, method: "PATCH",
        body: { status: "completed", conclusion: "failure", completed_at: new Date().toISOString(), output: { title: "Trusted Gate 1 could not start", summary: "The independent controller failed closed before candidate evaluation." } },
      }).catch(() => {});
    }
    return json({ error: "trusted gate dispatch failed", attempt_id: attemptId, phase: snapshot?.phase ?? "unknown" }, 502);
  }
}

async function handlePullRequest(request, env) {
  const bytes = await readBounded(request, MAX_WEBHOOK_BYTES).catch(() => null);
  if (!bytes) return json({ error: "invalid request" }, 413);
  const signatureOk = await verifyWebhook(request, env.WEBHOOK_SECRET, bytes).catch(() => false);
  if (!signatureOk) return json({ error: "invalid signature" }, 401);
  let event;
  try { event = JSON.parse(new TextDecoder().decode(bytes)); } catch { return json({ error: "invalid JSON" }, 400); }
  return processPullRequestEvent(event, env);
}

async function handleCheckRunRerequest(request, env) {
  const bytes = await readBounded(request, MAX_WEBHOOK_BYTES).catch(() => null);
  if (!bytes) return json({ error: "invalid request" }, 413);
  const signatureOk = await verifyWebhook(request, env.WEBHOOK_SECRET, bytes).catch(() => false);
  if (!signatureOk) return json({ error: "invalid signature" }, 401);
  let event;
  try { event = JSON.parse(new TextDecoder().decode(bytes)); } catch { return json({ error: "invalid JSON" }, 400); }
  if (event?.repository?.full_name !== TARGET_REPO || event?.action !== "rerequested") {
    return json({ accepted: false, reason: "event outside retry scope" }, 202);
  }
  if (String(event?.installation?.id) !== String(env.APP_INSTALLATION_ID)) {
    return json({ error: "unexpected GitHub App installation" }, 400);
  }
  const check = event?.check_run;
  const match = /^cabms-gate1:([1-9][0-9]*):([0-9a-f]{40})$/.exec(check?.external_id ?? "");
  if (check?.name !== CHECK_NAME || String(check?.app?.id) !== String(env.APP_ID) ||
      check?.status !== "completed" || check?.conclusion !== "failure" ||
      !match || Number(match[1]) < 1 || check?.head_sha !== match[2]) {
    return json({ error: "check is not an eligible failed Gate 1 run" }, 400);
  }
  return processPullRequestEvent({
    action: "reopened",
    installation: event.installation,
    repository: event.repository,
    pull_request: { number: Number(match[1]), head: { sha: match[2] } },
  }, env, { retryCompletedFailure: true });
}

async function handleDispatchReconciliation(request, env) {
  const authorization = request.headers.get("authorization") ?? "";
  if (!authorization.startsWith("Bearer ") || !secureEqual(authorization.slice(7), env.COMPLETION_SECRET)) {
    return json({ error: "unauthorized" }, 401);
  }
  const bytes = await readBounded(request, MAX_CALLBACK_BYTES).catch(() => null);
  if (!bytes) return json({ error: "invalid request" }, 413);
  let result;
  try { result = JSON.parse(new TextDecoder().decode(bytes)); } catch { return json({ error: "invalid JSON" }, 400); }
  const { pr_number: number, head_sha: headSha, attempt_id: attemptId, outcome } = result ?? {};
  if (!Number.isSafeInteger(number) || !/^[0-9a-f]{40}$/.test(headSha ?? "") ||
      !/^[0-9a-f-]{36}$/.test(attemptId ?? "") || outcome !== "confirmed_not_started") {
    return json({ error: "invalid dispatch reconciliation" }, 400);
  }
  const state = stateFor(env, number, headSha);
  await stateRequest(state, "/reconcile-dispatch", { attemptId, outcome });
  return json({ reconciled: true, retry: "redeliver the signed pull_request webhook after confirming no control run exists" });
}

async function handleCompletion(request, env) {
  const authorization = request.headers.get("authorization") ?? "";
  if (!authorization.startsWith("Bearer ") || !secureEqual(authorization.slice(7), env.COMPLETION_SECRET)) {
    return json({ error: "unauthorized" }, 401);
  }
  const bytes = await readBounded(request, MAX_CALLBACK_BYTES).catch(() => null);
  if (!bytes) return json({ error: "invalid request" }, 413);
  let result;
  try { result = JSON.parse(new TextDecoder().decode(bytes)); } catch { return json({ error: "invalid JSON" }, 400); }
  const { pr_number: number, head_sha: headSha, attempt_id: attemptId, conclusion } = result ?? {};
  if (!Number.isSafeInteger(number) || !/^[0-9a-f]{40}$/.test(headSha ?? "") || !/^[0-9a-f-]{36}$/.test(attemptId ?? "") || !["success", "failure", "cancelled"].includes(conclusion)) {
    return json({ error: "invalid completion" }, 400);
  }
  const state = stateFor(env, number, headSha);
  const snapshot = await stateRequest(state, "/get", { attemptId });
  if (!snapshot?.checkRunId || !["dispatched", "finalizing"].includes(snapshot.phase)) {
    return json({ error: "unknown or already completed gate" }, 409);
  }
  const appToken = await installationToken(env, env.APP_INSTALLATION_ID, ["CABMS"], {
    checks: "write", pull_requests: "read",
  });
  const current = await github(env, `/repos/${TARGET_REPO}/pulls/${number}`, { token: appToken });
  const finalConclusion = current.state === "open" && current.head?.sha === headSha &&
    current.base?.ref === TARGET_BASE && current.base?.sha === snapshot.baseSha ? conclusion : "failure";
  const title = finalConclusion === "success" ? "Trusted Gate 1 passed" : "Trusted Gate 1 failed";
  await stateRequest(state, "/claim-completion", { attemptId, conclusion: finalConclusion });
  await github(env, `/repos/${TARGET_REPO}/check-runs/${snapshot.checkRunId}`, {
    token: appToken,
    method: "PATCH",
    body: {
      status: "completed", conclusion: finalConclusion, completed_at: new Date().toISOString(),
      output: { title, summary: "Conclusion supplied by the protected control workflow after the isolated Gate 1 job completed. Candidate code did not receive controller credentials." },
    },
  });
  await stateRequest(state, "/mark-completed", { attemptId, conclusion: finalConclusion });
  return new Response(null, { status: 204 });
}

export async function route(request, env) {
  const url = new URL(request.url);
  if (request.method === "POST" && url.pathname === "/github/webhook") {
    const eventName = request.headers.get("x-github-event");
    if (eventName === "pull_request") return handlePullRequest(request, env);
    if (eventName === "check_run") return handleCheckRunRerequest(request, env);
    return json({ accepted: false }, 202);
  }
  if (request.method === "POST" && url.pathname === "/v1/complete") return handleCompletion(request, env);
  if (request.method === "POST" && url.pathname === "/v1/reconcile-dispatch") return handleDispatchReconciliation(request, env);
  return json({ error: "not found" }, 404);
}

export class GateState {
  constructor(ctx) { this.ctx = ctx; }

  async fetch(request) {
    const body = await request.json();
    const key = "gate";
    if (request.url.endsWith("/reserve")) {
      const result = await this.ctx.storage.transaction(async (txn) => {
        const existing = await txn.get(key);
        const sameHead = existing?.headSha === body.headSha;
        const sameBase = sameHead && existing?.baseSha === body.baseSha;
        const retryable = existing && (existing.phase === "dispatch_failed" ||
          (body.retryCompletedFailure === true && sameBase && existing.phase === "completed" && existing.conclusion === "failure") ||
          (sameBase && ["reserved", "pending"].includes(existing.phase) && Date.now() - existing.createdAt > 5 * 60 * 1000));
        if (sameBase && !retryable) return { created: false, phase: existing.phase };
        const value = {
          ...body, createdAt: Date.now(), phase: "reserved", checkRunId: null, conclusion: null,
        };
        await txn.put(key, value);
        return { created: true, baseChanged: Boolean(sameHead && !sameBase) };
      });
      if (result.created) await this.ctx.storage.setAlarm(Date.now() + 30 * 24 * 60 * 60 * 1000);
      return json(result);
    }
    if (request.url.endsWith("/get")) {
      const current = await this.ctx.storage.get(key);
      if (!current || current.attemptId !== body.attemptId) return json({ error: "not found" }, 404);
      return json(current);
    }
    const result = await this.ctx.storage.transaction(async (txn) => {
      const current = await txn.get(key);
      if (!current || current.attemptId !== body.attemptId) return { error: "not found", status: 404 };
      if (request.url.endsWith("/attach")) {
        if (current.phase !== "reserved" || !Number.isSafeInteger(body.checkRunId)) return { error: "invalid transition", status: 409 };
        current.checkRunId = body.checkRunId;
        current.phase = "pending";
      } else if (request.url.endsWith("/mark-dispatched")) {
        if (current.phase !== "pending") return { error: "invalid transition", status: 409 };
        current.phase = "dispatched";
      } else if (request.url.endsWith("/mark-dispatch-failed")) {
        if (!["reserved", "pending"].includes(current.phase)) return { error: "invalid transition", status: 409 };
        current.phase = body.uncertain ? "dispatch_uncertain" : "dispatch_failed";
      } else if (request.url.endsWith("/reconcile-dispatch")) {
        if (current.phase !== "dispatch_uncertain" || body.outcome !== "confirmed_not_started") {
          return { error: "invalid transition", status: 409 };
        }
        current.phase = "dispatch_failed";
        current.reconciledAt = Date.now();
      } else if (request.url.endsWith("/claim-completion")) {
        if (current.phase === "finalizing" && current.conclusion === body.conclusion) return current;
        if (current.phase !== "dispatched") return { error: "invalid transition", status: 409 };
        current.phase = "finalizing";
        current.conclusion = body.conclusion;
      } else if (request.url.endsWith("/mark-completed")) {
        if (current.phase !== "finalizing" || current.conclusion !== body.conclusion) return { error: "invalid transition", status: 409 };
        current.phase = "completed";
      } else {
        return { error: "not found", status: 404 };
      }
      await txn.put(key, current);
      return current;
    });
    return json(result, result.status ?? 200);
  }

  async alarm() {
    const current = await this.ctx.storage.get("gate");
    if (!current) return;
    const expiresAt = current.createdAt + 30 * 24 * 60 * 60 * 1000;
    if (Date.now() >= expiresAt) {
      await this.ctx.storage.delete("gate");
    } else {
      await this.ctx.storage.setAlarm(expiresAt);
    }
  }
}

export default { fetch: route };

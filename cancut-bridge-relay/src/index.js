// CanCut Muse Bridge — production relay mailbox (Cloudflare Worker).
//
// One SQLite-backed Durable Object holds all relay state so pairing,
// queueing, long-poll wakeups, stop/revoke, and cleanup are strongly
// consistent. The relay is only a mailbox: it never edits, never stores
// media, and keeps command/result payloads only until their TTL.
//
// Security posture (honest): without end-to-end encryption the relay
// operator can see command arguments and timeline summaries that pass
// through. Tokens and pairing codes are stored only as SHA-256 hashes;
// the audit log contains no tokens, codes, or payloads.

export const PROTOCOL_VERSION = 1;

export const TOOL_PERMISSIONS = {
  get_session: "read",
  get_media: "read",
  get_timeline: "read",
  list_catalog: "read",
  apply_commands: "edit",
  apply_edit: "edit",
  undo: "edit",
  redo: "edit",
  undo_session: "edit",
  delete_clips: "delete",
  preview_frame: "preview",
  contact_sheet: "preview",
  request_export: "export",
};
const ALL_PERMISSIONS = new Set(["read", "edit", "delete", "preview", "transcript", "export"]);
const RESULT_STATUSES = new Set(["ok", "error", "conflict", "rejected"]);

export const LIMITS = {
  pairingTtlMs: 120_000,          // CanCut client waits up to 150 s
  sessionTtlMs: 30 * 60_000,
  commandTtlMs: 120_000,
  commandTtlMinMs: 5_000,
  commandTtlMaxMs: 300_000,
  resultTtlMs: 10 * 60_000,       // payload purge after this
  maxPollTimeoutSecs: 25,         // matches CanCut POLL_TIMEOUT_SECS
  maxBodyBytes: 256 * 1024,       // commands / pairing / session
  maxResultBytes: 1024 * 1024,    // results (timeline summaries)
  maxQueuePerSession: 50,
  maxCommandsPerSession: 500,
  maxAuditEventsPerSession: 500,
  maxActivePairings: 20,
  maxActiveSessions: 20,
  // Rate limits per IP (fixed windows).
  pairingCreatePerHour: 20,
  sessionExchangePer10Min: 15,    // pairing-code guessing guard
  requestsPerMinute: 600,         // generous: long-poll + helper polling
};

const enc = new TextEncoder();

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomToken(bytes) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  let bin = "";
  for (const b of buf) bin += String.fromCharCode(b);
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// Deterministic JSON for idempotency payload hashing.
function stableStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(",")}}`;
}

function jsonResponse(status, payload) {
  if (payload === null) return new Response(null, { status });
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

/**
 * Core relay logic, storage-agnostic for local tests.
 * storage: async get(key), put(key, value), delete(key), list({prefix}) -> Map
 * now: () => ms epoch. scheduleAlarm: optional (msEpoch) => void.
 */
export function createRelay({ storage, now = () => Date.now(), scheduleAlarm = null, limits = {} }) {
  const L = { ...LIMITS, ...limits };
  const waiters = new Map(); // sessionId -> Set<resolve>
  let lockChain = Promise.resolve();

  function withLock(fn) {
    const run = lockChain.then(fn, fn);
    lockChain = run.then(() => {}, () => {});
    return run;
  }

  function wake(sessionId) {
    const set = waiters.get(sessionId);
    if (!set) return;
    waiters.delete(sessionId);
    for (const resolve of set) resolve();
  }

  async function audit(sessionId, event, requestId = null, tool = null) {
    const key = `audit:${sessionId ?? "global"}`;
    const events = (await storage.get(key)) ?? [];
    events.push({ ts: now() / 1000, event, session_id: sessionId, request_id: requestId, tool });
    while (events.length > L.maxAuditEventsPerSession) events.shift();
    await storage.put(key, events);
  }

  // Fixed-window rate limit. Returns true if allowed.
  async function rateAllow(bucket, ip, limit, windowMs) {
    const windowStart = Math.floor(now() / windowMs) * windowMs;
    const key = `rate:${bucket}:${ip}:${windowStart}`;
    const count = ((await storage.get(key)) ?? 0) + 1;
    await storage.put(key, count);
    return count <= limit;
  }

  async function maybeScheduleAlarm() {
    if (!scheduleAlarm) return;
    let earliest = null;
    for (const [, v] of await storage.list({ prefix: "pairing:" })) {
      if (!v.used) earliest = Math.min(earliest ?? Infinity, v.expires_at);
    }
    for (const [, v] of await storage.list({ prefix: "session:" })) {
      earliest = Math.min(earliest ?? Infinity, v.expires_at);
      for (const cmd of Object.values(v.commands)) {
        if (cmd.result_expires_at) earliest = Math.min(earliest ?? Infinity, cmd.result_expires_at);
      }
    }
    if (earliest !== null && Number.isFinite(earliest)) scheduleAlarm(Math.max(earliest, now() + 1000));
  }

  async function cleanup() {
    const t = now();
    for (const [key, v] of await storage.list({ prefix: "pairing:" })) {
      if (t > v.expires_at) {
        await storage.delete(key);
        await storage.delete(`device:${v.device_token_hash}`);
      }
    }
    for (const [key, s] of await storage.list({ prefix: "session:" })) {
      if (t > s.expires_at) {
        await storage.delete(key);
        await storage.delete(`device:${s.device_token_hash}`);
        await storage.delete(`audit:${s.session_id}`);
        wake(s.session_id);
        continue;
      }
      let changed = false;
      for (const cmd of Object.values(s.commands)) {
        if (cmd.result_expires_at && t > cmd.result_expires_at && cmd.result !== null) {
          // Purge payload, keep tombstone for idempotency until session ends.
          cmd.result = null;
          cmd.error = null;
          cmd.arguments = {};
          changed = true;
        }
        if ((cmd.status === "queued" || cmd.status === "delivered") && t > cmd.expires_at) {
          cmd.status = "expired";
          changed = true;
        }
      }
      const before = s.queue.length;
      s.queue = s.queue.filter((id) => s.commands[id]?.status === "queued");
      if (changed || s.queue.length !== before) await storage.put(key, s);
    }
    for (const [key] of await storage.list({ prefix: "rate:" })) {
      const windowStart = Number(key.split(":").at(-1));
      if (Number.isFinite(windowStart) && t - windowStart > 2 * 3600_000) await storage.delete(key);
    }
    await maybeScheduleAlarm();
  }

  async function loadSession(sessionId, token, role) {
    const session = await storage.get(`session:${sessionId}`);
    if (!session) return [null, jsonResponse(404, { error: "session not found" })];
    const expected = role === "muse" ? session.muse_token_hash : session.device_token_hash;
    if (!token || !timingSafeEqual(await sha256Hex(token), expected)) {
      return [null, jsonResponse(403, { error: "invalid token" })];
    }
    if (session.state === "revoked") return [null, jsonResponse(403, { error: "session revoked" })];
    if (now() > session.expires_at) return [null, jsonResponse(410, { error: "session expired" })];
    return [session, null];
  }

  const commandView = (cmd) => ({
    request_id: cmd.request_id,
    tool: cmd.tool,
    status: cmd.status,
    result: cmd.result,
    error: cmd.error,
    revision_before: cmd.revision_before,
    revision_after: cmd.revision_after,
  });

  async function createPairing(ip, body) {
    if (!(await rateAllow("pairing-create", ip, L.pairingCreatePerHour, 3600_000))) {
      return jsonResponse(429, { error: "rate limit: too many pairings" });
    }
    const projectId = body?.project_id;
    const permissions = [...new Set(body?.permissions ?? [])].filter((p) => ALL_PERMISSIONS.has(p)).sort();
    if (typeof projectId !== "string" || !projectId || projectId.length > 200 || permissions.length === 0) {
      return jsonResponse(400, { error: "project_id and valid permissions required" });
    }
    const active = [...(await storage.list({ prefix: "pairing:" })).values()]
      .filter((p) => !p.used && now() <= p.expires_at).length;
    if (active >= L.maxActivePairings) return jsonResponse(429, { error: "too many active pairings" });

    const code = randomToken(9); // 12 chars, ~72 bits, single-use, 120 s
    const deviceToken = randomToken(32);
    const pairing = {
      project_id: projectId,
      permissions,
      device_token_hash: await sha256Hex(deviceToken),
      expires_at: now() + L.pairingTtlMs,
      used: false,
    };
    await storage.put(`pairing:${await sha256Hex(code)}`, pairing);
    await storage.put(`device:${pairing.device_token_hash}`, { pairing: true });
    await audit(null, "pairing_created");
    await maybeScheduleAlarm();
    return jsonResponse(201, {
      pairing_code: code,
      device_token: deviceToken,
      project_id: projectId,
      permissions,
      expires_in: L.pairingTtlMs / 1000,
    });
  }

  async function createSession(ip, body) {
    if (!(await rateAllow("session-exchange", ip, L.sessionExchangePer10Min, 600_000))) {
      return jsonResponse(429, { error: "rate limit: too many pairing attempts" });
    }
    const code = typeof body?.pairing_code === "string" ? body.pairing_code : "";
    const key = `pairing:${await sha256Hex(code)}`;
    const pairing = await storage.get(key);
    if (!pairing || pairing.used) return jsonResponse(403, { error: "pairing code invalid or already used" });
    if (now() > pairing.expires_at) return jsonResponse(410, { error: "pairing code expired" });
    const activeSessions = [...(await storage.list({ prefix: "session:" })).values()]
      .filter((s) => s.state === "active" && now() <= s.expires_at).length;
    if (activeSessions >= L.maxActiveSessions) return jsonResponse(429, { error: "too many active sessions" });

    pairing.used = true;
    await storage.put(key, pairing);
    const sessionId = randomToken(16);
    const museToken = randomToken(32);
    const session = {
      session_id: sessionId,
      project_id: pairing.project_id,
      permissions: pairing.permissions,
      device_token_hash: pairing.device_token_hash,
      muse_token_hash: await sha256Hex(museToken),
      state: "active",
      expires_at: now() + L.sessionTtlMs,
      known_revision: null,
      commands: {},
      queue: [],
    };
    await storage.put(`session:${sessionId}`, session);
    await storage.put(`device:${pairing.device_token_hash}`, { session_id: sessionId });
    await audit(sessionId, "session_created");
    await maybeScheduleAlarm();
    return jsonResponse(201, {
      session_id: sessionId,
      muse_token: museToken,
      project_id: pairing.project_id,
      permissions: pairing.permissions,
      expires_in: L.sessionTtlMs / 1000,
    });
  }

  async function deviceSession(token) {
    if (!token) return jsonResponse(403, { error: "invalid token" });
    const ref = await storage.get(`device:${await sha256Hex(token)}`);
    if (!ref?.session_id) return jsonResponse(404, { error: "no session for this device yet" });
    const session = await storage.get(`session:${ref.session_id}`);
    if (!session) return jsonResponse(404, { error: "no session for this device yet" });
    return jsonResponse(200, {
      session_id: session.session_id,
      project_id: session.project_id,
      permissions: session.permissions,
      state: session.state,
    });
  }

  async function enqueue(sessionId, token, body) {
    const requestId = body?.request_id;
    const tool = body?.tool;
    if (typeof requestId !== "string" || !requestId || requestId.length > 128 || !(tool in TOOL_PERMISSIONS)) {
      return jsonResponse(400, { error: "request_id and known tool required" });
    }
    if (body.arguments !== undefined && (typeof body.arguments !== "object" || body.arguments === null || Array.isArray(body.arguments))) {
      return jsonResponse(400, { error: "arguments must be an object" });
    }
    const payloadHash = await sha256Hex(stableStringify({
      tool, arguments: body.arguments ?? null, expected_revision: body.expected_revision ?? null,
    }));
    const [session, err] = await loadSession(sessionId, token, "muse");
    if (err) return err;
    const existing = session.commands[requestId];
    if (existing) {
      if (existing.payload_hash !== payloadHash) {
        return jsonResponse(409, { error: "request_id reused with different payload", request_id: requestId });
      }
      return jsonResponse(200, commandView(existing));
    }
    if (session.state === "stopped") return jsonResponse(410, { error: "session stopped", request_id: requestId });
    const needed = TOOL_PERMISSIONS[tool];
    if (!session.permissions.includes(needed)) {
      await audit(sessionId, "command_rejected_permission", requestId, tool);
      return jsonResponse(403, { error: `permission '${needed}' not granted`, request_id: requestId });
    }
    if (Object.keys(session.commands).length >= L.maxCommandsPerSession) {
      return jsonResponse(429, { error: "session command limit reached", request_id: requestId });
    }
    if (session.queue.length >= L.maxQueuePerSession) {
      return jsonResponse(429, { error: "session queue full", request_id: requestId });
    }
    const ttlMs = Math.min(L.commandTtlMaxMs, Math.max(L.commandTtlMinMs,
      Number(body.expires_in) > 0 ? Number(body.expires_in) * 1000 : L.commandTtlMs));
    const command = {
      request_id: requestId,
      tool,
      arguments: body.arguments ?? {},
      expected_revision: body.expected_revision ?? null,
      payload_hash: payloadHash,
      status: "queued",
      result: null,
      error: null,
      revision_before: null,
      revision_after: null,
      expires_at: now() + ttlMs,
      result_expires_at: null,
    };
    session.commands[requestId] = command;
    const expected = body.expected_revision;
    if (expected !== undefined && expected !== null
        && session.known_revision !== null && expected !== session.known_revision) {
      command.status = "conflict";
      command.revision_before = session.known_revision;
      command.revision_after = session.known_revision;
      command.error = `expected_revision ${expected} != current ${session.known_revision}`;
      command.result_expires_at = now() + L.resultTtlMs;
      await storage.put(`session:${sessionId}`, session);
      await audit(sessionId, "command_conflict", requestId, tool);
      return jsonResponse(409, commandView(command));
    }
    session.queue.push(requestId);
    await storage.put(`session:${sessionId}`, session);
    await audit(sessionId, "command_queued", requestId, tool);
    wake(sessionId);
    return jsonResponse(202, commandView(command));
  }

  async function nextCommand(sessionId, token, timeoutSecs) {
    const deadline = now() + Math.max(0, Math.min(timeoutSecs || 0, L.maxPollTimeoutSecs)) * 1000;
    for (;;) {
      const outcome = await withLock(async () => {
        const [session, err] = await loadSession(sessionId, token, "device");
        if (err) return { response: err };
        if (session.state === "stopped") return { response: jsonResponse(410, { error: "session stopped" }) };
        let changed = false;
        while (session.queue.length > 0) {
          const requestId = session.queue.shift();
          const command = session.commands[requestId];
          changed = true;
          if (!command) continue;
          if (now() > command.expires_at) {
            command.status = "expired";
            await audit(sessionId, "command_expired", requestId, command.tool);
            continue;
          }
          command.status = "delivered";
          await storage.put(`session:${sessionId}`, session);
          await audit(sessionId, "command_delivered", requestId, command.tool);
          return {
            response: jsonResponse(200, {
              protocol_version: PROTOCOL_VERSION,
              session_id: sessionId,
              project_id: session.project_id,
              request_id: requestId,
              tool: command.tool,
              arguments: command.arguments,
              expected_revision: command.expected_revision,
            }),
          };
        }
        if (changed) await storage.put(`session:${sessionId}`, session);
        return { empty: true };
      });
      if (outcome.response) return outcome.response;
      const remaining = deadline - now();
      if (remaining <= 0) return jsonResponse(204, null);
      await new Promise((resolve) => {
        const set = waiters.get(sessionId) ?? new Set();
        set.add(resolve);
        waiters.set(sessionId, set);
        const timer = setTimeout(() => { set.delete(resolve); resolve(); }, remaining);
        timer?.unref?.(); // Node tests only; Workers timers have no unref
      });
    }
  }

  async function submitResult(sessionId, token, body) {
    const [session, err] = await loadSession(sessionId, token, "device");
    if (err) return err;
    const command = session.commands[body?.request_id];
    if (!command) return jsonResponse(404, { error: "request_id not found" });
    if (["ok", "error", "conflict", "rejected", "cancelled", "expired"].includes(command.status)) {
      return jsonResponse(200, commandView(command));
    }
    command.status = RESULT_STATUSES.has(body.status) ? body.status : "error";
    command.result = body.result ?? null;
    command.error = body.error ?? null;
    command.revision_before = body.revision_before ?? null;
    command.revision_after = body.revision_after ?? null;
    command.result_expires_at = now() + L.resultTtlMs;
    if (Number.isInteger(body.revision_after)) session.known_revision = body.revision_after;
    await storage.put(`session:${sessionId}`, session);
    await audit(sessionId, "command_result", command.request_id, command.tool);
    await maybeScheduleAlarm();
    return jsonResponse(200, commandView(command));
  }

  async function commandStatus(sessionId, token, requestId) {
    const [session, err] = await loadSession(sessionId, token, "muse");
    if (err) return err;
    const command = session.commands[requestId];
    if (!command) return jsonResponse(404, { error: "request_id not found" });
    if ((command.status === "queued" || command.status === "delivered") && now() > command.expires_at) {
      command.status = "expired";
      session.queue = session.queue.filter((id) => id !== requestId);
      await storage.put(`session:${sessionId}`, session);
    }
    return jsonResponse(200, commandView(command));
  }

  async function terminate(sessionId, token, state) {
    let [session, err] = await loadSession(sessionId, token, "muse");
    if (err && err.status === 403) [session, err] = await loadSession(sessionId, token, "device");
    if (err) return err;
    const cancelled = [];
    for (const requestId of session.queue) {
      const command = session.commands[requestId];
      if (command?.status === "queued") {
        command.status = "cancelled";
        command.result_expires_at = now() + L.resultTtlMs;
        cancelled.push(requestId);
      }
    }
    session.queue = [];
    session.state = state;
    await storage.put(`session:${sessionId}`, session);
    await audit(sessionId, `session_${state}`);
    wake(sessionId);
    return jsonResponse(200, { session_id: sessionId, state, cancelled });
  }

  async function auditLog(sessionId, token) {
    const [session, err] = await loadSession(sessionId, token, "muse");
    if (err) {
      // Forensics after revoke: valid muse token may still read audit.
      const raw = await storage.get(`session:${sessionId}`);
      if (!raw || !token || !timingSafeEqual(await sha256Hex(token), raw.muse_token_hash)) return err;
    }
    const own = (await storage.get(`audit:${sessionId}`)) ?? [];
    const global = (await storage.get("audit:global")) ?? [];
    return jsonResponse(200, { events: [...global, ...own].sort((a, b) => a.ts - b.ts) });
  }

  async function readBody(request, maxBytes) {
    const declared = Number(request.headers.get("content-length") ?? 0);
    if (declared > maxBytes) return [null, jsonResponse(413, { error: "payload too large" })];
    const text = await request.text();
    if (enc.encode(text).length > maxBytes) return [null, jsonResponse(413, { error: "payload too large" })];
    if (!text) return [{}, null];
    try {
      const parsed = JSON.parse(text);
      if (typeof parsed !== "object" || parsed === null) throw new Error("not object");
      return [parsed, null];
    } catch {
      return [null, jsonResponse(400, { error: "invalid JSON body" })];
    }
  }

  async function handle(request) {
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
    const ip = request.headers.get("x-relay-ip") || request.headers.get("cf-connecting-ip") || "unknown";
    const auth = request.headers.get("authorization") || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;

    if (request.method === "GET" && parts.length === 1 && parts[0] === "health") {
      return jsonResponse(200, { ok: true, service: "cancut-muse-bridge-relay", protocol_version: PROTOCOL_VERSION });
    }
    if (!(await rateAllow("requests", ip, L.requestsPerMinute, 60_000))) {
      return jsonResponse(429, { error: "rate limit" });
    }

    if (request.method === "POST" && parts.join("/") === "v1/pairings") {
      const [body, err] = await readBody(request, L.maxBodyBytes);
      return err ?? withLock(() => createPairing(ip, body));
    }
    if (request.method === "POST" && parts.join("/") === "v1/sessions") {
      const [body, err] = await readBody(request, L.maxBodyBytes);
      return err ?? withLock(() => createSession(ip, body));
    }
    if (request.method === "GET" && parts.join("/") === "v1/device/session") {
      return withLock(() => deviceSession(token));
    }
    if (parts[0] === "v1" && parts[1] === "sessions" && parts[2]) {
      const sessionId = parts[2];
      const action = parts[3];
      if (request.method === "POST" && action === "commands" && parts.length === 4) {
        const [body, err] = await readBody(request, L.maxBodyBytes);
        return err ?? withLock(() => enqueue(sessionId, token, body));
      }
      if (request.method === "POST" && action === "results" && parts.length === 4) {
        const [body, err] = await readBody(request, L.maxResultBytes);
        return err ?? withLock(() => submitResult(sessionId, token, body));
      }
      if (request.method === "POST" && (action === "stop" || action === "revoke") && parts.length === 4) {
        return withLock(() => terminate(sessionId, token, action === "stop" ? "stopped" : "revoked"));
      }
      if (request.method === "GET" && action === "next" && parts.length === 4) {
        return nextCommand(sessionId, token, Number(url.searchParams.get("timeout") ?? 0));
      }
      if (request.method === "GET" && action === "commands" && parts.length === 5) {
        return withLock(() => commandStatus(sessionId, token, parts[4]));
      }
      if (request.method === "GET" && action === "audit" && parts.length === 4) {
        return withLock(() => auditLog(sessionId, token));
      }
    }
    return jsonResponse(404, { error: "not found" });
  }

  return { handle, cleanup: () => withLock(cleanup) };
}

export class RelayMailbox {
  constructor(state) {
    this.state = state;
    this.relay = createRelay({
      storage: state.storage,
      scheduleAlarm: (ms) => { state.storage.setAlarm(ms).catch(() => {}); },
    });
  }

  fetch(request) {
    return this.relay.handle(request);
  }

  async alarm() {
    await this.relay.cleanup();
  }
}

export default {
  async fetch(request, env) {
    const id = env.RELAY.idFromName("global");
    const stub = env.RELAY.get(id);
    const headers = new Headers(request.headers);
    headers.set("x-relay-ip", request.headers.get("cf-connecting-ip") || "unknown");
    return stub.fetch(new Request(request, { headers }));
  },
};

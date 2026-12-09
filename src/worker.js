const baseHeaders = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

const json = (data, status = 200) => Response.json(data, { status, headers: baseHeaders });

function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const encoder = new TextEncoder();
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

function isAuthorized(request, env) {
  if (!env.WORKER_API_KEY) return true;
  return timingSafeEqualStr(request.headers.get("X-Worker-Key") || "", env.WORKER_API_KEY);
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }, key, 256);
  return `pbkdf2:${toHex(salt)}:${toHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  if (typeof stored !== "string" || !stored.startsWith("pbkdf2:")) return false;
  const parts = stored.split(":");
  if (parts.length !== 3) return false;
  const salt = fromHex(parts[1]);
  const expectedHex = parts[2];
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }, key, 256);
  return timingSafeEqualStr(toHex(new Uint8Array(bits)), expectedHex);
}

async function ensureUsersTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, display_name TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'agent', password_hash TEXT NOT NULL, must_change_password INTEGER NOT NULL DEFAULT 0, reset_requested_at TEXT DEFAULT NULL, created_at TEXT NOT NULL)"
  ).run();
  try {
    await env.DB.prepare("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0").run();
  } catch { }
  try {
    await env.DB.prepare("ALTER TABLE users ADD COLUMN reset_requested_at TEXT DEFAULT NULL").run();
  } catch { }
}

async function ensureCaseLogsTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS case_logs (id TEXT PRIMARY KEY, case_text TEXT NOT NULL, action_taken TEXT NOT NULL, department TEXT NOT NULL DEFAULT 'General', agent_username TEXT NOT NULL, agent_name TEXT NOT NULL, created_at TEXT NOT NULL)"
  ).run();
  try {
    await env.DB.prepare(
      "ALTER TABLE case_logs ADD COLUMN department TEXT NOT NULL DEFAULT 'General'"
    ).run();
  } catch {
    // Column already exists
  }
}

async function ensureSettingsTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)"
  ).run();
}

async function ensureQueryLogsTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS query_logs (id TEXT PRIMARY KEY, query_type TEXT NOT NULL, query_text TEXT NOT NULL, department TEXT NOT NULL DEFAULT 'All', result_mode TEXT NOT NULL DEFAULT '', answer_summary TEXT NOT NULL DEFAULT '', confidence REAL NOT NULL DEFAULT 0, agent_username TEXT NOT NULL DEFAULT 'agent', agent_name TEXT NOT NULL DEFAULT 'agent', created_at TEXT NOT NULL)"
  ).run();
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // 1. Ingest/Sync Endpoint (supports ?append=true for batched ingestion)
    if (url.pathname === "/ingest" && request.method === "POST") {
      const authHeader = request.headers.get("Authorization") || "";
      if (!env.INGEST_SECRET || !timingSafeEqualStr(authHeader, `Bearer ${env.INGEST_SECRET}`)) {
        return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      }

      const append = url.searchParams.get("append") === "true";
      const chunks = await request.json();
      await ingestData(chunks, env, append);
      return json({ status: "success", indexed: chunks.length, append });
    }

    // 1.5 Reindex all D1 kb_chunks into Vectorize (Admin)
    if (url.pathname === "/vectorize/reindex" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      const count = await reindexVectorizeFromD1(env);
      return json({ status: "ok", reindexed: count });
    }

    // 2. Fetch all structured KB items (with optional ?department= filter)
    if (url.pathname === "/kb" && request.method === "GET") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      const deptFilter = url.searchParams.get("department");
      const stmt = deptFilter && deptFilter !== "ALL"
        ? env.DB.prepare("SELECT * FROM kb_chunks WHERE department = ?").bind(deptFilter)
        : env.DB.prepare("SELECT * FROM kb_chunks");

      const { results } = await stmt.all();
      const formatted = results.map((r) => ({
        id: r.id,
        department: r.department || "Internal Medicine",
        category: r.category,
        entity: r.entity,
        keywords: r.keywords,
        content: r.content,
        rules: JSON.parse(r.rules),
      }));
      return json({ items: formatted });
    }

    // 3. Hybrid Search Endpoint (D1 FTS5 + Vectorize + RRF + Department Scope)
    if (url.pathname === "/search" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      const body = await request.json();
      const query = typeof body?.query === "string" ? body.query.trim() : "";
      if (!query || query.length > 500) {
        return json({ error: "Valid query (1-500 chars) is required" }, 400);
      }
      const topK = Math.min(20, Math.max(1, Number.parseInt(body?.topK ?? 5, 10) || 5));
      const department = typeof body?.department === "string" ? body.department.trim().slice(0, 64) : null;

      const results = await hybridSearch(query, topK, department, env);
      return json({ query, department, results });
    }

    // 4. Upsert a single KB item (Admin)
    if (url.pathname === "/kb/item" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      const item = await request.json();
      if (!item?.id || !item?.entity || !item?.content) {
        return json({ error: "id, entity, and content are required" }, 400);
      }
      const beforeRow = await env.DB.prepare("SELECT * FROM kb_chunks WHERE id = ?").bind(item.id).first();
      await upsertKbItem(item, env);
      const afterRow = await env.DB.prepare("SELECT * FROM kb_chunks WHERE id = ?").bind(item.id).first();
      await recordKbChangelog(env, {
        action: beforeRow ? "UPDATE" : "ADD",
        source: "admin_edit",
        department: item.department || beforeRow?.department || "Internal Medicine",
        target_id: item.id,
        entity: item.entity,
        beforeRow,
        afterRow,
        reason: beforeRow ? "Manual admin card update" : "Manual admin card created",
      }).catch(() => { });
      return json({ status: "saved", id: item.id });
    }

    // 5. Delete a single KB item (Admin)
    if (url.pathname === "/kb/item" && request.method === "DELETE") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      const body = await request.json();
      const id = typeof body?.id === "string" ? body.id.trim() : "";
      if (!id) return json({ error: "id is required" }, 400);
      const beforeRow = await env.DB.prepare("SELECT * FROM kb_chunks WHERE id = ?").bind(id).first();
      await deleteKbItem(id, env);
      if (beforeRow) {
        await recordKbChangelog(env, {
          action: "REMOVE",
          source: "admin_edit",
          department: beforeRow.department || "Internal Medicine",
          target_id: id,
          entity: beforeRow.entity || id,
          beforeRow,
          afterRow: null,
          reason: "Manual admin card deletion",
        }).catch(() => { });
      }
      return json({ status: "deleted", id });
    }

    // 5.5 KB Change Log & Revert (Admin)
    if (url.pathname === "/kb/changelog" && request.method === "GET") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureKbChangelogTable(env);
      const { results } = await env.DB.prepare(
        "SELECT id, action, source, department, target_id, entity, before_json, after_json, reason, created_at, reverted_at FROM kb_changelog ORDER BY created_at DESC LIMIT 100"
      ).all();
      return json({ entries: results || [] });
    }

    if (url.pathname === "/kb/changelog/revert" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureKbChangelogTable(env);
      const body = await request.json().catch(() => null);
      const logId = typeof body?.id === "string" ? body.id.trim() : "";
      if (!logId) return json({ error: "id is required" }, 400);
      const entry = await env.DB.prepare("SELECT * FROM kb_changelog WHERE id = ?").bind(logId).first();
      if (!entry) return json({ error: "Changelog entry not found" }, 404);
      if (entry.reverted_at) return json({ error: "This change was already reverted" }, 400);

      const curRow = await env.DB.prepare("SELECT * FROM kb_chunks WHERE id = ?").bind(entry.target_id).first();
      if (entry.action === "ADD") {
        await deleteKbItem(entry.target_id, env);
      } else {
        let prev = null;
        try { prev = entry.before_json ? JSON.parse(entry.before_json) : null; } catch { }
        if (!prev || !prev.id) return json({ error: "No previous snapshot available to revert" }, 400);
        let parsedRules = {};
        if (typeof prev.rules === "string") {
          try { parsedRules = JSON.parse(prev.rules); } catch { }
        } else if (prev.rules && typeof prev.rules === "object") {
          parsedRules = prev.rules;
        }
        await upsertKbItem({
          id: prev.id,
          department: prev.department,
          category: prev.category,
          entity: prev.entity,
          keywords: prev.keywords || "",
          content: prev.content,
          rules: parsedRules,
        }, env);
      }
      const now = new Date().toISOString();
      await env.DB.prepare("UPDATE kb_changelog SET reverted_at = ? WHERE id = ?").bind(now, logId).run();
      const restoredRow = await env.DB.prepare("SELECT * FROM kb_chunks WHERE id = ?").bind(entry.target_id).first();
      await recordKbChangelog(env, {
        action: "REVERT",
        source: "revert",
        department: entry.department,
        target_id: entry.target_id,
        entity: entry.entity,
        beforeRow: curRow,
        afterRow: restoredRow,
        reason: `Reverted ${entry.action} from ${entry.created_at}`,
      }).catch(() => { });
      return json({ status: "reverted", id: logId, target_id: entry.target_id });
    }

    // 6. User Auth: Login
    if (url.pathname === "/auth/login" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureUsersTable(env);
      const body = await request.json().catch(() => null);
      const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";
      const password = typeof body?.password === "string" ? body.password : "";
      if (!username || !password) return json({ error: "Username and password are required" }, 400);

      const row = await env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(username).first();
      if (!row || !(await verifyPassword(password, row.password_hash))) {
        return json({ error: "Invalid username or password" }, 401);
      }
      return json({
        ok: true,
        user: {
          id: row.id,
          username: row.username,
          display_name: row.display_name,
          role: row.role,
          must_change_password: Boolean(row.must_change_password),
        },
      });
    }

    // 7. User Auth: List Users (Admin)
    if (url.pathname === "/auth/users" && request.method === "GET") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureUsersTable(env);
      const { results } = await env.DB.prepare(
        "SELECT id, username, display_name, role, must_change_password, reset_requested_at, created_at FROM users ORDER BY CASE WHEN reset_requested_at IS NOT NULL THEN 0 ELSE 1 END, reset_requested_at DESC, created_at DESC"
      ).all();
      return json({ users: results || [] });
    }

    // 8. User Auth: Create/Update User (Admin)
    if (url.pathname === "/auth/users" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureUsersTable(env);
      const body = await request.json().catch(() => null);
      const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";
      const displayName = typeof body?.display_name === "string" && body.display_name.trim()
        ? body.display_name.trim().slice(0, 80)
        : username;
      const password = typeof body?.password === "string" ? body.password : "";
      const role = body?.role === "admin" ? "admin" : "agent";

      if (!username || username.length > 80 || !/^[a-z0-9._@-]+$/.test(username)) {
        return json({ error: "Valid username (letters, numbers, . _ @ -) is required" }, 400);
      }
      if (!password || password.length < 4) {
        return json({ error: "Password must be at least 4 characters" }, 400);
      }

      const id = `usr_${crypto.randomUUID().slice(0, 8)}`;
      const passwordHash = await hashPassword(password);
      const createdAt = new Date().toISOString();

      await env.DB.prepare(
        "INSERT INTO users (id, username, display_name, role, password_hash, must_change_password, reset_requested_at, created_at) VALUES (?, ?, ?, ?, ?, 0, NULL, ?) ON CONFLICT(username) DO UPDATE SET display_name=excluded.display_name, role=excluded.role, password_hash=excluded.password_hash, must_change_password=0, reset_requested_at=NULL"
      ).bind(id, username, displayName, role, passwordHash, createdAt).run();

      return json({ status: "saved", username, display_name: displayName, role });
    }

    // 8b. User Auth: Reset Password to '123' & Require Change Next Login (Admin)
    if (url.pathname === "/auth/users/reset" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureUsersTable(env);
      const body = await request.json().catch(() => null);
      const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";
      if (!username) return json({ error: "username is required" }, 400);
      const existing = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(username).first();
      if (!existing) return json({ error: "User not found" }, 404);
      const tempHash = await hashPassword("123");
      await env.DB.prepare(
        "UPDATE users SET password_hash = ?, must_change_password = 1, reset_requested_at = NULL WHERE username = ?"
      ).bind(tempHash, username).run();
      return json({ status: "reset", username });
    }

    // 8c. User Auth: Forgot Password Request (Public -> Flag for Admin)
    if (url.pathname === "/auth/forgot-password" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureUsersTable(env);
      const body = await request.json().catch(() => null);
      const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";
      if (!username) return json({ error: "Username is required" }, 400);
      if (username !== "admin") {
        const now = new Date().toISOString();
        await env.DB.prepare(
          "UPDATE users SET reset_requested_at = ? WHERE username = ?"
        ).bind(now, username).run();
      }
      return json({ ok: true, message: "If that username exists, a password reset request has been sent to the admin." });
    }

    // 8d. User Auth: Change Password (Required after Admin Reset)
    if (url.pathname === "/auth/change-password" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureUsersTable(env);
      const body = await request.json().catch(() => null);
      const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";
      const currentPassword = typeof body?.current_password === "string" ? body.current_password : "";
      const newPassword = typeof body?.new_password === "string" ? body.new_password : "";
      if (!username || !newPassword) {
        return json({ error: "Username and new password are required" }, 400);
      }
      if (newPassword.length < 4) {
        return json({ error: "New password must be at least 4 characters" }, 400);
      }
      if (newPassword === "123") {
        return json({ error: "Please choose a new password other than 123" }, 400);
      }
      const row = await env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(username).first();
      if (!row) return json({ error: "User not found" }, 404);
      if (currentPassword) {
        if (!(await verifyPassword(currentPassword, row.password_hash))) {
          return json({ error: "Current password is incorrect" }, 401);
        }
      } else if (!row.must_change_password) {
        return json({ error: "Current password is required" }, 401);
      }
      const newHash = await hashPassword(newPassword);
      await env.DB.prepare(
        "UPDATE users SET password_hash = ?, must_change_password = 0, reset_requested_at = NULL WHERE username = ?"
      ).bind(newHash, username).run();
      return json({
        ok: true,
        user: {
          id: row.id,
          username: row.username,
          display_name: row.display_name,
          role: row.role,
          must_change_password: false,
        },
      });
    }

    // 9. User Auth: Delete User (Admin)
    if (url.pathname === "/auth/users" && request.method === "DELETE") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureUsersTable(env);
      const body = await request.json().catch(() => null);
      const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";
      if (!username) return json({ error: "username is required" }, 400);
      await env.DB.prepare("DELETE FROM users WHERE username = ?").bind(username).run();
      return json({ status: "deleted", username });
    }

    // 9b. Public Agent Self-Registration (creates role='agent' only, never overwrites existing)
    if (url.pathname === "/auth/register" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureUsersTable(env);
      const body = await request.json().catch(() => null);
      const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";
      const displayName = typeof body?.display_name === "string" && body.display_name.trim()
        ? body.display_name.trim().slice(0, 80)
        : username;
      const password = typeof body?.password === "string" ? body.password : "";

      if (!username || username === "admin" || username.length > 80 || !/^[a-z0-9._@-]+$/.test(username)) {
        return json({ error: "Valid username (letters, numbers, . _ @ -) is required" }, 400);
      }
      if (!password || password.length < 4) {
        return json({ error: "Password must be at least 4 characters" }, 400);
      }

      const existing = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(username).first();
      if (existing) {
        return json({ error: "Username already exists" }, 409);
      }

      const id = `usr_${crypto.randomUUID().slice(0, 8)}`;
      const passwordHash = await hashPassword(password);
      const createdAt = new Date().toISOString();
      await env.DB.prepare(
        "INSERT INTO users (id, username, display_name, role, password_hash, created_at) VALUES (?, ?, ?, 'agent', ?, ?)"
      ).bind(id, username, displayName, passwordHash, createdAt).run();

      return json({ user: { username, display_name: displayName, role: "agent" } }, 201);
    }

    // 10. Permanent Case Logs (Append/Edit Only — No Delete)
    if (url.pathname === "/logs" && request.method === "GET") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureCaseLogsTable(env);
      const { results } = await env.DB.prepare(
        "SELECT id, case_text, action_taken, department, agent_username, agent_name, created_at FROM case_logs ORDER BY created_at DESC LIMIT 500"
      ).all();
      return json({ logs: results || [] });
    }

    if (url.pathname === "/logs" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureCaseLogsTable(env);
      const body = await request.json().catch(() => null);
      const case_text = typeof body?.case_text === "string" ? body.case_text.trim().slice(0, 2000) : "";
      const action_taken = typeof body?.action_taken === "string" ? body.action_taken.trim().slice(0, 2000) : "";
      const department = typeof body?.department === "string" && body.department.trim() ? body.department.trim().slice(0, 80) : "General";
      const agent_username = typeof body?.agent_username === "string" ? body.agent_username.trim().slice(0, 64) : "agent";
      const agent_name = typeof body?.agent_name === "string" ? body.agent_name.trim().slice(0, 100) : agent_username;
      if (!case_text || !action_taken) {
        return json({ error: "Both case and action taken are required" }, 400);
      }
      const log = {
        id: crypto.randomUUID(),
        case_text,
        action_taken,
        department,
        agent_username: agent_username || "agent",
        agent_name: agent_name || agent_username || "Agent",
        created_at: new Date().toISOString(),
      };
      await env.DB.prepare(
        "INSERT INTO case_logs (id, case_text, action_taken, department, agent_username, agent_name, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
      ).bind(log.id, log.case_text, log.action_taken, log.department, log.agent_username, log.agent_name, log.created_at).run();
      return json({ log }, 201);
    }

    if (url.pathname === "/logs" && request.method === "PUT") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureCaseLogsTable(env);
      const body = await request.json().catch(() => null);
      const id = typeof body?.id === "string" ? body.id.trim() : "";
      const case_text = typeof body?.case_text === "string" ? body.case_text.trim().slice(0, 2000) : "";
      const action_taken = typeof body?.action_taken === "string" ? body.action_taken.trim().slice(0, 2000) : "";
      const department = typeof body?.department === "string" && body.department.trim() ? body.department.trim().slice(0, 80) : "General";
      if (!id || !case_text || !action_taken) {
        return json({ error: "id, case, and action taken are required" }, 400);
      }
      const res = await env.DB.prepare(
        "UPDATE case_logs SET case_text = ?, action_taken = ?, department = ? WHERE id = ?"
      ).bind(case_text, action_taken, department, id).run();
      if ((res.meta?.changes ?? 0) === 0) {
        return json({ error: "Log not found" }, 404);
      }
      const updated = await env.DB.prepare(
        "SELECT id, case_text, action_taken, department, agent_username, agent_name, created_at FROM case_logs WHERE id = ?"
      ).bind(id).first();
      return json({ log: updated });
    }

    if (url.pathname === "/logs" && request.method === "DELETE") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureCaseLogsTable(env);
      const body = await request.json().catch(() => null);
      const id = typeof body?.id === "string" ? body.id.trim() : "";
      if (!id) return json({ error: "id is required" }, 400);
      await env.DB.prepare("DELETE FROM case_logs WHERE id = ?").bind(id).run();
      return json({ status: "deleted", id });
    }

    // 10b. Admin Search & Ask Jewel Query Logs
    if (url.pathname === "/query-logs" && request.method === "GET") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureQueryLogsTable(env);
      const { results } = await env.DB.prepare(
        "SELECT id, query_type, query_text, department, result_mode, answer_summary, confidence, agent_username, agent_name, created_at FROM query_logs ORDER BY created_at DESC LIMIT 300"
      ).all();
      return json({ logs: results || [] });
    }

    if (url.pathname === "/query-logs" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureQueryLogsTable(env);
      const body = await request.json().catch(() => null);
      const query_type = body?.query_type === "jewel" ? "jewel" : "search";
      const query_text = typeof body?.query_text === "string" ? body.query_text.trim().slice(0, 500) : "";
      const department = typeof body?.department === "string" && body.department.trim() ? body.department.trim().slice(0, 80) : "All";
      const result_mode = typeof body?.result_mode === "string" ? body.result_mode.trim().slice(0, 40) : "";
      const answer_summary = typeof body?.answer_summary === "string" ? body.answer_summary.trim().slice(0, 500) : "";
      const confidence = Number.isFinite(Number(body?.confidence)) ? Number(body.confidence) : 0;
      const agent_username = typeof body?.agent_username === "string" ? body.agent_username.trim().slice(0, 64) : "agent";
      const agent_name = typeof body?.agent_name === "string" ? body.agent_name.trim().slice(0, 100) : agent_username;
      if (!query_text) return json({ error: "query_text is required" }, 400);
      const log = {
        id: crypto.randomUUID(),
        query_type,
        query_text,
        department,
        result_mode,
        answer_summary,
        confidence,
        agent_username,
        agent_name,
        created_at: new Date().toISOString(),
      };
      await env.DB.prepare(
        "INSERT INTO query_logs (id, query_type, query_text, department, result_mode, answer_summary, confidence, agent_username, agent_name, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
      ).bind(
        log.id,
        log.query_type,
        log.query_text,
        log.department,
        log.result_mode,
        log.answer_summary,
        log.confidence,
        log.agent_username,
        log.agent_name,
        log.created_at
      ).run();
      return json({ status: "ok", log }, 201);
    }

    if (url.pathname === "/query-logs" && request.method === "DELETE") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureQueryLogsTable(env);
      const body = await request.json().catch(() => null);
      const id = typeof body?.id === "string" ? body.id.trim() : "";
      if (id) {
        await env.DB.prepare("DELETE FROM query_logs WHERE id = ?").bind(id).run();
      } else {
        await env.DB.prepare("DELETE FROM query_logs").run();
      }
      return json({ status: "deleted" });
    }

    // 11. App Settings (Disabled Departments)
    if (url.pathname === "/settings" && request.method === "GET") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureSettingsTable(env);
      const row = await env.DB.prepare("SELECT value FROM app_settings WHERE key = 'disabled_departments'").first();
      let disabled_departments = [];
      if (row?.value) {
        try {
          const parsed = JSON.parse(row.value);
          if (Array.isArray(parsed)) disabled_departments = parsed;
        } catch { }
      }
      return json({ disabled_departments });
    }

    if (url.pathname === "/settings/departments" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureSettingsTable(env);
      const body = await request.json().catch(() => null);
      const raw = Array.isArray(body?.disabled_departments) ? body.disabled_departments : [];
      const disabled_departments = [...new Set(raw.filter(x => typeof x === "string" && x.trim()).map(x => x.trim().slice(0, 64)))];
      const now = new Date().toISOString();
      await env.DB.prepare(
        "INSERT INTO app_settings (key, value, updated_at) VALUES ('disabled_departments', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at"
      ).bind(JSON.stringify(disabled_departments), now).run();
      return json({ disabled_departments });
    }

    // 12. Ask Jewel (TypeSafe AI Jev System One)
    if (url.pathname === "/jewel/decide" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      if (!env.TYPESAFE_API_KEY) {
        return json({ error: "TYPESAFE_API_KEY not configured", fallback: true }, 503);
      }
      const body = await request.json().catch(() => null);
      const query = typeof body?.query === "string" ? body.query.trim().slice(0, 500) : "";
      const department = typeof body?.department === "string" && body.department.trim() ? body.department.trim().slice(0, 80) : "Pediatrics";
      const candidates = Array.isArray(body?.candidates) ? body.candidates.slice(0, 35) : [];
      const decisionModel = body?.decision_model === "clef-flash" ? "clef-flash" : "jev-latest";
      const returnCriteria = body?.return_criteria === true;
      if (!query) return json({ error: "Query is required" }, 400);
      if (candidates.length === 0) return json({ error: "Candidates are required" }, 400);

      const qaCandidates = getMatchingBackendQAs(query, department, 6);
      const [semanticCandidates, ecwGuideCandidates] = await Promise.all([
        getSemanticAtomicCandidates(query, department, env, 8).catch(() => []),
        getSemanticEcwGuideCandidates(query, env, 6).catch(() => []),
      ]);
      const criteria = {};
      for (const qa of qaCandidates) {
        criteria[qa.id] = `${qa.tag} — ${qa.answer}`.slice(0, 240);
      }
      for (const g of ecwGuideCandidates) {
        const gKey = `ecw_guide::${g.id}`;
        criteria[gKey] = `eCW How-To Guide (${g.category}): ${g.title}${g.description ? ' — ' + g.description : ''}${g.stepsText ? ' | Steps: ' + g.stepsText : ''}`.slice(0, 240);
      }
      // Prioritize client lexical/entity candidates first, then merge Vectorize semantic sub-rules (max 22 KB sub-rules)
      let kbCount = 0;
      for (const c of candidates.slice(0, 14)) {
        if (kbCount >= 22) break;
        if (!c || typeof c.id !== "string") continue;
        const id = c.id.trim().slice(0, 120);
        const label = typeof c.label === "string" && c.label.trim() ? c.label.trim().slice(0, 240) : id;
        if (id && !criteria[id]) {
          criteria[id] = label;
          kbCount++;
        }
      }
      for (const sc of semanticCandidates) {
        if (kbCount >= 22) break;
        if (!criteria[sc.id]) {
          criteria[sc.id] = sc.label.slice(0, 240);
          kbCount++;
        }
      }
      for (const c of candidates.slice(14)) {
        if (kbCount >= 22) break;
        if (!c || typeof c.id !== "string") continue;
        const id = c.id.trim().slice(0, 120);
        const label = typeof c.label === "string" && c.label.trim() ? c.label.trim().slice(0, 240) : id;
        if (id && !criteria[id]) {
          criteria[id] = label;
          kbCount++;
        }
      }
      criteria["none_of_the_above"] = "Query is completely unrelated to healthcare, clinic scheduling, providers, or office policies";

      const t0 = Date.now();
      const stateStr = `Department: ${department}\nUser query: ${query}`;
      const questionsObj = {
        is_relevant: {
          type: "noul",
          instructions: `Is this user query asking about a ${department} or Aizer Health clinic guideline, eCW workflow/how-to guide, phone/fax/directory, hours, location, visit type, routing rule, referral, lab, form, or provider rule?`,
        },
        is_yes_no: {
          type: "noul",
          instructions: "Is the user query phrased as a yes-or-no question (asking whether something is true, allowed, required, or done) rather than an open 'what/how/when/where' question?",
        },
        best_rule: {
          type: "choice",
          instructions: `Which ${department} guideline or eCW How-To Guide best answers or routes the user query? Choose none_of_the_above if unrelated.`,
          criteria,
        },
      };
      const callDecision = async (stateVal, qObj) => {
        if (decisionModel === "clef-flash") {
          if (!env.AI) throw new Error("Workers AI binding not configured");
          const aiRes = await env.AI.run("@cf/cloudflare/clef-flash", {
            state: stateVal,
            questions: qObj,
          });
          return { ok: true, status: 200, data: { model: "@cf/cloudflare/clef-flash", ...aiRes } };
        }
        const bodyStr = JSON.stringify({ model: "jev-latest", state: stateVal, questions: qObj });
        const doFetch = () => fetch("https://api.typesafe.ai/v1/systemone", {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${env.TYPESAFE_API_KEY}`,
            "Content-Type": "application/json",
          },
          body: bodyStr,
        });
        let r = await doFetch();
        if (r.status >= 500) r = await doFetch();
        const d = await r.json().catch(() => null);
        return { ok: r.ok, status: r.status, data: d };
      };
      const jevCall = await callDecision(stateStr, questionsObj).catch(err => ({
        ok: false,
        status: 502,
        data: { error: err?.message || "Decision model failed" },
      }));
      const jevData = jevCall.data;
      if (!jevCall.ok || !jevData?.answers) {
        return json({ error: jevData?.error || "Jev API request failed", status_code: jevCall.status, raw: jevData, fallback: true }, 502);
      }

      const relevanceScore = typeof jevData.answers.is_relevant?.noul === "number" ? jevData.answers.is_relevant.noul : 0;
      const yesNoScore = typeof jevData.answers.is_yes_no?.noul === "number" ? jevData.answers.is_yes_no.noul : 0;
      let bestChoice = jevData.answers.best_rule?.choice || "none_of_the_above";
      let confidence = typeof jevData.answers.best_rule?.confidence === "number" ? jevData.answers.best_rule.confidence : 0;
      const probs = jevData.answers.best_rule?.probabilities || {};

      if (bestChoice === "none_of_the_above" && relevanceScore >= 0.35) {
        let topAlt = null;
        let topProb = 0;
        for (const [k, v] of Object.entries(probs)) {
          if (k !== "none_of_the_above" && typeof v === "number" && v > topProb) {
            topProb = v;
            topAlt = k;
          }
        }
        if (topAlt && (topProb >= 0.05 || relevanceScore >= 0.50)) {
          bestChoice = topAlt;
          confidence = topProb;
        }
      }
      const isRelevant = (relevanceScore >= 0.30 || confidence >= 0.55 || (relevanceScore >= 0.15 && confidence >= 0.40)) && bestChoice !== "none_of_the_above";

      const isWhQuestion = /^\s*(how|what|when|where|which|who|whom|why)\b/i.test(query);
      let yesNo = { isYesNo: false, score: yesNoScore, verdict: null, confidence: 0 };
      if (isRelevant && !isWhQuestion && yesNoScore >= 0.6 && criteria[bestChoice]) {
        const ynCall = await callDecision(
          `Guideline Rule: ${criteria[bestChoice]}\nUser Yes/No Question: ${query}`,
          {
            verdict: {
              type: "choice",
              instructions: "Based strictly on the Guideline Rule above, what is the answer to the User Yes/No Question?",
              criteria: {
                yes: "YES — the guideline rule clearly confirms or supports the statement in the question.",
                no: "NO — the guideline rule clearly contradicts or states the opposite of the question.",
                unsure: "NOT SURE — the guideline rule does not clearly confirm or deny the question, or depends on missing details.",
              },
            },
          }
        ).catch(() => null);
        const ynData = ynCall?.data;
        if (ynCall?.ok && ynData?.answers?.verdict) {
          yesNo = {
            isYesNo: true,
            score: yesNoScore,
            verdict: ynData.answers.verdict.choice || "unsure",
            confidence: typeof ynData.answers.verdict.confidence === "number" ? ynData.answers.verdict.confidence : 0.5,
          };
        }
      }
      const latencyMs = Date.now() - t0;

      const matchedQa = isRelevant ? qaCandidates.find(q => q.id === bestChoice) || null : null;
      const matchedGuide = isRelevant && bestChoice.startsWith("ecw_guide::")
        ? ecwGuideCandidates.find(g => `ecw_guide::${g.id}` === bestChoice) || null
        : null;

      return json({
        status: "ok",
        model: jevData.model || "jev-1.14.0",
        latencyMs,
        isRelevant,
        relevanceScore,
        matchedId: bestChoice === "none_of_the_above" ? null : bestChoice,
        qaAnswer: matchedQa ? { id: matchedQa.id, tag: matchedQa.tag, answer: matchedQa.answer } : null,
        ecwGuide: matchedGuide ? {
          id: matchedGuide.id,
          title: matchedGuide.title,
          category: matchedGuide.category,
          description: matchedGuide.description,
          stepCount: matchedGuide.stepCount,
          stepsSummary: matchedGuide.stepsList,
        } : null,
        confidence,
        yesNo,
        ...(returnCriteria ? { debugState: stateStr, debugCriteria: criteria } : {}),
        probabilities: jevData.answers.best_rule?.probabilities || {},
        usage: jevData.usage || null,
      });
    }

    // 13. Google Doc Daily Sync (Admin)
    if (url.pathname === "/doc-sync" && request.method === "GET") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureDocSyncTables(env);
      const { results: runs } = await env.DB.prepare(
        "SELECT * FROM doc_sync_runs ORDER BY created_at DESC LIMIT 10"
      ).all();
      const { results: proposals } = await env.DB.prepare(
        "SELECT * FROM doc_sync_proposals WHERE status = 'pending' ORDER BY created_at DESC LIMIT 100"
      ).all();
      return json({
        lastRun: runs?.[0] || null,
        pendingCount: (proposals || []).length,
        proposals: proposals || [],
        runs: runs || [],
      });
    }

    if (url.pathname === "/doc-sync/plan" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      try {
        await ensureDocSyncTables(env);
        const body = await request.json().catch(() => ({}));
        const reqDept = typeof body?.department === "string" ? body.department.trim() : "ALL";
        const targetDepts = reqDept && reqDept !== "ALL" && DOC_SYNC_SOURCES[reqDept]
          ? [reqDept]
          : Object.keys(DOC_SYNC_SOURCES);

        const now = new Date().toISOString();
        const runId = `sync_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
        await env.DB.prepare("DELETE FROM doc_sync_proposals WHERE status = 'pending'").run();
        await env.DB.prepare(
          "INSERT INTO doc_sync_runs (id, department, doc_hash, status, proposal_count, summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
        ).bind(runId, targetDepts.join(", "), "", "running", 0, "Sync check in progress...", now).run();

        const steps = [];
        let totalLength = 0;

        for (const dept of targetDepts) {
          const exportUrl = DOC_SYNC_SOURCES[dept];
          const res = await fetch(exportUrl, { redirect: "follow" });
          if (!res.ok) return json({ error: `${dept} Google Doc fetch failed: HTTP ${res.status}` }, 502);
          const normalized = (await res.text()).replace(/\r\n/g, "\n").trim();
          const docHash = await sha256Hex(normalized);
          totalLength += normalized.length;

          const snapRow = await env.DB.prepare("SELECT value FROM app_settings WHERE key = ?").bind(`doc_sync_snapshot::${dept}`).first();
          const addedLines = snapRow?.value ? computeDocLineDiff(snapRow.value, normalized) : [];

          steps.push({
            type: "gemini_full",
            department: dept,
            label: `[${dept}] Full Gemini Audit (${normalized.length.toLocaleString()} chars${addedLines.length ? `, ${addedLines.length} new/changed lines` : ""})`,
            docText: normalized,
            docHash,
            addedLines,
          });
        }

        return json({ runId, docLength: totalLength, departments: targetDepts, steps });
      } catch (err) {
        return json({ error: err?.message || "Failed to plan sync" }, 500);
      }
    }

    if (url.pathname === "/doc-sync/step" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      try {
        await ensureDocSyncTables(env);
        const body = await request.json().catch(() => null);
        const runId = typeof body?.runId === "string" ? body.runId.trim() : "";
        const step = body?.step;
        const dept = typeof step?.department === "string" && DOC_SYNC_SOURCES[step.department] ? step.department : "Pediatrics";
        if (!runId || !step?.type) return json({ error: "runId and step are required" }, 400);

        const { results: kbCards } = await env.DB.prepare(
          "SELECT id, department, category, entity, keywords, content, rules FROM kb_chunks WHERE department = ?"
        ).bind(dept).all();
        const cardMap = new Map((kbCards || []).map((c) => [c.id, c]));
        const now = new Date().toISOString();

        const rawFound = [];
        if (step.type === "gemini_full" && typeof step.docText === "string") {
          const addedLines = Array.isArray(step.addedLines) ? step.addedLines : [];
          const resList = await runGeminiSyncAudit(dept, step.docText, kbCards || [], env, addedLines);
          rawFound.push(...resList);
          if (step.docHash) {
            await env.DB.prepare(
              "INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at"
            ).bind(`gdoc_sync_last_hash::${dept}`, step.docHash, now).run();
          }
          await env.DB.prepare(
            "INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at"
          ).bind(`doc_sync_snapshot::${dept}`, step.docText.slice(0, 120000), now).run();
        } else if (step.type === "providers" && Array.isArray(step.pairs)) {
          const pairs = step.pairs
            .map((p) => ({ card: cardMap.get(p.cardId), docBlock: p.docBlock }))
            .filter((p) => p.card && p.docBlock);
          if (pairs.length > 0) {
            const resList = await compareProviderBatchWithAI(pairs, env);
            rawFound.push(...resList);
          }
        } else if (step.type === "chunk" && typeof step.chunkText === "string") {
          const resList = await compareChunkWithWorkersAI(step.chunkText, kbCards || [], env);
          rawFound.push(...resList);
        }

        const { results: curPending } = await env.DB.prepare(
          "SELECT action, target_id, entity FROM doc_sync_proposals WHERE run_id = ? AND department = ? AND status = 'pending'"
        ).bind(runId, dept).all();
        const seenKeys = new Set((curPending || []).map((p) => `${p.action}::${p.target_id || p.entity}`));

        const inserted = [];
        for (const p of rawFound) {
          const action = String(p?.action || "").toUpperCase();
          if (!["ADD", "UPDATE", "REMOVE"].includes(action)) continue;
          if (!p?.entity && !p?.target_id) continue;
          const targetId = typeof p.target_id === "string" ? p.target_id.trim() : "";
          const existing = targetId ? cardMap.get(targetId) : null;
          const proposedText = String(p.proposed_content || "").trim();
          if ((action === "UPDATE" || action === "ADD") && !proposedText) continue;
          if (action === "UPDATE" && existing && existing.content.trim() === proposedText) continue;
          const entity = String(p.entity || existing?.entity || targetId).slice(0, 160);
          const key = `${action}::${targetId || entity}`;
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);

          const prop = {
            id: `prop_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
            run_id: runId,
            department: dept,
            action,
            target_id: targetId,
            entity,
            category: String(p.category || existing?.category || "Special Operational Policies").slice(0, 100),
            current_content: existing?.content || "",
            proposed_content: String(p.proposed_content || "").trim(),
            reason: String(p.reason || "Mismatch detected with Google Doc SOP").slice(0, 300),
            affects_tree: p.affects_tree ? 1 : 0,
            affects_qa: p.affects_qa ? 1 : 0,
            status: "pending",
            created_at: now,
          };
          await env.DB.prepare(
            "INSERT INTO doc_sync_proposals (id, run_id, department, action, target_id, entity, category, current_content, proposed_content, reason, affects_tree, affects_qa, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)"
          ).bind(
            prop.id, prop.run_id, prop.department, prop.action, prop.target_id, prop.entity, prop.category,
            prop.current_content, prop.proposed_content, prop.reason, prop.affects_tree, prop.affects_qa, prop.created_at
          ).run();
          inserted.push(prop);
        }

        if (body?.isFinalStep) {
          const countRow = await env.DB.prepare(
            "SELECT COUNT(*) AS cnt FROM doc_sync_proposals WHERE run_id = ? AND status = 'pending'"
          ).bind(runId).first();
          const totalCount = countRow?.cnt || 0;
          const summary = totalCount
            ? `Found ${totalCount} proposed update(s) across synced Google Docs.`
            : "Checked all providers & doc sections — KB matches Google Docs.";
          await env.DB.prepare(
            "UPDATE doc_sync_runs SET status = ?, proposal_count = ?, summary = ? WHERE id = ?"
          ).bind(totalCount ? "changes_found" : "matched", totalCount, summary, runId).run();
        }

        return json({ status: "ok", inserted });
      } catch (err) {
        return json({ error: err?.message || "Sync step failed" }, 500);
      }
    }

    if (url.pathname === "/doc-sync/check" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      try {
        const body = await request.json().catch(() => ({}));
        const result = await runGoogleDocSync(env, { force: body?.force !== false });
        return json(result);
      } catch (err) {
        return json({ status: "error", error: err?.message || "Sync check failed" }, 500);
      }
    }

    if (url.pathname === "/doc-sync/resolve" && request.method === "POST") {
      if (!isAuthorized(request, env)) return new Response("Unauthorized", { status: 401, headers: baseHeaders });
      await ensureDocSyncTables(env);
      const body = await request.json().catch(() => null);
      const id = typeof body?.id === "string" ? body.id.trim() : "";
      const decision = body?.decision === "approve" ? "approve" : (body?.decision === "dismiss" ? "dismiss" : "");
      if (!id || !decision) return json({ error: "id and decision (approve|dismiss) are required" }, 400);

      const prop = await env.DB.prepare("SELECT * FROM doc_sync_proposals WHERE id = ?").bind(id).first();
      if (!prop) return json({ error: "Proposal not found" }, 404);

      if (decision === "approve") {
        const finalEntity = typeof body?.entity === "string" && body.entity.trim() ? body.entity.trim().slice(0, 160) : prop.entity;
        const finalCategory = typeof body?.category === "string" && body.category.trim() ? body.category.trim().slice(0, 100) : prop.category;
        const finalContent = typeof body?.proposed_content === "string" && body.proposed_content.trim()
          ? body.proposed_content.trim()
          : prop.proposed_content;

        if (prop.action === "REMOVE" && prop.target_id) {
          const beforeRow = await env.DB.prepare("SELECT * FROM kb_chunks WHERE id = ?").bind(prop.target_id).first();
          await deleteKbItem(prop.target_id, env);
          if (beforeRow) {
            await recordKbChangelog(env, {
              action: "REMOVE",
              source: "doc_sync",
              department: prop.department || beforeRow.department || "Pediatrics",
              target_id: prop.target_id,
              entity: prop.entity || beforeRow.entity,
              beforeRow,
              afterRow: null,
              reason: prop.reason || "Removed via Google Doc Sync",
            }).catch(() => { });
          }
        } else if ((prop.action === "ADD" || prop.action === "UPDATE") && finalContent) {
          let existing = null;
          if (prop.target_id) {
            existing = await env.DB.prepare("SELECT * FROM kb_chunks WHERE id = ?").bind(prop.target_id).first();
          }
          const itemId = prop.target_id || `peds_sync_${Date.now().toString(36)}`;
          let parsedRules = {};
          if (existing?.rules) {
            try { parsedRules = JSON.parse(existing.rules); } catch { }
          }
          await upsertKbItem({
            id: itemId,
            department: prop.department || existing?.department || "Pediatrics",
            category: finalCategory || existing?.category || "Special Operational Policies",
            entity: finalEntity || existing?.entity || itemId,
            keywords: existing?.keywords || "",
            content: finalContent,
            rules: parsedRules,
          }, env);
          const afterRow = await env.DB.prepare("SELECT * FROM kb_chunks WHERE id = ?").bind(itemId).first();
          await recordKbChangelog(env, {
            action: existing ? "UPDATE" : "ADD",
            source: "doc_sync",
            department: prop.department || existing?.department || "Pediatrics",
            target_id: itemId,
            entity: finalEntity || existing?.entity || itemId,
            beforeRow: existing,
            afterRow,
            reason: prop.reason || "Approved from Google Doc Sync",
          }).catch(() => { });
        }
      }

      const now = new Date().toISOString();
      await env.DB.prepare(
        "UPDATE doc_sync_proposals SET status = ?, resolved_at = ? WHERE id = ?"
      ).bind(decision === "approve" ? "approved" : "dismissed", now, id).run();

      return json({ status: decision === "approve" ? "approved" : "dismissed", id });
    }

    if (url.pathname.startsWith("/ecw-guides")) {
      return await handleEcwGuidesRequest(url, request, env, json);
    }

    return new Response("Aizer Health KB Engine Active", { headers: baseHeaders });
  },

  async scheduled(event, env, ctx) {
    const cairoHour = Number(
      new Intl.DateTimeFormat("en-US", {
        timeZone: "Africa/Cairo",
        hour: "numeric",
        hour12: false,
      }).format(new Date())
    );
    if (cairoHour === 13) {
      ctx.waitUntil((async () => {
        for (const dept of Object.keys(DOC_SYNC_SOURCES)) {
          await runGoogleDocSync(env, { force: false, department: dept }).catch(() => { });
        }
      })());
    }
  },
};

const DOC_SYNC_SOURCES = {
  "Internal Medicine": "https://docs.google.com/document/d/1xTFxPb3c-x5-h3nmx7l8RDJlfqIdIUTl8BT33iBLE80/export?format=txt",
  "Acute Care": "https://docs.google.com/document/d/1zF8Steh5BeujhphSk3xf5BhBdSl029BS9vE8AjPePss/export?format=txt",
  "Behavioral Health": "https://docs.google.com/document/d/1E83xHDXz-B_IDpI2vXnL8bCf8yol7n0NGcQZRp_KLps/export?format=txt",
  Dental: "https://docs.google.com/document/d/1pxnXt9ASkYmFwvUhAE9IBkeH5otR9pCCZS-HgEYWDJc/export?format=txt",
  Pediatrics: "https://docs.google.com/document/d/1D29Jcm5n3tYHSBRWJHNj16H_NRDlDsD8w1NKfqTlHEM/export?format=txt",
  Podiatry: "https://docs.google.com/document/d/1niowNAqpEGH8dGnCWlc52pzaHg9k9iO8k1h63zmjLfk/export?format=txt",
  Vision: "https://docs.google.com/document/d/1AbDHrI8CT1V8_XoAYidt1rRJOqcJ_AL29PVkQ40cJI0/export?format=txt",
  "Women's Health": "https://docs.google.com/document/d/13bWHM9AyJ4n4gQ2Hu8yKfahGlprBxJTXsYkN0lCKsxI/export?format=txt",
};

async function upsertKbItem(item, env) {
  const dept = item.department || "Internal Medicine";
  const category = item.category || "Special Operational Policies";
  const keywordsArr = Array.isArray(item.keywords)
    ? item.keywords
    : String(item.keywords || "").split(",").map((k) => k.trim()).filter(Boolean);
  const keywordsStr = keywordsArr.join(", ");
  const rulesStr = JSON.stringify(item.rules && typeof item.rules === "object" ? item.rules : {});

  await env.DB.batch([
    env.DB.prepare("DELETE FROM kb_chunks WHERE id = ?").bind(item.id),
    env.DB.prepare("DELETE FROM kb_fts WHERE id = ?").bind(item.id),
    env.DB.prepare(
      "INSERT INTO kb_chunks (id, department, category, entity, keywords, content, rules) VALUES (?, ?, ?, ?, ?, ?, ?)"
    ).bind(item.id, dept, category, item.entity, keywordsStr, item.content, rulesStr),
    env.DB.prepare(
      "INSERT INTO kb_fts (id, department, category, entity, keywords, content) VALUES (?, ?, ?, ?, ?, ?)"
    ).bind(item.id, dept, category, item.entity, keywordsStr, item.content),
  ]);

  const textToEmbed = `[${dept}] ${category} - ${item.entity}. Keywords: ${keywordsStr}. ${item.content}`;
  const emb = await env.AI.run("@cf/baai/bge-small-en-v1.5", { text: [textToEmbed] });
  await env.VECTORIZE.upsert([{
    id: item.id,
    values: emb.data[0],
    metadata: { department: dept, category, entity: item.entity },
  }]);
}

async function deleteKbItem(id, env) {
  await env.DB.batch([
    env.DB.prepare("DELETE FROM kb_chunks WHERE id = ?").bind(id),
    env.DB.prepare("DELETE FROM kb_fts WHERE id = ?").bind(id),
  ]);
  await env.VECTORIZE.deleteByIds([id]);
}

async function ensureDocSyncTables(env) {
  await env.DB.batch([
    env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS doc_sync_runs (id TEXT PRIMARY KEY, department TEXT DEFAULT 'Pediatrics', doc_hash TEXT, status TEXT NOT NULL, proposal_count INTEGER DEFAULT 0, summary TEXT, created_at TEXT NOT NULL)"
    ),
    env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS doc_sync_proposals (id TEXT PRIMARY KEY, run_id TEXT NOT NULL, department TEXT DEFAULT 'Pediatrics', action TEXT NOT NULL, target_id TEXT, entity TEXT NOT NULL, category TEXT, current_content TEXT, proposed_content TEXT, reason TEXT, affects_tree INTEGER DEFAULT 0, affects_qa INTEGER DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL, resolved_at TEXT)"
    ),
  ]);
  await env.DB.prepare("ALTER TABLE doc_sync_runs ADD COLUMN department TEXT DEFAULT 'Pediatrics'").run().catch(() => { });
  await env.DB.prepare("ALTER TABLE doc_sync_proposals ADD COLUMN department TEXT DEFAULT 'Pediatrics'").run().catch(() => { });
}

async function ensureKbChangelogTable(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS kb_changelog (id TEXT PRIMARY KEY, action TEXT NOT NULL, source TEXT NOT NULL, department TEXT NOT NULL, target_id TEXT NOT NULL, entity TEXT NOT NULL, before_json TEXT, after_json TEXT, reason TEXT, created_at TEXT NOT NULL, reverted_at TEXT)"
  ).run();
}

async function recordKbChangelog(env, entry) {
  await ensureKbChangelogTable(env);
  const id = `chg_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  const now = new Date().toISOString();
  await env.DB.prepare(
    "INSERT INTO kb_changelog (id, action, source, department, target_id, entity, before_json, after_json, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(
    id,
    String(entry.action || "UPDATE"),
    String(entry.source || "admin_edit"),
    String(entry.department || "Internal Medicine"),
    String(entry.target_id || ""),
    String(entry.entity || entry.target_id || "").slice(0, 160),
    entry.beforeRow ? JSON.stringify(entry.beforeRow) : null,
    entry.afterRow ? JSON.stringify(entry.afterRow) : null,
    String(entry.reason || "").slice(0, 300),
    now
  ).run();
}

function computeDocLineDiff(prevText, nextText) {
  const prevSet = new Set(String(prevText || "").split("\n").map((l) => l.trim()).filter((l) => l.length >= 4));
  const nextLines = String(nextText || "").split("\n").map((l) => l.trim()).filter((l) => l.length >= 4);
  const added = [];
  for (const l of nextLines) {
    if (!prevSet.has(l) && !added.includes(l)) added.push(l);
  }
  return added.slice(0, 120);
}

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function splitDocIntoChunks(docText, maxLen = 7500) {
  const blocks = String(docText || "").split(/\r?\n_{3,}\r?\n|\r?\n{2,}/).map((b) => b.trim()).filter(Boolean);
  const chunks = [];
  let cur = "";
  for (const b of blocks) {
    if ((cur + "\n\n" + b).length > maxLen && cur) {
      chunks.push(cur);
      cur = b;
    } else {
      cur = cur ? `${cur}\n\n${b}` : b;
    }
  }
  if (cur) chunks.push(cur);
  return chunks;
}

function extractProviderDocBlock(card, docText) {
  const entity = String(card.entity || "").replace(/,\s*(MD|DO|PA|NP|DNP|IBCLC).*$/i, "").trim();
  const parts = entity.replace(/^Dr\.?\s+/i, "").split(/\s+/).filter((w) => w.length >= 3);
  if (parts.length === 0) return "";
  const lastName = parts[parts.length - 1];
  const fullNameRe = new RegExp(`(?:^|\\t|\\n)(?:Dr\\.?\\s+)?[^\\n]{0,30}${lastName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`, "i");
  const m = fullNameRe.exec(docText);
  if (!m) return "";
  const start = m.index;
  const rest = docText.slice(start + 10);
  // Stop at the next provider row ("\tDr." or "\nDr.") or horizontal rule
  const nextBreak = rest.search(/\n_{3,}|\n\t?Dr\.\s+[A-Z]/);
  const end = nextBreak > 0 ? Math.min(start + 10 + nextBreak, start + 1400) : start + 1200;
  return docText.slice(start, end).trim();
}

async function runGeminiSyncAudit(dept, docText, kbCards, env, addedLines = []) {
  if (!env.GEMINI_API_KEY) {
    throw new Error("GEMINI_API_KEY secret is not configured on Worker");
  }
  const compactCards = (kbCards || []).map((c) => ({
    id: c.id,
    entity: c.entity,
    category: c.category,
    content: c.content,
  }));

  const diffBlock = Array.isArray(addedLines) && addedLines.length > 0
    ? `\nNEWLY ADDED / MODIFIED LINES SINCE LAST SYNC (${addedLines.length} lines — CHECK EVERY ONE OF THESE CAREFULLY):\n${addedLines.join("\n")}\n`
    : "";

  const docSlices = docText.length > 15000
    ? [docText.slice(0, 16000), docText.slice(13500)]
    : [docText];

  const allProposals = [];
  const seen = new Set();

  for (let idx = 0; idx < docSlices.length; idx++) {
    const sliceText = docSlices[idx];
    const sliceLabel = docSlices.length > 1 ? ` (PART ${idx + 1}/${docSlices.length})` : "";
    const prompt = `You are auditing the ${dept} Knowledge Base against the official ${dept} Google Doc SOP.
Compare the GOOGLE DOC${sliceLabel} below against ALL EXISTING KB CARDS JSON.

CRITICAL RULES:
1. Report ONLY real factual mismatches: missing clinical/scheduling rules, missing blood work/lab/order rules, missing provider restrictions or procedures, changed phone/ext/fax numbers, changed hours/days/shifts, changed slot durations, changed routing queues/staff (e.g. Marisa Kraft / Jeannette Alcantara), or added/removed providers or visit types.
2. IGNORE raw Google Doc table headers and template boilerplate (such as "Provider Name", "Credentials & Hospital", "Acceptance Status", "Exact Inbound Instructions", "Exact Scheduling Instructions", "Exact Staff Instructions", "Document all relevant information").
3. IGNORE minor phrasing differences if the exact same fact/rule is already covered in the card.
4. For every UPDATE or ADD, format "proposed_content" cleanly as one concise "Topic Label: rule details." per line separated by "\\n" (never raw unformatted doc fragments). Preserve all existing accurate rules in the card and merge in the missing/updated ones.
5. NEVER return an empty "proposed_content" for UPDATE or ADD — it MUST contain the complete updated card text. Use ONLY standard categories: "Visit Types", "Core Scheduling Rules", "Directory & Locations", "Nurse & Lab Services", "Telephone Encounter (TE) Routing", "Referrals & Prior Authorizations", "Special Operational Policies", "Primary Care Provider", or "Specialist Provider".

Return STRICT JSON only:
{"proposals":[{"action":"UPDATE|ADD|REMOVE","target_id":"existing card id or empty string for ADD","entity":"card title","category":"card category","proposed_content":"clean newline-separated Topic: rule. lines","reason":"short 1-sentence explanation of the exact mismatch","affects_tree":false,"affects_qa":false}]}
If everything in this doc section is already accurately covered, return {"proposals":[]}.
${idx === 0 ? diffBlock : ""}
EXISTING KB CARDS (${compactCards.length} cards):
${JSON.stringify(compactCards)}

OFFICIAL ${dept.toUpperCase()} GOOGLE DOC${sliceLabel}:
${sliceText}`;

    const models = ["gemini-2.5-flash", "gemini-flash-latest", "gemini-3.5-flash-lite"];
    let data = null;
    let lastErr = "Gemini API request failed";
    for (const model of models) {
      const res = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-goog-api-key": env.GEMINI_API_KEY,
          },
          body: JSON.stringify({
            contents: [{ parts: [{ text: prompt }] }],
            generationConfig: {
              responseMimeType: "application/json",
              temperature: 0.1,
            },
          }),
        }
      );
      data = await res.json().catch(() => null);
      if (res.ok) {
        lastErr = null;
        break;
      }
      lastErr = data?.error?.message || `Gemini API HTTP ${res.status}`;
      if (res.status !== 429 && res.status !== 503 && res.status < 500) {
        break;
      }
    }
    if (lastErr) {
      throw new Error(lastErr);
    }
    const raw = data?.candidates?.[0]?.content?.parts?.[0]?.text || "";
    const match = raw.match(/\{[\s\S]*\}/);
    if (!match) continue;
    try {
      const parsed = JSON.parse(match[0]);
      const list = Array.isArray(parsed?.proposals) ? parsed.proposals : [];
      for (const p of list) {
        const k = `${p.action}::${p.target_id || p.entity}`;
        if (!seen.has(k)) {
          seen.add(k);
          allProposals.push(p);
        }
      }
    } catch { }
  }
  return allProposals;
}

async function runWorkersAiJson(prompt, env) {
  const runModel = async (model) => env.AI.run(model, {
    messages: [
      { role: "system", content: "You are a strict medical SOP auditor. Return valid JSON only. Never invent rules." },
      { role: "user", content: prompt },
    ],
    max_tokens: 1200,
    temperature: 0.1,
  });

  try {
    let aiRes;
    try {
      aiRes = await runModel("@cf/meta/llama-3.3-70b-instruct-fp8-fast");
    } catch {
      aiRes = await runModel("@cf/meta/llama-3.1-8b-instruct");
    }
    const raw = String(aiRes?.response || "").trim();
    const match = raw.match(/\{[\s\S]*\}/);
    if (!match) return [];
    const parsed = JSON.parse(match[0]);
    return Array.isArray(parsed?.proposals) ? parsed.proposals : [];
  } catch {
    return [];
  }
}

async function compareProviderBatchWithAI(pairs, env) {
  const prompt = `Compare each EXISTING KB CARD against its OFFICIAL GOOGLE DOC ENTRY below.
Look carefully for ANY missing rule, missing bullet (e.g. age limits, procedures like Moloscum/pandas, days/hours, exceptions), or changed fact.
Ignore minor wording differences, but DO report any missing rule or changed detail.

Return STRICT JSON only:
{"proposals":[{"action":"UPDATE","target_id":"card id","entity":"card entity","category":"card category","proposed_content":"complete updated card content merging existing rules + new/changed rules from Google Doc, formatted as one clear 'Topic Label: rule details.' per line separated by \\n","reason":"exact missing or changed rule(s)","affects_tree":false,"affects_qa":false}]}
If all cards match their Google Doc entry completely, return {"proposals":[]}.

PAIRS TO AUDIT:
${pairs.map((p, idx) => `--- PAIR ${idx + 1} ---
CARD ID: ${p.card.id}
CARD ENTITY: ${p.card.entity}
CARD CATEGORY: ${p.card.category}
EXISTING KB CONTENT:
${p.card.content}

OFFICIAL GOOGLE DOC ENTRY:
${p.docBlock}`).join("\n\n")}`;

  return runWorkersAiJson(prompt, env);
}

async function compareChunkWithWorkersAI(chunkText, kbCards, env) {
  const chunkLower = chunkText.toLowerCase();
  const scoredCards = kbCards
    .map((c) => {
      const tokens = `${c.entity} ${c.category}`.toLowerCase().split(/[^a-z0-9]+/).filter((t) => t.length >= 3);
      let hits = 0;
      for (const t of tokens) if (chunkLower.includes(t)) hits++;
      return { c, hits };
    })
    .sort((a, b) => b.hits - a.hits)
    .slice(0, 12)
    .map((x) => ({
      id: x.c.id,
      entity: x.c.entity,
      category: x.c.category,
      content: String(x.c.content || "").slice(0, 1400),
    }));

  const prompt = `You are auditing a Pediatrics clinic Knowledge Base against the latest official Google Doc SOP.
Compare the GOOGLE DOC SECTION below with the EXISTING KB CARDS JSON.
Report EVERY factual mismatch, missing bullet, missing sentence, changed phone/ext, changed hours/days, changed routing queue, changed age/cutoff/duration, added rule/provider, or removed rule/provider. Do not skip small bullets.

Return STRICT JSON only (no markdown):
{"proposals":[{"action":"UPDATE|ADD|REMOVE","target_id":"existing card id or empty for ADD","entity":"card title","category":"card category","proposed_content":"full updated card content if UPDATE/ADD (formatted as one clear 'Topic Label: rule details.' per line separated by \\n), or empty if REMOVE","reason":"exact missing or changed rule(s)","affects_tree":false,"affects_qa":false}]}
If every single rule in this section is already covered in EXISTING KB CARDS, return {"proposals":[]}.

EXISTING KB CARDS:
${JSON.stringify(scoredCards)}

GOOGLE DOC SECTION:
${chunkText}`;

  return runWorkersAiJson(prompt, env);
}

function findUncoveredDocLines(docText, kbCards) {
  const stop = new Set([
    "the", "and", "for", "with", "that", "this", "from", "only", "will", "are", "was", "were", "have", "has", "not", "but", "can", "all", "any", "when", "where", "who", "what", "how", "into", "than", "then", "also", "may", "must", "does", "should", "always", "never", "make", "sure", "check", "book", "visit", "visits", "patient", "patients", "provider", "providers", "pediatrics", "aizer", "health", "guidelines", "rules", "specific", "scheduling", "languages", "credentials", "hospital", "name", "english", "yiddish", "spanish", "hebrew"
  ]);
  const headerIgnore = /^(provider name|credentials\s*&?\s*hospital|languages|specific scheduling guidelines\s*&?\s*rules|_+|\*+)$/i;

  const cardTexts = (kbCards || []).map((c) => ({
    card: c,
    lower: `${c.entity || ""} ${c.category || ""} ${c.keywords || ""} ${c.content || ""}`.toLowerCase(),
  }));
  const fullKbLower = cardTexts.map((x) => x.lower).join("\n");

  const rawLines = String(docText || "")
    .split(/\r?\n/)
    .map((l) => l.replace(/^[\t*•\-–—\s]+/, "").trim())
    .filter((l) => l.length >= 12 && !headerIgnore.test(l));

  const uncovered = [];
  for (const line of rawLines) {
    const tokens = line
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => (t.length >= 4 || /^\d+$/.test(t)) && !stop.has(t));
    if (tokens.length < 2) continue;

    // Check if ALL key tokens appear in the full KB somewhere, AND check best single-card match
    let bestCard = null;
    let bestRatio = 0;
    for (const ct of cardTexts) {
      let hits = 0;
      for (const t of tokens) if (ct.lower.includes(t)) hits++;
      const ratio = hits / tokens.length;
      if (ratio > bestRatio) {
        bestRatio = ratio;
        bestCard = ct.card;
      }
    }
    const missingFromEntireKb = tokens.filter((t) => !fullKbLower.includes(t));
    if (bestRatio < 0.65 || missingFromEntireKb.length > 0) {
      uncovered.push({
        line,
        bestCard,
        bestRatio,
        missingTokens: missingFromEntireKb,
      });
    }
  }
  return uncovered;
}

async function runGoogleDocSync(env, { force = false, department = "Pediatrics" } = {}) {
  await ensureDocSyncTables(env);
  const dept = DOC_SYNC_SOURCES[department] ? department : "Pediatrics";
  const exportUrl = DOC_SYNC_SOURCES[dept];
  const now = new Date().toISOString();
  const runId = `sync_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;

  const res = await fetch(exportUrl, { redirect: "follow" });
  if (!res.ok) {
    await env.DB.prepare(
      "INSERT INTO doc_sync_runs (id, department, doc_hash, status, proposal_count, summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
    ).bind(runId, dept, "", "error", 0, `${dept} Google Doc fetch failed: HTTP ${res.status}`, now).run();
    return { status: "error", error: `${dept} Google Doc fetch failed: HTTP ${res.status}` };
  }

  const rawText = await res.text();
  const normalized = rawText.replace(/\r\n/g, "\n").trim();
  const docHash = await sha256Hex(normalized);

  const hashKey = `gdoc_sync_last_hash::${dept}`;
  const prevRow = await env.DB.prepare("SELECT value FROM app_settings WHERE key = ?").bind(hashKey).first();
  if (!force && prevRow?.value === docHash) {
    await env.DB.prepare(
      "INSERT INTO doc_sync_runs (id, department, doc_hash, status, proposal_count, summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
    ).bind(runId, dept, docHash, "unchanged", 0, `${dept} Google Doc unchanged since last check.`, now).run();
    return { status: "unchanged", department: dept, docHash, proposalCount: 0, runId };
  }

  const { results: kbCards } = await env.DB.prepare(
    "SELECT id, department, category, entity, keywords, content, rules FROM kb_chunks WHERE department = ?"
  ).bind(dept).all();
  const cardMap = new Map((kbCards || []).map((c) => [c.id, c]));

  const allProposals = [];
  const collectProposals = (found) => {
    for (const p of found) {
      const action = String(p?.action || "").toUpperCase();
      if (!["ADD", "UPDATE", "REMOVE"].includes(action)) continue;
      if (!p?.entity && !p?.target_id) continue;
      const targetId = typeof p.target_id === "string" ? p.target_id.trim() : "";
      const existing = targetId ? cardMap.get(targetId) : null;
      const proposedText = String(p.proposed_content || "").trim();
      if ((action === "UPDATE" || action === "ADD") && !proposedText) continue;
      if (action === "UPDATE" && existing && existing.content.trim() === proposedText) continue;
      allProposals.push({
        action,
        target_id: targetId,
        entity: String(p.entity || existing?.entity || targetId).slice(0, 160),
        category: String(p.category || existing?.category || "Special Operational Policies").slice(0, 100),
        current_content: existing?.content || "",
        proposed_content: String(p.proposed_content || "").trim(),
        reason: String(p.reason || "Mismatch detected with Google Doc SOP").slice(0, 300),
        affects_tree: p.affects_tree ? 1 : 0,
        affects_qa: p.affects_qa ? 1 : 0,
      });
    }
  };

  const found = await runGeminiSyncAudit(dept, normalized, kbCards || [], env);
  collectProposals(found);

  // Deduplicate by action + target_id/entity and replace old pending proposals from prior runs
  const seen = new Set();
  const deduped = [];
  for (const p of allProposals) {
    const key = `${p.action}::${p.target_id || p.entity}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(p);
  }

  await env.DB.prepare("DELETE FROM doc_sync_proposals WHERE status = 'pending'").run();
  for (let i = 0; i < deduped.length; i++) {
    const p = deduped[i];
    const propId = `prop_${Date.now().toString(36)}_${i}`;
    await env.DB.prepare(
      "INSERT INTO doc_sync_proposals (id, run_id, action, target_id, entity, category, current_content, proposed_content, reason, affects_tree, affects_qa, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)"
    ).bind(
      propId, runId, p.action, p.target_id, p.entity, p.category,
      p.current_content, p.proposed_content, p.reason, p.affects_tree, p.affects_qa, now
    ).run();
  }

  await env.DB.prepare(
    "INSERT INTO app_settings (key, value, updated_at) VALUES ('gdoc_sync_last_hash', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at"
  ).bind(docHash, now).run();

  const summary = deduped.length
    ? `Found ${deduped.length} proposed update(s) across ${chunks.length} doc sections.`
    : `Checked ${chunks.length} doc sections — KB matches Google Doc.`;

  await env.DB.prepare(
    "INSERT INTO doc_sync_runs (id, doc_hash, status, proposal_count, summary, created_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(runId, docHash, deduped.length ? "changes_found" : "matched", deduped.length, summary, now).run();

  return {
    status: deduped.length ? "changes_found" : "matched",
    docHash,
    proposalCount: deduped.length,
    summary,
    runId,
  };
}

const BACKEND_QA_BANK = [
  {
    id: "qa_clinic_phone",
    department: "All",
    tag: "Aizer Health Directory",
    keywords: "our phone number clinic main call contact telephone",
    answer: "Aizer Health Main Phone: 845-782-3242 | Pediatrics Fax: 845-782-2145.",
  },
  {
    id: "qa_clinic_fax",
    department: "All",
    tag: "Pediatrics Directory",
    keywords: "fax number pediatrics",
    answer: "Pediatrics Fax: 845-782-2145.",
  },
  {
    id: "qa_locations_addresses",
    department: "All",
    tag: "Clinic Locations & Addresses",
    keywords: "address location where forest bakertown blooming grove directions",
    answer: "Locations — Forest Rd (FR): 49 Forest Rd. (Shopping Center) | Bakertown (BKT): 48 Bakertown Rd. (Business Center) | Blooming Grove: 1200 Route 208, Blooming Grove.",
  },
  {
    id: "qa_peds_hours",
    department: "Pediatrics",
    tag: "Clinic Hours & Days Open",
    keywords: "hours open closed sunday friday weekend days",
    answer: "Forest Rd (FR) is Open All Days (including Friday & Sunday). Bakertown (BKT) and Blooming Grove are Closed Friday–Sunday.",
  },
  {
    id: "qa_medical_records",
    department: "All",
    tag: "Medical Records & Letters",
    keywords: "medical records proof of address letter email amy arwa ext 2100",
    answer: "Medical Records & Proof of Address Letters: medicalrecords@aizerhealth.org (Arwa 'Amy' Adel at Ext. 2100).",
  },
  {
    id: "qa_propio_translation",
    department: "All",
    tag: "Translation / Interpreter Line",
    keywords: "translation interpreter language propio spanish yiddish phone",
    answer: "Propio Translation Phone: 845-478-1090. For Spanish-speaking Pediatrics callers needing a nurse, warm-transfer to Jeannette Alcantara (Ext. 1710) when available.",
  },
  {
    id: "qa_stat_abnormal_labs",
    department: "Pediatrics",
    tag: "Stat Abnormal Lab (Call Sherri Ext. 1800)",
    keywords: "stat abnormal lab results bilirubin labcorp sherri ext 1800 book handle critical",
    answer: "Stat Abnormal Lab (e.g., LabCorp Bilirubin): Do NOT book an appointment or create a TE — immediately call Sherri in the Lab at Ext. 1800 (always answered).",
  },
  {
    id: "qa_phone_greeting",
    department: "All",
    tag: "Phone Etiquette & Verification",
    keywords: "greeting script answer phone rings verify dob name",
    answer: "Answer within 3 rings ('Thank you for calling Aizer Health, this is [Name], how can I help you?') and verify patient name + DOB before opening charts.",
  },
  {
    id: "qa_walkin_policy",
    department: "Pediatrics",
    tag: "Walk-In Policy",
    keywords: "walk in walk-in walkins sick physical pre-op specialty",
    answer: "Walk-Ins are accepted for SICK VISITS ONLY — never for Physical Exams, Pre-Ops, or Specialty visits.",
  },
  {
    id: "qa_hipaa_voicemail",
    department: "All",
    tag: "HIPAA & Voicemail Policy",
    keywords: "voicemail message hipaa parent father confirm",
    answer: "May confirm appointments with a household parent (including father). NEVER leave sensitive clinical details in voicemails — state ONLY: (1) Office location, (2) Provider name, (3) Date & time.",
  },
  {
    id: "qa_nb_pe_cutoff",
    department: "Pediatrics",
    tag: "Newborn Physical Cutoff",
    keywords: "newborn physical cutoff weeks age 7 weeks nb pe",
    answer: "eCW recognizes Newborn Physical (NB PE) up to 7 weeks. At 7 weeks or older, book a regular Physical Exam (PE).",
  },
  {
    id: "qa_pe_duration",
    department: "Pediatrics",
    tag: "Physical Exam Duration",
    keywords: "pe duration minutes how long physical exam 10 20 30",
    answer: "PE Duration: Under 1 year = 10 min (Dr. Polinger = 5 min for NB PE, 10 min < 2 yrs); 1 year and older = 20 min; New patients / special-needs / Spanish NP = 30 min.",
  },
  {
    id: "qa_pe_milestones",
    department: "Pediatrics",
    tag: "Physical Exam (PE) Frequency & Milestones",
    keywords: "physical exam frequency milestones schedule how often birth 6 weeks 2 months 3 months 30 months head start 3 21 annually managed care birthday",
    answer: "PE Frequency & Milestones: Birth–6 wks = NB PE (3–5 days, 1 mo) | 6 wks–6 mos = every 2 mos (2, 4, 6 mos) | 6 mos–2 yrs = every 3 mos (9, 12, 15, 18, 24 mos) | 2.5 yrs (30 mos) = Head Start as needed | Age 3–21 = annually (Managed Care early exception: had birthday + last PE >= 6 mos ago).",
  },
  {
    id: "qa_sibling_cap",
    department: "Pediatrics",
    tag: "Sibling Physical Cap",
    keywords: "siblings how many max physicals family double book",
    answer: "Physicals are capped at a strict maximum of 3 siblings at a time. Double-booking is allowed for sick visits only (max 8–9 patients/hour).",
  },
  {
    id: "qa_wic_form",
    department: "Pediatrics",
    tag: "WIC Form Request",
    keywords: "wic form hemo ov te",
    answer: "WIC Form Request: Book as OV with reason HEMO, OR send TE to Peds Telephone Encounter queue.",
  },
  {
    id: "qa_nys_med_form",
    department: "Pediatrics",
    tag: "NYS Medication Auth Form",
    keywords: "nys medication authorization school form nurse te",
    answer: "NYS Medication Authorization Form: Create a TE and route to Nursing Team with medication name, parent instructions, and return destination.",
  },
  {
    id: "qa_form_dropoff",
    department: "Pediatrics",
    tag: "Forms Drop-Off & Turnaround",
    keywords: "forms drop off turnaround 48 hours early head start bin",
    answer: "Check chart for up-to-date PE/immunizations first; front desk delivers completed parent forms to the West Nursing Station bin (48-hour turnaround; nurse calls when ready).",
  },
  {
    id: "qa_med_refill",
    department: "Pediatrics",
    tag: "Medication Refill Requests",
    keywords: "medication refill rx prescription controlled adderall weight",
    answer: "Medication Refills: Route TE to PEDS Encounters queue, verify PE is up to date, copy exact drug name & prescribing MD, tag HIGH PRIORITY if out (controlled meds require a weight check every 3 months).",
  },
  {
    id: "qa_infant_fever",
    department: "Pediatrics",
    tag: "Infant Fever <= 6 Weeks",
    keywords: "infant baby fever 100.5 6 weeks newborn urgent er",
    answer: "Infant Fever <= 6 weeks (>= 100.5F): Immediate ER / Triage Nurse escalation — do NOT book a routine slot without clinical triage.",
  },
  {
    id: "qa_insurance_uhc",
    department: "Pediatrics",
    tag: "Insurance & Check-In",
    keywords: "insurance uhc united healthcare cooper gottlieb copay check in",
    answer: "At Check-In: verify name, DOB, address, provider, visit type, active insurance (Dr. Cooper & Dr. Gottlieb do NOT accept UHC), review eCW Billing Alerts, collect copay, mark arrived.",
  },
  {
    id: "qa_book_nb_pe",
    department: "Pediatrics",
    tag: "Book Newborn Physical (NB PE <= 7 wks)",
    keywords: "book newborn physical nb pe 7 weeks polinger frommer chart family",
    answer: "Newborn Physical (NB PE <= 7 wks): Book as NB PE (Dr. Polinger 5m Wed; Dr. Frommer 20m Thu; others convert regular PE to NB PE). At >= 7 wks book regular PE. Verify child/parent chart and write 'NB PE, #Lab ID number, delivery hospital' in eCW.",
  },
  {
    id: "qa_book_blood_work",
    department: "Pediatrics",
    tag: "Blood Work / Culture (Peds Lab)",
    keywords: "book blood work culture lab peds nursing marisa kraft jeannette alcantara order direct schedule",
    answer: "Blood Work / Labs: Make sure there is a blood work order on the chart first, then soft-transfer or send a TE to Marisa Kraft (Sun 9 AM–5 PM, Mon–Thu 12 PM–8 PM) or Jeannette Alcantara (Mon–Thu 9 AM–4 PM, Fri 9 AM–2 PM) for scheduling. Do NOT directly book in eCW.",
  },
  {
    id: "qa_book_vaccines_routine",
    department: "Pediatrics",
    tag: "Book Routine Vaccines / Shots",
    keywords: "book routine vaccines shots immunizations pe required marisa kraft nursing",
    answer: "Routine Vaccines / Shots: Do NOT directly book in eCW. Verify PE is up to date first, then route TE to PEDS Marisa Kraft / Nursing Inquiries so nurses verify orders.",
  },
  {
    id: "qa_book_flu_rsv_shots",
    department: "Pediatrics",
    tag: "Book Flu / RSV / Allergy / Antibiotic Shot",
    keywords: "book flu rsv allergy antibiotic shot injection pe exempt monitoring 30",
    answer: "Flu / RSV / Allergy / Antibiotic Shots: Do NOT directly book in eCW — route to Nursing Inquiries / PEDS Marisa Kraft. PE is NOT required (exempt); requires 30-min post-shot monitoring.",
  },
  {
    id: "qa_book_peds_specialist",
    department: "Pediatrics",
    tag: "Book Pediatric Specialist",
    keywords: "book pediatric specialist hayley live transfer te referral pe",
    answer: "Pediatric Specialist Booking: Verify active referral and up-to-date PE, then transfer the caller LIVE to Hayley. NEVER assign or route TEs directly to specialists.",
  },
  {
    id: "qa_book_peds_cardiology",
    department: "Pediatrics",
    tag: "Book Pediatric Cardiology (Dr. Cooper)",
    keywords: "book pediatric cardiology cardiologist cooper hayley uhc thursday forest",
    answer: "Pediatric Cardiology (Dr. Rubin S. Cooper): 1st Thu at 49 Forest Rd (FR), 30-min slot. Requires active referral + up-to-date PE (NO UHC; MVP only with secondary Medicaid). Transfer booking call LIVE to Hayley (never assign TEs).",
  },
  {
    id: "qa_book_peds_pulmonology",
    department: "Pediatrics",
    tag: "Book Pediatric Pulmonology (Krishnan / Welter)",
    keywords: "pediatric pulmonology pulmonologist krishnan welter tuesday hayley",
    answer: "Pediatric Pulmonology: Dr. Krishnan (1 Tue/mo, 40m NP / 30m FU) or Dr. Welter (2nd Tue, 60m NP / 40m FU). Requires active referral + up-to-date PE; transfer booking call LIVE to Hayley (never assign TEs).",
  },
  {
    id: "qa_book_peds_allergy",
    department: "Pediatrics",
    tag: "Book Pediatric Allergy (Hochfelder / Siegel)",
    keywords: "book pediatric allergy allergist hochfelder siegel food challenge hayley",
    answer: "Pediatric Allergy (Dr. Hochfelder / Dr. Siegel): Monthly, 30-min slots (1st hour reserved strictly for Food Challenge; no double-booking without MD + Hayley approval). Requires active referral + up-to-date PE; transfer LIVE to Hayley.",
  },
  {
    id: "qa_book_peds_rheumatology",
    department: "Pediatrics",
    tag: "Book Pediatric Rheumatology (Dr. Gottlieb)",
    keywords: "book pediatric rheumatology rheumatologist gottlieb uhc hayley tuesday",
    answer: "Pediatric Rheumatology (Dr. Beth Gottlieb): 1st Tue, 40m NP / 20m FU (follow-ups prioritized). Requires active referral + up-to-date PE (does NOT accept UHC). Transfer booking call LIVE to Hayley (never assign TEs).",
  },
  {
    id: "qa_book_peds_ent",
    department: "Pediatrics",
    tag: "Book Pediatric ENT (DeSerres / Lando)",
    keywords: "book pediatric ent deserres lando sibling hayley",
    answer: "Pediatric ENT Visit (Dr. DeSerres 1st Tue / Dr. Lando 3rd Wed, 20-min slots): Requires active referral + up-to-date PE (sibling double-booking allowed; outside referrals need MD approval). Transfer booking call LIVE to Hayley.",
  },
  {
    id: "qa_book_ent_nutrition_referral",
    department: "Pediatrics",
    tag: "ENT or Nutritionist Referral",
    keywords: "book ent nutritionist nutrition referral hayley newton te pe",
    answer: "ENT or Nutritionist Referral: Verify Physical Exam (PE) is up to date, then send a TE to Hayley Newton with requested specialty, parent call-back number, and PE confirmation.",
  },
  {
    id: "qa_book_general_referral",
    department: "Pediatrics",
    tag: "General Specialist Referral",
    keywords: "book general specialist referral anisa azeez te pe",
    answer: "General Specialist Referral: Verify Physical Exam (PE) is up to date, then send a TE to Anisa Azeez (Referral Specialist) with requested specialty, parent call-back number, and PE confirmation.",
  },
  {
    id: "qa_book_digital_imaging",
    department: "Pediatrics",
    tag: "Digital Imaging / X-Ray Order",
    keywords: "book digital imaging xray x-ray order marisa kraft te pe",
    answer: "Digital Imaging / X-Ray Order: Verify PE is up to date; do NOT schedule imaging slots directly — send a TE to PEDS Marisa Kraft with parent call-back number and PE confirmation.",
  },
  {
    id: "qa_book_forms",
    department: "Pediatrics",
    tag: "PE / School / WIC / Early Head Start Forms",
    keywords: "book pe school early head start wic medication form drop off alexa puccini",
    answer: "Forms Handling: Check chart for UTD PE/immunizations first. Standard PE forms -> Alexa Puccini or Peds TE Inbox; Early Head Start -> Peds TE Inbox ONLY; WIC -> OV (HEMO) or Peds TE Queue; drop-off -> West Nursing Bin (48h turnaround).",
  },
  {
    id: "qa_book_lactation",
    department: "Pediatrics",
    tag: "Book Lactation (Maria Riley / PCP)",
    keywords: "book lactation prenatal postpartum maria riley tuesday pcp baby",
    answer: "Lactation Consult: Route to Maria Riley first (Tue 9:00 AM–4:30 PM, 1-hour OV) or 30-min PCP OV if insisted (never delay for overdue PE; 15-min late = reschedule). Postpartum: baby MUST accompany mother & do not feed 2–3h prior.",
  },
  {
    id: "qa_vision_optical",
    department: "Vision",
    tag: "Local Optical Directory",
    keywords: "optical aizer ctrue hoffmans phone glasses frames bakertown",
    answer: "Local Optical Stores — Aizer Optical (Bakertown on-site): 845-517-1902 | Ctrue Optical: 845-367-6090 | Hoffmans Optical: 845-250-1155.",
  },
  {
    id: "qa_vision_selfpay",
    department: "Vision",
    tag: "Vision Self-Pay & Scope",
    keywords: "self pay self-pay 100 cost price optometry ophthalmology surgery",
    answer: "Vision Self-Pay is fixed at $100. We are an Optometry-only practice (no Ophthalmology/surgery in-house).",
  },
  {
    id: "qa_vision_contacts_vt",
    department: "Vision",
    tag: "Services Not Provided",
    keywords: "contact lenses contacts vision therapy ahava rambam",
    answer: "We do NOT fit/dispense Contact Lenses and do NOT offer Vision Therapy in-house (refer Vision Therapy to Ahava Medical or Rambam Health Care Campus).",
  },
  {
    id: "qa_vision_transport",
    department: "Vision",
    tag: "Medicaid Transportation (Vision)",
    keywords: "transportation medicaid 72 hours doaa kevin",
    answer: "Vision Medicaid Transportation requires active Medicaid and must be requested >= 72 hours (3 business days) prior — send a TE to Doaa El Tahir or Kevin.",
  },
  {
    id: "qa_podiatry_location",
    department: "Podiatry",
    tag: "Podiatry Location & Check-In",
    keywords: "podiatry address location monroe 49 forrest 3rd floor arrive early",
    answer: "Podiatry is at Monroe Facility — 49 Forrest Road, 3rd Floor, Monroe, NY. Check in on the main floor first, then go to the 3rd floor (instruct patients to arrive 10 minutes early).",
  },
  {
    id: "qa_podiatry_slots",
    department: "Podiatry",
    tag: "Podiatry 20 / 40 Min Rule",
    keywords: "podiatry 20 30 40 minutes slot duration double book",
    answer: "Podiatry uses strictly 20-minute or 40-minute slots ONLY — 30-minute slots do NOT exist and are prohibited. No double-booking (only exception: Dr. Shanin with no 40-min exam AND explicit approval).",
  },
  {
    id: "qa_podiatry_selfpay_uhc",
    department: "Podiatry",
    tag: "Podiatry Self-Pay & UHC",
    keywords: "podiatry self pay 100 uhc united healthcare referral pe",
    answer: "Podiatry Self-Pay is $100 flat (must be communicated upfront; no PE or referral needed). United Healthcare (UHC) STRICTLY requires an active approved referral in the chart.",
  },
  {
    id: "qa_podiatry_minors",
    department: "Podiatry",
    tag: "Podiatry Minors (<18) Policy",
    keywords: "podiatry minor under 18 parent guardian brother sister sibling",
    answer: "Patients under 18 MUST have a parent or verified legal guardian physically present in the exam room — an older brother or sister does NOT qualify.",
  },
  {
    id: "qa_ac_contact_exclusions",
    department: "Acute Care",
    tag: "Acute Care Contact & Exclusions",
    keywords: "acute care contact alishia evan refill iv fluids er",
    answer: "Acute Care Contact: Alishia Evan. Acute Care does NOT do routine medication refills (refer to PCP) and does NOT do IV fluids/IV meds (send to ER).",
  },
  {
    id: "qa_ac_ingrown",
    department: "Acute Care",
    tag: "Acute Care Ingrown Toenails",
    keywords: "acute care ingrown toenail same day max 2 gildin lob zhang",
    answer: "Acute Care Ingrown Toenails: SAME-DAY ONLY (max 2/day, check yellow schedule note) — book strictly with Dr. Gildin, Dr. Lob, or Dr. Zhang.",
  },
  {
    id: "qa_im_directory",
    department: "Internal Medicine",
    tag: "Internal Medicine Directory",
    keywords: "internal medicine adult med phone fax 845-782-3242 855-592-1423",
    answer: "Internal Medicine Phone: 845-782-3242 | Fax: 855-592-1423. Medical Records: medicalrecords@aizerhealth.org (Arwa 'Amy' Adel, Ext. 2100).",
  },
  {
    id: "qa_im_60plus",
    department: "Internal Medicine",
    tag: "Internal Medicine 60+ & Orange Banner",
    keywords: "60+ over 60 30 minutes orange banner complex chronic derman",
    answer: "Patients aged 60+, ORANGE Banner (Complex Chronic), Dr. Derman transfers, and Long Problem Lists MUST always be booked for 30 minutes (never 15-min slots).",
  },
  {
    id: "qa_im_te_routing",
    department: "Internal Medicine",
    tag: "Internal Medicine TE Routing",
    keywords: "amed_nursing amed_pss prior auth 2020 transportation refill",
    answer: "Medication Prior Auths & 2020 Transportation Forms go to AMED_PSS Queue (NOT Nursing). Medication refills (PE UTD) & clinical triage go to AMED_Nursing Queue.",
  },
  {
    id: "qa_wh_directory",
    department: "Women's Health",
    tag: "Women's Health Phone & Fax",
    keywords: "women's health ob gyn phone fax 845-782-3242 888-571-5933 ext 5",
    answer: "Women's Health Direct Line: 845-782-3242 (Ext. 5) | Fax: (888) 571-5933.",
  },
  {
    id: "qa_wh_late_policy",
    department: "Women's Health",
    tag: "Women's Health Late Policy",
    keywords: "late policy 15 minutes 36 weeks 9th month sonography 30 minutes",
    answer: "Women's Health Late Rule: 15+ min late must reschedule (30 min for 1-hr Anatomy Scan). EXCEPTION: 36+ weeks (9th month) or emergencies/urgent sonograms MUST always be seen even if late.",
  },
  {
    id: "qa_wh_transfer_32w",
    department: "Women's Health",
    tag: "OB Transfer Cutoff (<32 Weeks)",
    keywords: "transfer prenatal ob 32 weeks records rosenberg",
    answer: "Transferring OB patients MUST send prior prenatal records first AND transfer prior to 32 weeks of pregnancy (exceptions require Dr. Victor Rosenberg's approval).",
  },
  {
    id: "qa_wh_mfm_rosenberg",
    department: "Women's Health",
    tag: "MFM — Dr. Victor Rosenberg",
    keywords: "mfm rosenberg outside self referral suffern 845-764-9880 rebecca wood",
    answer: "Dr. Victor Rosenberg (MFM) sees internal established OB patients ONLY (no self-referrals/outside callers — direct outside callers to 845-764-9880). Internal referrals go via TE to Rebecca Wood / Portal MFM.",
  },
  {
    id: "qa_bh_no_direct_book",
    department: "Behavioral Health",
    tag: "BH No Direct Scheduling",
    keywords: "behavioral health schedule book directly portal bh te",
    answer: "Inbound NEVER directly schedules Behavioral Health appointments — gather intake details and send a TE to Portal, BH so the BH/Outbound team can schedule.",
  },
  {
    id: "qa_bh_refill_psychrn",
    department: "Behavioral Health",
    tag: "BH Psychiatric Med Refills",
    keywords: "behavioral health psychiatry refill medication shadasha norfleet psychrn martin lowery",
    answer: "Route ALL psychiatric medication refills & clinical calls to Queue, PSYCHRN / Norfleet, Shadasha SN (do NOT route to Martin Lowery; include 8-item checklist).",
  },
  {
    id: "qa_bh_crisis_transfer",
    department: "Behavioral Health",
    tag: "BH Crisis Escalation",
    keywords: "crisis cmt suicide domestic violence psychosis schreiber malkie outbound",
    answer: "Active BH Crisis: Transfer immediately to the Outbound Team for CMT protocol (do NOT send a routine TE or leave on long hold). Urgent Psychiatry: Dr. Schreiber (845-806-1805 / Ext. 1450) | Counseling: Malkie Schick (214-734-7565 / Ext. 1400).",
  },
  {
    id: "qa_bh_records_and_pa",
    department: "Behavioral Health",
    tag: "BH Medical Records & Prior Auths",
    keywords: "behavioral health medical records ilene edwards 1006 prior auth rama omar",
    answer: "BH Medical Records: Ilene Edwards at Ext. 1006 (do not disclose diagnoses/meds). BH Psychiatry Prior Auths: Send TE to Rama Omar.",
  },
  {
    id: "qa_dental_hours_fax_complaints",
    department: "Dental",
    tag: "Dental Hours, 90-Day Window, Fax & Complaints",
    keywords: "dental hours 4 pm 8 pm friday 3 pm 90 days 3 months fax complaints 845-774-1699 845-774-1607",
    answer: "Dental Booking Window: Max 90 days (3 months) ahead. Mon–Thu: book until 4:00 PM (4–8 PM phones only). Friday: queue closes 3:00 PM. Complaints Line: 845-774-1699 | Fax: 845-774-1607.",
  },
  {
    id: "qa_dental_hygiene_cleaning",
    department: "Dental",
    tag: "Dental Hygiene & Cleaning Transfers",
    keywords: "dental cleaning hygiene q-dental 6010 reschedule cancel 1 year 2 years inactive",
    answer: "Transfer cleaning requests to Q-Dental Cleaning (6010). Can ONLY cancel cleanings (never reschedule — transfer to Q-Dental Cleaning to rebook). Over 1 year without cleaning = must complete hygiene cleaning first before booking dental work (> 2 yrs = inactive, transfer to Q-Dental Cleaning).",
  },
  {
    id: "qa_dental_emergencies",
    department: "Dental",
    tag: "Dental Emergencies (Mon–Fri Walk-In vs Sunday)",
    keywords: "dental emergency walk-in walk in 9:45 10:30 sunday swelling pus holiday farkas",
    answer: "Mon–Fri Dental Emergencies: Walk-Ins ONLY (never pre-book; inactive/non-patients 9:45–10:30 AM with chart, Insurance Card & Photo ID). Sunday Emergencies: Phone booking ONLY for severe emergencies (facial swelling/yellow pus) — call early morning, give next available slot only.",
  },
  {
    id: "qa_dental_crowns_rct",
    department: "Dental",
    tag: "Dental Crowns & Post-RCT X-Ray Rule",
    keywords: "crown root canal rct 3 weeks jill post-op x-ray jhawkes@aizerhealth.org p&c prep insert sonenblick",
    answer: "Wait AT LEAST 3 weeks after RCT before booking a crown; verify Jill's dental exam note confirming post-op X-rays approved (if missing, email to JHawkes@aizerhealth.org). Reason codes: P&C, Prep/Temp/Imp, or Insert Crown. Usually TWO 45-min or ONE 60–75 min slot (75m never for Dr. Farkas/Sun/O).",
  },
  {
    id: "qa_dental_insurance_ecw",
    department: "Dental",
    tag: "Dental eCW Insurance Entry & Eligibility Icons",
    keywords: "dental insurance fidelis 00 molina affinity hyphen healthfirst uhc 17 medicaid straight number additional information blue s red x purple white mindy blimy",
    answer: "Dental eCW Eligibility: Run E button -> Provider, Date, Filter, Submit. Green/Yellow = eligible; Purple = active; White = didn't run (set Source of Payment 17); Blue S = Self Pay; Red X = Insurance Not Going Through (msg Mindy/Blimy). Fidelis Dental: Dentaquest + add 00; Molina: Affinity only + hyphen; UHC: Source 17, Co-pay 0.00, Rel #1; Medicaid straight # -> Additional Information tab -> Medicaid Subscriber ID.",
  },
];

function getMatchingBackendQAs(query, department, limit = 5) {
  const stop = new Set(["a", "an", "the", "is", "are", "was", "were", "do", "does", "what", "whats", "when", "where", "who", "how", "to", "of", "in", "on", "at", "for", "with", "my", "our", "we", "i", "hey", "jewel", "quick", "question", "caller", "asking", "please", "check", "urgent", "mom", "dad", "parent"]);
  const syn = { digits: "phone", bili: "bilirubin", rx: "medication", med: "medication", meds: "medication", nb: "newborn", pe: "physical", wks: "weeks", uhc: "united", sundays: "sunday", fridays: "friday" };
  const rawTokens = String(query || "").toLowerCase().split(/[^a-z0-9]+/).filter(t => t.length >= 2 && !stop.has(t));
  const tokens = [...new Set(rawTokens.flatMap(t => {
    const arr = [t];
    if (syn[t]) arr.push(syn[t]);
    if (t.length >= 7) arr.push(t.slice(0, 6));
    else if (t.length >= 5 && t.endsWith("s")) arr.push(t.slice(0, -1));
    return arr;
  }))];
  const eligible = BACKEND_QA_BANK.filter(q => q.department === "All" || q.department === department);
  const scored = eligible.map(q => {
    const hay = `${q.tag} ${q.keywords} ${q.answer}`.toLowerCase();
    let tokenHits = 0;
    for (const t of tokens) if (hay.includes(t)) tokenHits += 1;
    const score = tokenHits > 0 ? tokenHits + (q.department === department ? 0.5 : 0) : 0;
    return { q, score, tokenHits };
  }).filter(x => x.tokenHits >= 1);
  return scored.sort((a, b) => b.score - a.score).slice(0, limit).map(x => x.q);
}

async function ingestData(chunks, env, append = false) {
  if (!append) {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM kb_chunks"),
      env.DB.prepare("DELETE FROM kb_fts"),
    ]);
  }

  const vectors = [];

  for (const item of chunks) {
    const dept = item.department || "Internal Medicine";
    const keywordsStr = item.keywords.join(", ");
    const rulesStr = JSON.stringify(item.rules);

    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO kb_chunks (id, department, category, entity, keywords, content, rules) VALUES (?, ?, ?, ?, ?, ?, ?)"
      ).bind(item.id, dept, item.category, item.entity, keywordsStr, item.content, rulesStr),
      env.DB.prepare(
        "INSERT INTO kb_fts (id, department, category, entity, keywords, content) VALUES (?, ?, ?, ?, ?, ?)"
      ).bind(item.id, dept, item.category, item.entity, keywordsStr, item.content),
    ]);

    const textToEmbed = `[${dept}] ${item.category} - ${item.entity}. Keywords: ${keywordsStr}. ${item.content}`;
    const embeddingResponse = await env.AI.run("@cf/baai/bge-small-en-v1.5", {
      text: [textToEmbed],
    });

    vectors.push({
      id: item.id,
      values: embeddingResponse.data[0],
      metadata: {
        department: dept,
        category: item.category,
        entity: item.entity,
      },
    });
  }

  for (let i = 0; i < vectors.length; i += 50) {
    await env.VECTORIZE.upsert(vectors.slice(i, i + 50));
  }
}

async function hybridSearch(query, topK, department, env) {
  const ftsQuery = query
    .replace(/[^\w\s]/g, " ")
    .trim()
    .split(/\s+/)
    .filter((w) => w.length > 1)
    .map((w) => `"${w}"*`)
    .join(" OR ");

  const fetchLimit = department ? topK * 4 : topK * 2;

  const [vectorResults, keywordResults] = await Promise.all([
    runVectorSearch(query, fetchLimit, env),
    ftsQuery ? runKeywordSearch(ftsQuery, fetchLimit, env) : Promise.resolve([]),
  ]);

  const k = 60;
  const scores = new Map();

  vectorResults.forEach((item, index) => {
    const rrfScore = 1 / (k + index + 1);
    scores.set(item.id, (scores.get(item.id) || 0) + rrfScore);
  });

  keywordResults.forEach((item, index) => {
    const rrfScore = 1 / (k + index + 1);
    scores.set(item.id, (scores.get(item.id) || 0) + rrfScore * 1.2);
  });

  const candidateIds = Array.from(scores.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, fetchLimit)
    .map(([id, score]) => ({ id, rrf_score: Number(score.toFixed(5)) }));

  if (candidateIds.length === 0) return [];

  const placeholders = candidateIds.map(() => "?").join(",");
  let sql = `SELECT * FROM kb_chunks WHERE id IN (${placeholders})`;
  const bindings = candidateIds.map((r) => r.id);

  if (department && department !== "ALL") {
    sql += ` AND department = ?`;
    bindings.push(department);
  }

  const { results: rows } = await env.DB.prepare(sql).bind(...bindings).all();
  const rowMap = new Map(rows.map((r) => [r.id, r]));

  return candidateIds
    .map((r) => {
      const row = rowMap.get(r.id);
      if (!row) return null;
      return {
        id: row.id,
        department: row.department || "Internal Medicine",
        score: r.rrf_score,
        category: row.category,
        entity: row.entity,
        content: row.content,
        rules: JSON.parse(row.rules),
      };
    })
    .filter(Boolean)
    .slice(0, topK);
}

async function reindexVectorizeFromD1(env) {
  const { results } = await env.DB.prepare(
    "SELECT id, department, category, entity, keywords, content FROM kb_chunks"
  ).all();
  const rows = results || [];
  const vectors = [];
  for (let i = 0; i < rows.length; i += 25) {
    const batch = rows.slice(i, i + 25);
    const texts = batch.map((r) => `[${r.department || "Pediatrics"}] ${r.category} - ${r.entity}. Keywords: ${r.keywords || ""}. ${r.content}`);
    const emb = await env.AI.run("@cf/baai/bge-small-en-v1.5", { text: texts });
    batch.forEach((r, idx) => {
      if (emb?.data?.[idx]) {
        vectors.push({
          id: r.id,
          values: emb.data[idx],
          metadata: {
            department: r.department || "Pediatrics",
            category: r.category || "",
            entity: r.entity || "",
          },
        });
      }
    });
  }
  for (let i = 0; i < vectors.length; i += 50) {
    await env.VECTORIZE.upsert(vectors.slice(i, i + 50));
  }
  return vectors.length;
}

function splitRecordIntoAtomicSubRulesWorker(record) {
  const raw = String(record.content || "").trim();
  const fallbackText = record.entity || record.id || "";
  if (!raw) return [{ id: record.id, text: fallbackText }];
  const lines = raw.split(/\n+/).map((s) => s.replace(/^[-•*]\s*/, "").trim()).filter(Boolean);
  const parts = [];
  for (const line of lines) {
    const subParts = line
      .split(/(?<=[.!?])\s+(?=[A-Z][A-Za-z0-9 &/()'-]{2,55}:)/g)
      .map((s) => s.trim())
      .filter(Boolean);
    for (const sp of subParts) parts.push(sp);
  }
  if (parts.length <= 1) return [{ id: record.id, text: parts[0] || raw }];
  return parts.map((text, idx) => ({ id: `${record.id}::sub_${idx}`, text }));
}

async function getSemanticAtomicCandidates(query, department, env, limit = 10) {
  if (!env.VECTORIZE || !env.AI) return [];
  const matches = await runVectorSearch(query, 35, env, "all");
  const deptIds = matches
    .filter((m) => (m.metadata?.department || "Pediatrics") === department)
    .slice(0, 5)
    .map((m) => m.id);
  if (deptIds.length === 0) return [];

  const placeholders = deptIds.map(() => "?").join(", ");
  const { results } = await env.DB.prepare(
    `SELECT id, department, category, entity, content, rules FROM kb_chunks WHERE id IN (${placeholders})`
  ).bind(...deptIds).all();
  const rowMap = new Map((results || []).map((r) => [r.id, r]));

  const qTokens = String(query || "").toLowerCase().split(/[^a-z0-9]+/).filter(t => t.length >= 3);
  const scoredSubs = [];
  for (const id of deptIds) {
    const r = rowMap.get(id);
    if (!r) continue;
    let parsedRules = {};
    try { parsedRules = JSON.parse(r.rules || "{}"); } catch {}
    const queueVal = parsedRules.queue || parsedRules.routed_to || "";
    const subs = splitRecordIntoAtomicSubRulesWorker(r);
    const cardScored = subs.map(sub => {
      const hay = `${r.entity || ""} ${sub.text}`.toLowerCase();
      let s = 0;
      for (const t of qTokens) if (hay.includes(t)) s += 1;
      const label = [
        r.entity || r.id,
        r.category ? `[${r.category}]` : "",
        queueVal ? `Queue: ${queueVal}` : "",
        sub.text.slice(0, 180),
      ].filter(Boolean).join(" — ");
      return { id: sub.id, label, s };
    }).sort((a, b) => b.s - a.s).slice(0, 2);
    for (const item of cardScored) scoredSubs.push(item);
  }
  return scoredSubs.sort((a, b) => b.s - a.s).slice(0, limit).map(({ id, label }) => ({ id, label }));
}

async function ensureEcwGuidesTable(env) {
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS ecw_guides (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      category TEXT DEFAULT 'General',
      description TEXT DEFAULT '',
      steps_json TEXT NOT NULL DEFAULT '[]',
      updated_at TEXT NOT NULL
    )`
  ).run();
  const countRow = await env.DB.prepare(`SELECT COUNT(*) AS cnt FROM ecw_guides`).first();
  if (!countRow || Number(countRow.cnt) === 0) {
    const now = new Date().toISOString();
    const starters = [
      {
        id: 'ecw_find_insurance',
        title: 'How to find insurance',
        category: 'Insurance',
        description: 'Locate active primary & secondary insurance and verify eligibility in eCW.',
      },
      {
        id: 'ecw_find_patient_age',
        title: 'How to find patient age',
        category: 'Patient Info',
        description: 'Check exact patient age & DOB in the eCW patient banner / demographics.',
      },
    ];
    for (const s of starters) {
      await env.DB.prepare(
        `INSERT OR IGNORE INTO ecw_guides (id, title, category, description, steps_json, updated_at) VALUES (?, ?, ?, ?, '[]', ?)`
      ).bind(s.id, s.title, s.category, s.description, now).run();
    }
  }
}

async function getSemanticEcwGuideCandidates(query, env, topK = 6) {
  await ensureEcwGuidesTable(env);
  const { results } = await env.DB.prepare(
    `SELECT id, title, category, description, steps_json FROM ecw_guides`
  ).all();
  if (!results || results.length === 0) return [];

  const expMap = {
    pt: 'patient', pts: 'patients', ins: 'insurance', dob: 'date of birth age',
    bday: 'birthday age', ecw: 'eclinicalworks', yr: 'year age', yrs: 'years age',
    old: 'age', elig: 'eligibility insurance',
  };
  const qNorm = String(query || '').toLowerCase();
  const qTokens = qNorm.split(/[^a-z0-9]+/).filter(Boolean).flatMap(t => expMap[t] ? [t, ...expMap[t].split(' ')] : [t]);

  const parsed = results.map(r => {
    let steps = [];
    try { steps = JSON.parse(r.steps_json || '[]'); } catch { }
    const stepsList = (Array.isArray(steps) ? steps : [])
      .map(s => String(s?.instruction || s?.question || '').trim())
      .filter(Boolean);
    const stepsText = stepsList.join(' | ').slice(0, 300);
    const fullText = `${r.title || ''} (${r.category || 'General'}) ${r.description || ''} ${stepsText}`.trim();
    const lower = fullText.toLowerCase();
    let lexScore = 0;
    for (const tok of qTokens) {
      if (tok.length >= 2 && lower.includes(tok)) lexScore += (r.title || '').toLowerCase().includes(tok) ? 3 : 1;
    }
    return {
      id: r.id,
      title: r.title || r.id,
      category: r.category || 'General',
      description: r.description || '',
      stepCount: Array.isArray(steps) ? steps.length : 0,
      stepsList: stepsList.slice(0, 6),
      stepsText,
      fullText,
      score: lexScore,
    };
  });

  if (env.AI && parsed.length > 0) {
    try {
      const expandedQuery = `${query} ${qTokens.join(' ')}`.trim().slice(0, 300);
      const emb = await env.AI.run("@cf/baai/bge-small-en-v1.5", {
        text: [expandedQuery, ...parsed.map(p => p.fullText.slice(0, 350))],
      });
      const vecs = emb?.data;
      if (Array.isArray(vecs) && vecs.length === parsed.length + 1) {
        const qVec = vecs[0];
        const dot = (a, b) => {
          let s = 0, na = 0, nb = 0;
          for (let i = 0; i < a.length; i++) {
            s += a[i] * b[i];
            na += a[i] * a[i];
            nb += b[i] * b[i];
          }
          return na && nb ? s / (Math.sqrt(na) * Math.sqrt(nb)) : 0;
        };
        for (let i = 0; i < parsed.length; i++) {
          const cos = dot(qVec, vecs[i + 1]);
          parsed[i].score += cos * 12;
        }
      }
    } catch { }
  }

  return parsed.sort((a, b) => b.score - a.score).slice(0, topK);
}

async function handleEcwGuidesRequest(url, request, env, json) {
  await ensureEcwGuidesTable(env);
  const path = url.pathname;
  const method = request.method;

  if (path === "/ecw-guides" && method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT id, title, category, description, steps_json, updated_at FROM ecw_guides ORDER BY updated_at DESC, title ASC`
    ).all();
    const guides = (results || []).map(r => {
      let stepCount = 0;
      try { stepCount = JSON.parse(r.steps_json || "[]").length; } catch { }
      return {
        id: r.id,
        title: r.title,
        category: r.category || "General",
        description: r.description || "",
        stepCount,
        updatedAt: r.updated_at,
      };
    });
    return json({ guides });
  }

  if (path === "/ecw-guides/get" && method === "GET") {
    const id = (url.searchParams.get("id") || "").trim();
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(id)) return json({ error: "Invalid guide id" }, 400);
    const row = await env.DB.prepare(
      `SELECT id, title, category, description, steps_json, updated_at FROM ecw_guides WHERE id = ?`
    ).bind(id).first();
    if (!row) return json({ id, title: "", category: "General", description: "", steps: [] });
    let steps = [];
    try { steps = JSON.parse(row.steps_json || "[]"); } catch { }
    return json({
      id: row.id,
      title: row.title,
      category: row.category || "General",
      description: row.description || "",
      steps: Array.isArray(steps) ? steps : [],
      updatedAt: row.updated_at,
    });
  }

  if (path === "/ecw-guides/save" && method === "POST") {
    const body = await request.json().catch(() => null);
    if (!body) return json({ error: "Invalid JSON" }, 400);
    let id = String(body.id || "").trim();
    const title = String(body.title || "").trim();
    if (!title && !id) return json({ error: "Title or id required" }, 400);
    if (!id) {
      const slug = title.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40) || "guide";
      id = `ecw_${slug}_${Date.now().toString(36).slice(-4)}`;
    }
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(id)) return json({ error: "Invalid guide id" }, 400);
    const existing = await env.DB.prepare(`SELECT title, category, description, steps_json FROM ecw_guides WHERE id = ?`).bind(id).first();
    const finalTitle = title || existing?.title || id;
    const category = String(body.category ?? existing?.category ?? "General").trim() || "General";
    const description = String(body.description ?? existing?.description ?? "").trim();
    const stepsJson = Array.isArray(body.steps) ? JSON.stringify(body.steps) : (existing?.steps_json || "[]");
    const now = new Date().toISOString();
    await env.DB.prepare(
      `INSERT INTO ecw_guides (id, title, category, description, steps_json, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         title = excluded.title,
         category = excluded.category,
         description = excluded.description,
         steps_json = excluded.steps_json,
         updated_at = excluded.updated_at`
    ).bind(id, finalTitle, category, description, stepsJson, now).run();
    return json({ ok: true, id, title: finalTitle, category, description, updatedAt: now });
  }

  if (path === "/ecw-guides/delete" && method === "POST") {
    const body = await request.json().catch(() => null);
    const id = String(body?.id || "").trim();
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(id)) return json({ error: "Invalid guide id" }, 400);
    await env.DB.prepare(`DELETE FROM ecw_guides WHERE id = ?`).bind(id).run();
    return json({ ok: true, id });
  }

  return json({ error: "Unknown eCW guides endpoint" }, 404);
}

async function runVectorSearch(query, limit, env, returnMetadata = "none") {
  const embedding = await env.AI.run("@cf/baai/bge-small-en-v1.5", {
    text: [query],
  });
  const matches = await env.VECTORIZE.query(embedding.data[0], {
    topK: limit,
    returnMetadata,
  });
  return matches.matches || [];
}

async function runKeywordSearch(ftsQuery, limit, env) {
  try {
    const { results } = await env.DB.prepare(
      `SELECT id, bm25(kb_fts) AS rank FROM kb_fts WHERE kb_fts MATCH ? ORDER BY rank LIMIT ?`
    )
      .bind(ftsQuery, limit)
      .all();
    return results || [];
  } catch (e) {
    return [];
  }
}
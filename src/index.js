const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

const PRESET_LOGS = [
  { id: 1001, ts: "2026-12-30T10:00:01Z", level: "INFO", service: "edge", status: 200, latency_ms: 14, msg: "GET /v1/health ok" },
  { id: 1002, ts: "2026-12-30T10:00:04Z", level: "WARN", service: "auth", status: 429, latency_ms: 88, msg: "rate limit threshold near" },
  { id: 1003, ts: "2026-12-30T10:00:07Z", level: "ERROR", service: "auth", status: 504, latency_ms: 412, msg: "upstream timeout verifying jwt" },
  { id: 1004, ts: "2026-12-30T10:00:11Z", level: "INFO", service: "ingest", status: 202, latency_ms: 23, msg: "batch accepted 128 events" },
  { id: 1005, ts: "2026-12-30T10:00:15Z", level: "ERROR", service: "edge", status: 502, latency_ms: 295, msg: "bad gateway upstream reset" },
  { id: 1006, ts: "2026-12-30T10:00:19Z", level: "INFO", service: "query", status: 200, latency_ms: 61, msg: "cursor page fetched 50 rows" },
  { id: 1007, ts: "2026-12-30T10:00:22Z", level: "WARN", service: "ingest", status: 408, latency_ms: 190, msg: "client stream timeout" },
  { id: 1008, ts: "2026-12-30T10:00:26Z", level: "ERROR", service: "query", status: 500, latency_ms: 530, msg: "index segment crc mismatch" },
  { id: 1009, ts: "2026-12-30T10:00:30Z", level: "INFO", service: "auth", status: 200, latency_ms: 19, msg: "session rotated cleanly" },
  { id: 1010, ts: "2026-12-30T10:00:35Z", level: "ERROR", service: "edge", status: 504, latency_ms: 340, msg: "origin timeout after retry" },
  { id: 1011, ts: "2026-12-30T10:00:40Z", level: "WARN", service: "query", status: 200, latency_ms: 145, msg: "slow predicate scan detected" },
  { id: 1012, ts: "2026-12-30T10:00:44Z", level: "INFO", service: "edge", status: 200, latency_ms: 11, msg: "cache hit /assets/app.js" }
];

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...SECURITY_HEADERS }
  });
}

function encodeCursor(obj) {
  const str = JSON.stringify(obj);
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeCursor(token) {
  if (!token || typeof token !== "string") return null;
  try {
    let b64 = token.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4) b64 += "=";
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
}

function tokenize(input) {
  const tokens = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    if (/\s/.test(ch)) { i++; continue; }
    if (ch === "(" || ch === ")" || ch === ",") {
      tokens.push({ type: ch, value: ch });
      i++; continue;
    }
    const two = input.slice(i, i + 2);
    if (two === ">=" || two === "<=" || two === "!=" || two === "<>") {
      tokens.push({ type: "OP", value: two === "<>" ? "!=" : two });
      i += 2; continue;
    }
    if (ch === "=" || ch === ">" || ch === "<") {
      tokens.push({ type: "OP", value: ch });
      i++; continue;
    }
    if (ch === "'") {
      let j = i + 1, val = "";
      while (j < input.length && input[j] !== "'") {
        if (input[j] === "\\" && j + 1 < input.length) { val += input[j + 1]; j += 2; }
        else { val += input[j]; j++; }
      }
      if (j >= input.length) throw new Error("Unterminated string literal");
      tokens.push({ type: "STR", value: val });
      i = j + 1; continue;
    }
    if (/[0-9]/.test(ch) || (ch === "-" && /[0-9]/.test(input[i + 1] || ""))) {
      let j = i + 1;
      while (j < input.length && /[0-9.]/.test(input[j])) j++;
      tokens.push({ type: "NUM", value: Number(input.slice(i, j)) });
      i = j; continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < input.length && /[A-Za-z0-9_.]/.test(input[j])) j++;
      const raw = input.slice(i, j);
      const upper = raw.toUpperCase();
      if (["AND", "OR", "NOT", "IN", "LIKE"].includes(upper)) {
        tokens.push({ type: upper, value: upper });
      } else {
        tokens.push({ type: "IDENT", value: raw });
      }
      i = j; continue;
    }
    throw new Error("Unexpected character: " + ch);
  }
  return tokens;
}

function parseWhere(sql) {
  const trimmed = (sql || "").trim();
  if (!trimmed) return null;
  const tokens = tokenize(trimmed);
  let pos = 0;
  const peek = () => tokens[pos];
  const consume = (type) => {
    const t = tokens[pos];
    if (!t || (type && t.type !== type)) {
      throw new Error("Expected " + (type || "token") + " at position " + pos);
    }
    pos++;
    return t;
  };
  function parseOr() {
    let left = parseAnd();
    while (peek() && peek().type === "OR") {
      consume("OR");
      left = { type: "OR", left, right: parseAnd() };
    }
    return left;
  }
  function parseAnd() {
    let left = parseNot();
    while (peek() && peek().type === "AND") {
      consume("AND");
      left = { type: "AND", left, right: parseNot() };
    }
    return left;
  }
  function parseNot() {
    if (peek() && peek().type === "NOT") {
      consume("NOT");
      return { type: "NOT", expr: parseNot() };
    }
    return parsePrimary();
  }
  function parseLiteral() {
    const t = peek();
    if (!t) throw new Error("Expected literal value");
    if (t.type === "STR" || t.type === "NUM") { pos++; return t.value; }
    throw new Error("Expected string or number, got " + t.value);
  }
  function parsePrimary() {
    if (peek() && peek().type === "(") {
      consume("(");
      const expr = parseOr();
      consume(")");
      return expr;
    }
    const field = consume("IDENT").value;
    const next = peek();
    if (!next) throw new Error("Expected operator after " + field);
    if (next.type === "IN") {
      consume("IN");
      consume("(");
      const list = [parseLiteral()];
      while (peek() && peek().type === ",") {
        consume(",");
        list.push(parseLiteral());
      }
      consume(")");
      return { type: "IN", field, list };
    }
    if (next.type === "LIKE") {
      consume("LIKE");
      const pattern = consume("STR").value;
      return { type: "LIKE", field, pattern };
    }
    const op = consume("OP").value;
    const value = parseLiteral();
    return { type: "CMP", field, op, value };
  }
  const ast = parseOr();
  if (pos < tokens.length) throw new Error("Unexpected token: " + tokens[pos].value);
  return ast;
}

function evalAst(ast, row) {
  if (!ast) return true;
  if (ast.type === "AND") return evalAst(ast.left, row) && evalAst(ast.right, row);
  if (ast.type === "OR") return evalAst(ast.left, row) || evalAst(ast.right, row);
  if (ast.type === "NOT") return !evalAst(ast.expr, row);
  const val = row[ast.field];
  if (val === undefined || val === null) return false;
  if (ast.type === "IN") return ast.list.includes(val);
  if (ast.type === "LIKE") {
    const escaped = ast.pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/%/g, ".*").replace(/_/g, ".");
    return new RegExp("^" + escaped + "$", "i").test(String(val));
  }
  if (ast.type === "CMP") {
    if (ast.op === "=") return val == ast.value;
    if (ast.op === "!=") return val != ast.value;
    if (ast.op === ">") return val > ast.value;
    if (ast.op === ">=") return val >= ast.value;
    if (ast.op === "<") return val < ast.value;
    if (ast.op === "<=") return val <= ast.value;
  }
  return false;
}

function compareTuples(aVal, aId, bVal, bId) {
  if (aVal < bVal) return -1;
  if (aVal > bVal) return 1;
  if (aId < bId) return -1;
  if (aId > bId) return 1;
  return 0;
}

function parseDataset(raw) {
  if (Array.isArray(raw)) return raw;
  const text = String(raw || "").trim();
  if (!text) return PRESET_LOGS;
  if (text.startsWith("[")) {
    const parsed = JSON.parse(text);
    if (!Array.isArray(parsed)) throw new Error("JSON input must be an array of objects");
    return parsed;
  }
  return text.split(/\r?\n/).filter((l) => l.trim()).map((line, idx) => {
    try { return JSON.parse(line); }
    catch { throw new Error("Invalid NDJSON on line " + (idx + 1)); }
  });
}

function handleQuery(body) {
  const rows = parseDataset(body.logs);
  const whereSql = typeof body.where === "string" ? body.where.trim() : "";
  const allowedFields = ["ts", "latency_ms", "id", "status"];
  const sortField = allowedFields.includes(body.sortField) ? body.sortField : "ts";
  const sortDir = body.sortDir === "ASC" ? "ASC" : "DESC";
  const limit = Math.max(1, Math.min(50, Number(body.limit) || 4));
  const cursorToken = typeof body.cursor === "string" ? body.cursor.trim() : "";
  const decoded = cursorToken ? decodeCursor(cursorToken) : null;
  if (cursorToken && !decoded) throw new Error("Invalid base64url cursor token");

  const ast = parseWhere(whereSql);
  const filtered = rows.filter((r) => evalAst(ast, r));
  const sorted = [...filtered].sort((a, b) => {
    const cmp = compareTuples(a[sortField], a.id, b[sortField], b.id);
    return sortDir === "ASC" ? cmp : -cmp;
  });

  let candidates = sorted;
  let keysetOp = sortDir === "DESC" ? "<" : ">";
  if (decoded && decoded.v !== undefined && decoded.id !== undefined) {
    const isPrev = decoded.dir === "prev";
    if (isPrev) keysetOp = sortDir === "DESC" ? ">" : "<";
    candidates = sorted.filter((r) => {
      const cmp = compareTuples(r[sortField], r.id, decoded.v, decoded.id);
      if (sortDir === "DESC") return isPrev ? cmp > 0 : cmp < 0;
      return isPrev ? cmp < 0 : cmp > 0;
    });
    if (isPrev) candidates = candidates.slice(-limit);
  }

  const pageRows = candidates.slice(0, limit);
  const hasMore = pageRows.length > 0 && (() => {
    const last = pageRows[pageRows.length - 1];
    const idx = sorted.findIndex((r) => r.id === last.id);
    return idx >= 0 && idx < sorted.length - 1;
  })();
  const hasPrev = pageRows.length > 0 && (() => {
    const first = pageRows[0];
    const idx = sorted.findIndex((r) => r.id === first.id);
    return idx > 0;
  })();

  const nextCursor = hasMore ? encodeCursor({ v: pageRows[pageRows.length - 1][sortField], id: pageRows[pageRows.length - 1].id, dir: "next" }) : null;
  const prevCursor = hasPrev ? encodeCursor({ v: pageRows[0][sortField], id: pageRows[0].id, dir: "prev" }) : null;

  const whereParts = [];
  if (whereSql) whereParts.push("(" + whereSql + ")");
  if (decoded) whereParts.push("(" + sortField + ", id) " + keysetOp + " ($1, $2)");
  const generatedSql = "SELECT id, ts, level, service, status, latency_ms, msg\nFROM logs" +
    (whereParts.length ? "\nWHERE " + whereParts.join("\n  AND ") : "") +
    "\nORDER BY " + sortField + " " + sortDir + ", id " + sortDir +
    "\nLIMIT " + limit + ";";

  return {
    ok: true,
    total_input: rows.length,
    total_matched: filtered.length,
    returned: pageRows.length,
    rows: pageRows,
    next_cursor: nextCursor,
    prev_cursor: prevCursor,
    decoded_cursor: decoded,
    generated_sql: generatedSql,
    params: decoded ? [decoded.v, decoded.id] : [],
    index_hint: "CREATE INDEX idx_logs_" + sortField + "_id ON logs (" + sortField + " " + sortDir + ", id " + sortDir + ");"
  };
}

const HTML = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SQL CursorLab — Keyset Pagination &amp; Log-Filter Playground</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <h1>SQL CursorLab</h1>
      <span class="badge">Keyset Pagination</span>
    </div>
    <button id="themeBtn" type="button" class="btn-ghost" aria-label="Toggle color theme">Light Mode</button>
  </header>
  <main class="container">
    <p class="lead">Filter structured NDJSON/JSON logs with SQL <code>WHERE</code> predicates, step through opaque base64url keyset cursors, and generate copy-ready parameterized SQL.</p>
    <section class="grid">
      <div class="card">
        <div class="card-head">
          <h2>Query &amp; Cursor Controls</h2>
          <div class="preset-row">
            <button type="button" class="btn-chip" data-where="level = 'ERROR' OR latency_ms >= 150">Errors &amp; Slow</button>
            <button type="button" class="btn-chip" data-where="service IN ('auth', 'edge') AND msg LIKE '%timeout%'">Timeouts</button>
            <button type="button" class="btn-chip" data-where="">All Rows</button>
          </div>
        </div>
        <form id="queryForm" class="stack">
          <label class="field">
            <span>SQL WHERE Predicate</span>
            <input id="whereInput" name="where" type="text" value="level = 'ERROR' OR latency_ms >= 150" placeholder="e.g. status >= 500 AND service = 'edge'">
          </label>
          <div class="row-3">
            <label class="field">
              <span>ORDER BY</span>
              <select id="sortField" name="sortField">
                <option value="ts">ts</option>
                <option value="latency_ms">latency_ms</option>
                <option value="status">status</option>
                <option value="id">id</option>
              </select>
            </label>
            <label class="field">
              <span>Direction</span>
              <select id="sortDir" name="sortDir">
                <option value="DESC">DESC</option>
                <option value="ASC">ASC</option>
              </select>
            </label>
            <label class="field">
              <span>LIMIT</span>
              <input id="limitInput" name="limit" type="number" min="1" max="50" value="4">
            </label>
          </div>
          <label class="field">
            <span>Opaque Cursor Token (base64url)</span>
            <input id="cursorInput" name="cursor" type="text" placeholder="Leave empty for first page">
          </label>
          <label class="field">
            <span>Log Dataset (NDJSON or JSON Array)</span>
            <textarea id="logsInput" name="logs" rows="6" spellcheck="false"></textarea>
          </label>
          <div class="actions">
            <button type="submit" class="btn-primary">Run Query</button>
            <button id="resetCursorBtn" type="button" class="btn-secondary">Reset Cursor</button>
          </div>
        </form>
      </div>
      <div class="card">
        <div class="card-head">
          <h2>Live Results &amp; SQL Plan</h2>
          <div id="statsBar" class="stats">Ready</div>
        </div>
        <div id="errorBox" class="error-box" hidden></div>
        <div class="pager">
          <button id="prevBtn" type="button" class="btn-secondary" disabled>&larr; Prev Page</button>
          <button id="nextBtn" type="button" class="btn-secondary" disabled>Next Page &rarr;</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>ID</th><th>Timestamp</th><th>Lvl</th><th>Svc</th><th>ms</th><th>Message</th></tr>
            </thead>
            <tbody id="resultsBody"></tbody>
          </table>
        </div>
        <div class="plan-block">
          <h3>Generated Keyset SQL</h3>
          <pre id="sqlOut"></pre>
        </div>
        <div class="plan-block">
          <h3>Recommended Index &amp; Decoded Cursor</h3>
          <pre id="metaOut"></pre>
        </div>
      </div>
    </section>
  </main>
  <footer class="footer">SQL CursorLab &bull; Zero-dependency Cloudflare Worker &bull; <code>POST /api/query</code></footer>
  <script src="/app.js" defer></script>
</body>
</html>`;

const CSS = `:root {
  --bg: #0b1020;
  --surface: #131a2e;
  --surface-2: #1b243d;
  --border: #2a3555;
  --text: #e6ecff;
  --muted: #9aa7c7;
  --accent: #38bdf8;
  --accent-text: #06131f;
  --danger: #f87171;
  --ok: #34d399;
  --warn: #fbbf24;
}
[data-theme="light"] {
  --bg: #f4f6fb;
  --surface: #ffffff;
  --surface-2: #eef2fa;
  --border: #d5deef;
  --text: #111827;
  --muted: #4b5563;
  --accent: #0284c7;
  --accent-text: #ffffff;
  --danger: #dc2626;
  --ok: #059669;
  --warn: #d97706;
}
*, *::before, *::after { box-sizing: border-box; }
html, body { margin: 0; padding: 0; max-width: 100%; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.45; }
.topbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 14px 18px; border-bottom: 1px solid var(--border); background: var(--surface); }
.brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
.brand h1 { margin: 0; font-size: 1.2rem; }
.badge { font-size: 0.75rem; padding: 2px 8px; border-radius: 999px; background: var(--surface-2); border: 1px solid var(--border); color: var(--accent); white-space: nowrap; }
.container { width: 100%; max-width: 1200px; margin: 0 auto; padding: 16px; }
.lead { margin: 0 0 16px; color: var(--muted); font-size: 0.95rem; }
.grid { display: grid; grid-template-columns: 1fr; gap: 16px; }
@media (min-width: 900px) { .grid { grid-template-columns: 1fr 1.15fr; } }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; min-width: 0; }
.card-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 12px; }
.card-head h2 { margin: 0; font-size: 1.05rem; }
.preset-row { display: flex; flex-wrap: wrap; gap: 6px; }
.stack { display: flex; flex-direction: column; gap: 12px; }
.row-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
.field { display: flex; flex-direction: column; gap: 5px; font-size: 0.85rem; color: var(--muted); min-width: 0; }
.field input, .field select, .field textarea { width: 100%; max-width: 100%; padding: 8px 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-2); color: var(--text); font: inherit; }
.field textarea { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; resize: vertical; }
.actions, .pager { display: flex; flex-wrap: wrap; gap: 8px; }
.pager { margin-bottom: 12px; }
button { cursor: pointer; border-radius: 8px; font: inherit; font-size: 0.88rem; padding: 8px 14px; border: 1px solid var(--border); }
button:disabled { opacity: 0.45; cursor: not-allowed; }
.btn-primary { background: var(--accent); color: var(--accent-text); border-color: transparent; font-weight: 600; }
.btn-secondary, .btn-ghost { background: var(--surface-2); color: var(--text); }
.btn-chip { padding: 4px 9px; font-size: 0.78rem; background: var(--surface-2); color: var(--text); }
.stats { font-size: 0.82rem; color: var(--muted); }
.error-box { background: rgba(248, 113, 113, 0.14); border: 1px solid var(--danger); color: var(--danger); padding: 10px; border-radius: 8px; margin-bottom: 12px; font-size: 0.88rem; }
.table-wrap { width: 100%; overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; margin-bottom: 12px; }
table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); white-space: nowrap; }
th { background: var(--surface-2); color: var(--muted); font-weight: 600; }
td.msg-col { white-space: normal; min-width: 140px; }
.lvl-ERROR { color: var(--danger); font-weight: 600; }
.lvl-WARN { color: var(--warn); font-weight: 600; }
.lvl-INFO { color: var(--ok); font-weight: 600; }
.plan-block { margin-top: 12px; }
.plan-block h3 { margin: 0 0 6px; font-size: 0.88rem; color: var(--muted); }
pre { margin: 0; padding: 10px; border-radius: 8px; background: var(--surface-2); border: 1px solid var(--border); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.78rem; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
.footer { text-align: center; padding: 18px; color: var(--muted); font-size: 0.82rem; border-top: 1px solid var(--border); margin-top: 20px; }`;

const APP_JS = `const PRESET = ${JSON.stringify(PRESET_LOGS)};
const form = document.getElementById("queryForm");
const whereInput = document.getElementById("whereInput");
const sortField = document.getElementById("sortField");
const sortDir = document.getElementById("sortDir");
const limitInput = document.getElementById("limitInput");
const cursorInput = document.getElementById("cursorInput");
const logsInput = document.getElementById("logsInput");
const resultsBody = document.getElementById("resultsBody");
const statsBar = document.getElementById("statsBar");
const errorBox = document.getElementById("errorBox");
const sqlOut = document.getElementById("sqlOut");
const metaOut = document.getElementById("metaOut");
const prevBtn = document.getElementById("prevBtn");
const nextBtn = document.getElementById("nextBtn");
const resetCursorBtn = document.getElementById("resetCursorBtn");
const themeBtn = document.getElementById("themeBtn");

let currentNext = null;
let currentPrev = null;

logsInput.value = PRESET.map((r) => JSON.stringify(r)).join("\n");

themeBtn.addEventListener("click", () => {
  const root = document.documentElement;
  const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
  root.setAttribute("data-theme", next);
  themeBtn.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
});

document.querySelectorAll(".btn-chip").forEach((btn) => {
  btn.addEventListener("click", () => {
    whereInput.value = btn.getAttribute("data-where") || "";
    cursorInput.value = "";
    runQuery();
  });
});

resetCursorBtn.addEventListener("click", () => {
  cursorInput.value = "";
  runQuery();
});

prevBtn.addEventListener("click", () => {
  if (!currentPrev) return;
  cursorInput.value = currentPrev;
  runQuery();
});

nextBtn.addEventListener("click", () => {
  if (!currentNext) return;
  cursorInput.value = currentNext;
  runQuery();
});

form.addEventListener("submit", (e) => {
  e.preventDefault();
  runQuery();
});

async function runQuery() {
  errorBox.hidden = true;
  statsBar.textContent = "Running...";
  try {
    const res = await fetch("/api/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        where: whereInput.value,
        sortField: sortField.value,
        sortDir: sortDir.value,
        limit: Number(limitInput.value) || 4,
        cursor: cursorInput.value,
        logs: logsInput.value
      })
    });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || "Query failed");
    currentNext = data.next_cursor;
    currentPrev = data.prev_cursor;
    prevBtn.disabled = !currentPrev;
    nextBtn.disabled = !currentNext;
    statsBar.textContent = data.returned + " shown / " + data.total_matched + " matched (" + data.total_input + " total)";
    resultsBody.innerHTML = "";
    if (!data.rows.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.textContent = "No matching rows on this page.";
      tr.appendChild(td);
      resultsBody.appendChild(tr);
    } else {
      for (const r of data.rows) {
        const tr = document.createElement("tr");
        const cells = [
          String(r.id ?? ""),
          String(r.ts ?? "").replace("2026-12-30T", ""),
          String(r.level ?? ""),
          String(r.service ?? ""),
          String(r.latency_ms ?? ""),
          String(r.msg ?? "")
        ];
        cells.forEach((txt, idx) => {
          const td = document.createElement("td");
          td.textContent = txt;
          if (idx === 2) td.className = "lvl-" + txt;
          if (idx === 5) td.className = "msg-col";
          tr.appendChild(td);
        });
        resultsBody.appendChild(tr);
      }
    }
    sqlOut.textContent = data.generated_sql + (data.params.length ? "\n-- params: " + JSON.stringify(data.params) : "");
    metaOut.textContent = data.index_hint + "\nDecoded cursor: " + JSON.stringify(data.decoded_cursor);
  } catch (err) {
    errorBox.textContent = err.message || String(err);
    errorBox.hidden = false;
    statsBar.textContent = "Error";
  }
}

runQuery();`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && path === "/health") {
      return jsonResponse({ ok: true });
    }
    if (request.method === "GET" && path === "/") {
      return new Response(HTML, {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8", ...SECURITY_HEADERS }
      });
    }
    if (request.method === "GET" && path === "/styles.css") {
      return new Response(CSS, {
        status: 200,
        headers: { "Content-Type": "text/css; charset=utf-8", ...SECURITY_HEADERS }
      });
    }
    if (request.method === "GET" && path === "/app.js") {
      return new Response(APP_JS, {
        status: 200,
        headers: { "Content-Type": "application/javascript; charset=utf-8", ...SECURITY_HEADERS }
      });
    }
    if (request.method === "POST" && path === "/api/query") {
      try {
        const body = await request.json();
        return jsonResponse(handleQuery(body));
      } catch (err) {
        return jsonResponse({ ok: false, error: err.message || "Invalid request" }, 400);
      }
    }
    return jsonResponse({ ok: false, error: "Not found" }, 404);
  }
};
# SQL CursorLab (`sql-cursor`)

Interactive SQL `WHERE` log-filter and keyset cursor pagination playground running on Cloudflare Workers.

## Features
- **SQL `WHERE` Evaluator**: Supports `=`, `!=`, `>`, `>=`, `<`, `<=`, `LIKE`, `IN (...)`, `AND`, `OR`, `NOT`, and parentheses over NDJSON or JSON array logs.
- **Keyset Cursor Pagination**: Generates and decodes opaque base64url cursor tokens `(sortField, id)` for deterministic forward/backward paging.
- **Live SQL & Index Plan**: Outputs copy-ready parameterized SQL (`($1, $2)`) and composite index DDL.
- **Strict Security**: Zero inline scripts/styles, strict CSP (`default-src 'self'`), and OWASP headers.

## Endpoints
- `GET /` — Responsive dark/light web UI
- `GET /health` — Health check (`{"ok":true}`)
- `POST /api/query` — Evaluates `where`, `sortField`, `sortDir`, `limit`, `cursor`, and `logs`
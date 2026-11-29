# Worker

One Cloudflare Worker serves the static app (`[assets]`, built into `../dist`) and, under `/api`,
the sync API (D1) that stores each signed-in user's vault, encrypted at rest. Paths below are relative to `/api`.

| Route | Description |
|---|---|
| `POST /auth` | `{credential}` (Google ID token) → `{token, exp, sub, email, name}` |
| `POST /signout` | revoke every session of the account |
| `GET /vault` | → `{version, data}` |
| `PUT /vault` | `{version, data}` → `{version}`, or `409` when `version` is stale |
| `DELETE /vault` | delete the user's cloud copy and revoke every session |

## Deploy

```bash
npx wrangler d1 create fable52-totp-db
```

Put the returned `database_id` into `wrangler.toml`, then:

```bash
npx wrangler d1 execute fable52-totp-db --remote --file schema.sql
```

```bash
openssl rand -base64 48 | npx wrangler secret put SESSION_SECRET
```

```bash
openssl rand -base64 48 | npx wrangler secret put VAULT_KEY
```

```bash
npm run deploy
```

`VAULT_KEY` encrypts every vault: rotating or losing it makes existing cloud copies unreadable
(devices keep their local copy and re-upload on the next sync after the rows are deleted).

## Configuration (`wrangler.toml`)

- `ALLOWED_ORIGINS` — extra origins allowed to call the API cross-origin (normally empty; the app is same-origin).
- `GOOGLE_CLIENT_ID` — OAuth client ID; must equal `googleClientId` in `js/config.js`.

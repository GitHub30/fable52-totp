CREATE TABLE IF NOT EXISTS vaults (
  sub        TEXT PRIMARY KEY,   -- Google account subject id
  version    INTEGER NOT NULL,   -- optimistic concurrency counter
  data       TEXT NOT NULL,      -- AES-256-GCM sealed vault (iv.ciphertext, base64)
  updated_at INTEGER NOT NULL
);

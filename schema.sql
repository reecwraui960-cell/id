CREATE TABLE IF NOT EXISTS links (
    slug TEXT PRIMARY KEY,
    destination TEXT NOT NULL,
    creation_type TEXT NOT NULL DEFAULT 'automatic',
    slug_length INTEGER NOT NULL,
    api_key_id TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_links_api_key ON links(api_key_id);
CREATE INDEX IF NOT EXISTS idx_links_created ON links(created_at);
CREATE TABLE IF NOT EXISTS clicks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL,
    country TEXT,
    device TEXT,
    browser TEXT,
    is_bot INTEGER DEFAULT 0,
    reason TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_clicks_slug ON clicks(slug);
CREATE INDEX IF NOT EXISTS idx_clicks_date ON clicks(created_at);
CREATE INDEX IF NOT EXISTS idx_clicks_bot ON clicks(is_bot);
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    rate_limit INTEGER NOT NULL DEFAULT 60,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    revoked_at TEXT,
    last_used_at TEXT
);
CREATE TABLE IF NOT EXISTS api_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    api_key_id TEXT,
    endpoint TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_api_requests_key ON api_requests(api_key_id);
CREATE INDEX IF NOT EXISTS idx_api_requests_date ON api_requests(created_at);

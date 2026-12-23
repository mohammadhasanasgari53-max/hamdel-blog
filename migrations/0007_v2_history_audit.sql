-- Version history and administrator audit trail. Additive only; existing content and accounts are preserved.
CREATE TABLE IF NOT EXISTS post_revisions (
 id TEXT PRIMARY KEY,
 post_id TEXT NOT NULL,
 created_by TEXT,
 title TEXT NOT NULL,
 excerpt TEXT NOT NULL DEFAULT '',
 body TEXT NOT NULL,
 language TEXT NOT NULL DEFAULT 'fa',
 status TEXT NOT NULL DEFAULT 'draft',
 cover_url TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE,
 FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_post_revisions_post_date ON post_revisions(post_id,created_at DESC);
CREATE TABLE IF NOT EXISTS admin_audit_logs (
 id TEXT PRIMARY KEY,
 actor_id TEXT,
 action TEXT NOT NULL,
 entity_type TEXT NOT NULL,
 entity_id TEXT NOT NULL DEFAULT '',
 details TEXT NOT NULL DEFAULT '{}',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(actor_id) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_audit_date ON admin_audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_audit_actor ON admin_audit_logs(actor_id,created_at DESC);

-- Additive staff-role assignments. Existing author/admin roles and all account data remain unchanged.
CREATE TABLE IF NOT EXISTS staff_roles (
 user_id TEXT PRIMARY KEY,
 role_key TEXT NOT NULL CHECK (role_key IN ('editor','moderator')),
 assigned_by TEXT,
 assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
 FOREIGN KEY(assigned_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_staff_roles_role ON staff_roles(role_key);

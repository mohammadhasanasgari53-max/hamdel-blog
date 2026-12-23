PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY,
 username TEXT NOT NULL UNIQUE,
 display_name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'author' CHECK (role IN ('author','admin')),
 bio TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS posts (
 id TEXT PRIMARY KEY,
 author_id TEXT NOT NULL,
 title TEXT NOT NULL,
 slug TEXT NOT NULL UNIQUE,
 excerpt TEXT NOT NULL DEFAULT '',
 body TEXT NOT NULL,
 language TEXT NOT NULL DEFAULT 'fa' CHECK (language IN ('fa','en')),
 status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','published','hidden')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 published_at TEXT,
 FOREIGN KEY(author_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_posts_public_date ON posts(status,published_at DESC);

CREATE TABLE IF NOT EXISTS categories (
 id TEXT PRIMARY KEY,
 name_fa TEXT NOT NULL,
 name_en TEXT NOT NULL,
 slug TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS post_categories (
 post_id TEXT NOT NULL,
 category_id TEXT NOT NULL,
 PRIMARY KEY(post_id,category_id),
 FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE,
 FOREIGN KEY(category_id) REFERENCES categories(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS reports (
 id TEXT PRIMARY KEY,
 post_id TEXT NOT NULL,
 reporter_email TEXT,
 reason TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'open',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE
);
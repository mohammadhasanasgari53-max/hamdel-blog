import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const html = read("../public/index.html");
const js = read("../public/app.js");
const css = read("../public/styles.css");
const worker = read("../src/worker.js");

test("all static DOM IDs used by the app exist exactly once", () => {
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]);
  const unique = new Set(ids);
  assert.equal(unique.size, ids.length, "duplicate HTML id attributes found");
  const references = [...js.matchAll(/\$\("([^"]+)"\)/g)].map((match) => match[1]);
  const missing = [...new Set(references.filter((id) => !unique.has(id)))];
  assert.deepEqual(missing, [], "app.js references missing HTML elements");
});

test("homepage includes accessible document landmarks and labels", () => {
  assert.match(html, /<html lang="fa" dir="rtl">/);
  assert.match(html, /href="#main"/);
  assert.match(html, /<main id="main">/);
  assert.match(html, /<nav[^>]+aria-label=/);
  assert.match(html, /aria-live="polite"/);
  assert.match(html, /<label[^>]+for="login-identity"/);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, "inline event handlers should not be used");
});

test("all referenced local assets exist", () => {
  for (const asset of ["../public/styles.css", "../public/app.js", "../public/favicon.svg"]) {
    assert.equal(existsSync(new URL(asset, import.meta.url)), true, asset + " is missing");
  }
  assert.match(html, /href="\/styles\.css/);
  assert.match(html, /src="\/app\.js/);
});

test("responsive and reduced-motion styles are present", () => {
  assert.match(css, /@media\s*\(max-width:/);
  assert.match(css, /@media\s*\(prefers-reduced-motion:\s*reduce\)/);
  assert.match(css, /:focus-visible/);
});

test("public post API supports safe parameterized filtering and pagination", () => {
  assert.ok(worker.includes('url.searchParams.get("category")'));
  assert.ok(worker.includes('url.searchParams.get("offset")'));
  assert.ok(worker.includes(".bind(...bindings,limit+1,offset)"));
  assert.ok(worker.includes("has_more:rows.length>limit"));
});

test("security response headers are configured", () => {
  for (const header of ["x-content-type-options", "referrer-policy", "permissions-policy", "x-frame-options"]) {
    assert.ok(worker.includes(header), header + " is missing");
  }
  assert.ok(worker.includes("content-security-policy"));
});

test("complete platform migration adds durable engagement and moderation tables", () => {
  const migration = read(" ../migrations/0004_complete_platform.sql".trim());
  for (const table of ["bookmarks", "post_views", "notifications", "moderation_reports", "rate_limits"]) {
    assert.match(migration, new RegExp("CREATE TABLE IF NOT EXISTS " + table));
  }
  assert.match(migration, /scheduled_at/);
  assert.match(migration, /parent_id/);
});

test("worker exposes bookmark, report, notification and scheduled publishing routes", () => {
  for (const route of ["/api/bookmarks", "/bookmark", "/report", "/api/notifications", "/api/admin/reports"]) {
    assert.ok(worker.includes(route), route + " route missing");
  }
  assert.match(worker, /async scheduled\(/);
  assert.match(worker, /scheduled_at/);
});

test("publishing interface exposes a scheduled date and user engagement controls", () => {
  assert.match(html, /id="post-schedule"/);
  assert.match(html, /id="bookmark-post"/);
  assert.match(html, /id="report-post"/);
  assert.match(js, /scheduled_at/);
  assert.match(js, /loadBookmarks/);
});

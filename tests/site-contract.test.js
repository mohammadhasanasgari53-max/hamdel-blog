import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const html = read("../public/index.html");
const js = read("../public/app.js");
const css = read("../public/styles.css");
const worker = read("../src/worker.js");
const privacy = read("../public/privacy.html");
const terms = read("../public/terms.html");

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
  for (const asset of ["../public/styles.css", "../public/app.js", "../public/favicon.svg", "../public/privacy.html", "../public/terms.html", "../public/legal.css", "../public/legal.js"]) {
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

test("public registration is enabled by default and can be explicitly disabled by the operator", () => {
  assert.match(worker, /PUBLIC_REGISTRATION_ENABLED==="false"/);
  assert.match(worker, /registration_enabled:env\.PUBLIC_REGISTRATION_ENABLED!=="false"/);
  assert.match(html, /id="registration-closed-notice"/);
  assert.match(html, /id="register-form" class="form-card" novalidate hidden/);
  assert.match(js, /async function loadPublicConfig/);
  assert.match(js, /registrationClosed:/);
  assert.match(js, /form\.hidden=!enabled/);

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

test("email security migration adds one-time token storage", () => {
  const migration = read("../migrations/0005_email_security.sql");
  assert.match(migration, /email_verified/);
  assert.match(migration, /CREATE TABLE IF NOT EXISTS email_tokens/);
  assert.match(migration, /reset_password/);
});

test("email verification, recovery and rate limiting are implemented server-side", () => {
  for (const route of ["/api/auth/verify-email/request", "/api/auth/verify-email", "/api/auth/password-reset/request", "/api/auth/password-reset/complete"]) {
    assert.ok(worker.includes(route), route + " missing");
  }
  assert.match(worker, /async function rateAllowed/);
  assert.match(worker, /RESEND_API_KEY/);
  assert.match(worker, /email_verified=1/);
});

test("accessible editor provides safe rich text, preview and local recovery", () => {
  assert.match(html, /editor-toolbar/);
  assert.match(html, /id="post-preview"/);
  assert.match(js, /function richBlocks/);
  assert.match(js, /restoreEditorDraft/);
  assert.match(js, /localStorage\.setItem\(key/);
  assert.ok(js.includes("const editorDraftKey=()=>currentUser?.id"));
});

test("notifications and threaded replies are wired", () => {
  assert.match(html, /id="notification-list"/);
  assert.match(js, /loadNotifications/);
  assert.match(js, /parent_id:replyToCommentId/);
  assert.match(worker, /parent_id,status\) VALUES/);
});


test("signed-in account exposes a focused workspace launcher instead of every workspace at once", () => {
  for (const id of ["open-editor", "open-my-posts", "open-admin"]) {
    assert.match(html, new RegExp('id="' + id + '"'));
  }
  assert.match(js, /function hideWorkspaces/);
  assert.match(js, /function showWorkspace/);
  assert.match(js, /document\.querySelectorAll\("\.workspace-back"\)/);
});

test("English and Persian interface labels cover the new workspace controls", () => {
  for (const key of ["accountOpen", "openEditor", "openMyPosts", "backToAccount", "recoveryHeading", "scheduleLabel", "previewPost", "userReports", "reply"]) {
    assert.ok(js.includes(key + ":"), key + " translation is missing");
  }
  assert.match(js, /data-i18n-aria/);
  assert.match(js, /aria-current/);
});

test("responsive workspace controls and forced-colors accessibility styles exist", () => {
  assert.match(css, /\.workspace-launchers/);
  assert.match(css, /@media\s*\(forced-colors:\s*active\)/);
  assert.match(css, /@media\s*\(max-width:\s*600px\)/);
});


test("English language mode translates static and dynamic interface strings", () => {
  assert.match(js, /localStorage\.getItem\("hb-language"\)/);
  assert.match(js, /localStorage\.setItem\("hb-language",lang\)/);
  assert.match(js, /function localizedError/);
  assert.match(js, /function statusLabel/);
  assert.match(js, /data-i18n-placeholder/);
  assert.match(js, /data-i18n-content/);
  assert.match(html, /data-i18n="skipMain"/);
  assert.match(html, /data-i18n="loadMore"/);
  assert.match(html, /data-i18n="resetSubmit"/);
  assert.match(html, /data-i18n-aria="mainNavigation"/);
});


test("every English interface key has a Persian translation", () => {
  const fa = js.match(/fa:\{([\s\S]*?)\},\nen:\{/);
  const en = js.match(/en:\{([\s\S]*?)\}\};\nconst say/);
  assert.ok(fa && en, "language dictionaries could not be located");
  const englishKeys = [...en[1].matchAll(/(?:^|,)([A-Za-z][A-Za-z0-9_]*):"/g)].map((m) => m[1]);
  const missing = englishKeys.filter((key) => !new RegExp("(?:^|,)" + key + ":").test(fa[1]));
  assert.deepEqual(missing, [], "Persian translations are missing");
});

test("hero topic labels use valid translated elements", () => {
  assert.doesNotMatch(html, /<\/span>\s+data-i18n=/);
  for (const key of ["artTopicOne", "artTopicTwo", "artTopicThree"]) {
    assert.match(html, new RegExp('<span data-i18n="' + key + '">'));
  }
});


test("worker applies rate limits to comments and public reports", () => {
  assert.match(worker, /rateAllowed\(env,"comment:/);
  assert.match(worker, /rateAllowed\(env,"report:/);
});

test("scheduled maintenance removes only expired temporary records", () => {
  assert.match(worker, /DELETE FROM sessions WHERE expires_at<=\?/);
  assert.match(worker, /DELETE FROM email_tokens WHERE expires_at<=\?/);
  assert.match(worker, /DELETE FROM rate_limits WHERE window_started<\?/);
});

test("security headers include HSTS and internal registration stages are not exposed", () => {
  assert.match(worker, /strict-transport-security/);
  assert.doesNotMatch(worker, /مرحله تشخیصی/);
});

test("successful account and comment messages are localized in both languages", () => {
  assert.match(js, /say\("recovery-status",localizedError\(d\.message\)\)/);
  assert.match(js, /say\("comment-status",localizedError\(d\.message\)\)/);
});


test("comment and report rate-limit messages have English translations", () => {
  assert.match(js, /errorTooManyComments:"You have submitted too many comments/);
  assert.match(js, /errorTooManyReports:"You have submitted too many reports/);
  assert.match(js, /تعداد دیدگاه‌های ارسالی بیش از حد مجاز است[^"]*":"errorTooManyComments"/);
  assert.match(js, /تعداد گزارش‌های ارسالی بیش از حد مجاز است[^"]*":"errorTooManyReports"/);
});


test("JSON request bodies have a bounded size and oversized input receives HTTP 413", () => {
  assert.match(worker, /MAX_JSON_BODY_BYTES=262144/);
  assert.match(worker, /request_body_too_large/);
  assert.match(worker, /},413\)/);
});

test("email verification and password reset use private fragments, not query strings", () => {
  assert.match(worker, /\/#verify=/);
  assert.match(worker, /\/#reset=/);
  assert.doesNotMatch(worker, /\/\?verify=/);
  assert.doesNotMatch(worker, /\/\?reset=/);
  assert.match(js, /new URLSearchParams\(location\.hash\.slice\(1\)\)/);
});

test("email verification and password reset tokens are consumed atomically", () => {
  assert.match(worker, /UPDATE users SET email_verified=1 WHERE id=\(SELECT user_id FROM email_tokens/);
  assert.match(worker, /DELETE FROM email_tokens WHERE token_hash=\? AND purpose='verify_email'/);
  assert.match(worker, /UPDATE users SET password_hash=\? WHERE id=\(SELECT user_id FROM email_tokens/);
  assert.match(worker, /DELETE FROM sessions WHERE user_id=\(SELECT user_id FROM email_tokens/);
});

test("sensitive one-time actions are rate limited", () => {
  assert.match(worker, /rateAllowed\(env,"reset-complete:/);
  assert.match(worker, /rateAllowed\(env,"verify-complete:/);
  assert.doesNotMatch(worker, /\/api\/admin\/bootstrap/);
});


test("new email tokens replace previous tokens atomically per account and purpose", () => {
  assert.match(worker, /await env\.DB\.batch\(\[\s*env\.DB\.prepare\("DELETE FROM email_tokens WHERE user_id=\? AND purpose=\?"\)/);
  assert.match(worker, /INSERT INTO email_tokens\(id,user_id,token_hash,purpose,expires_at\)/);
});

test("email links remain usable when the browser changes the hash without reloading", () => {
  assert.match(js, /window\.addEventListener\("hashchange",\(\)=>\{const params=new URLSearchParams\(location\.hash\.slice\(1\)\)/);
  assert.match(js, /reset-complete-form"\)\.classList\.remove\("hidden"\)/);
});


test("editor drafts are isolated by signed-in account", () => {
  assert.match(js, /const editorDraftKey=\(\)=>currentUser\?\.id\?"hb-editor-draft-v2:"\+currentUser\.id/);
  assert.match(js, /function restoreEditorDraft\(\)\{const key=editorDraftKey\(\);if\(!key\|\|editingId\)return/);
  assert.doesNotMatch(js, /const draftKey="hb-editor-draft-v1"/);
  assert.match(js, /restoreEditorDraft\(\);say\("auth-status",t\("loginSuccess"\)\)/);
  assert.match(js, /restoreEditorDraft\(\);say\("auth-status",t\("registerSuccess"\)\)/);
});

test("account changes clear editor fields and account deletion clears its local draft", () => {
  assert.match(js, /function clearEditorForAccountSwitch\(\)/);
  assert.match(js, /currentUser=null;clearEditorForAccountSwitch\(\)/);
  assert.match(js, /localStorage\.removeItem\(key\)/);
});

test("frontend assets use the updated cache version", () => {
  assert.ok(html.includes("styles.css?v=20261223-20"));
  assert.ok(html.includes("app.js?v=20261223-20"));
});


test("invalid JSON when editing a post returns a client error instead of a server exception", () => {
  assert.ok(worker.includes('const d=await readBody(request);\n    if(!d)return json({error:"داده ارسالی معتبر نیست."},400);\n    const title=clean(d.title'));
  assert.ok(js.includes('errorInvalidJSON:"داده ارسالی معتبر نیست."'));
  assert.ok(js.includes('errorInvalidJSON:"The request body is not valid JSON."'));
});

test("HSTS is enabled without applying it to every subdomain", () => {
  assert.match(worker, /strict-transport-security/);
  assert.ok(!worker.includes('strict-transport-security":"max-age=31536000; includeSubDomains'));
});

test("frontend cache version reflects final API validation changes", () => {
  assert.ok(html.includes("styles.css?v=20261223-20"));
  assert.ok(html.includes("app.js?v=20261223-20"));
});


test("public legal pages exist in Persian and English and are linked from the footer", () => {
  assert.ok(html.includes('href="/privacy.html" data-i18n="privacyPolicy"'));
  assert.ok(html.includes('href="/terms.html" data-i18n="termsOfUse"'));
  assert.ok(privacy.includes('id="fa-policy"'));
  assert.ok(privacy.includes('id="en-policy"'));
  assert.ok(terms.includes('id="fa-terms"'));
  assert.ok(terms.includes('id="en-terms"'));
});

test("legal pages disclose the verified site operator, privacy contact, and actual data practices", () => {
  assert.ok(privacy.includes("محمد حسن عسگری جمکرانی"));
  assert.ok(privacy.includes("mohammadhasanasgari53@gmail.com"));
  assert.ok(privacy.includes("Mohammad Hasan Asgari Jamkarani"));
  assert.ok(!privacy.includes("[real contact email]"));
  assert.ok(!privacy.includes("[نام مسئول سایت]"));
  assert.ok(privacy.includes("Cloudflare Workers and D1"));
  assert.ok(privacy.includes("up to 14 days"));
  assert.ok(terms.includes("parent or guardian"));
  assert.ok(terms.includes("Comments may require administrator approval"));
});


test("registration password visibility and screen-reader-friendly validation are available", () => {
  assert.match(html, /id="register-form" class="form-card" novalidate hidden/);
  assert.match(html, /id="reg-password-toggle"[^>]*aria-controls="reg-password"[^>]*aria-pressed="false"/);
  assert.match(html, /id="auth-status" class="status" role="alert" aria-live="assertive"/);
  assert.match(js, /function syncRegistrationPasswordToggle\(\)/);
  assert.match(js, /input\.type=input\.type==="password"\?"text":"password"/);
  assert.match(js, /if\(!form\.checkValidity\(\)\)/);
  assert.match(js, /active\.blur\(\)/);
  assert.match(js, /registrationValidation:/);
  assert.match(css, /\.password-field/);
});

test("first-admin bootstrap is removed after initial administrator setup", () => {
  assert.doesNotMatch(html, /admin-bootstrap-form|open-admin-setup|id="admin-setup"/);
  assert.doesNotMatch(js, /api\/admin\/bootstrap|admin-bootstrap-form|admin-setup/);
  assert.doesNotMatch(worker, /api\/admin\/bootstrap|ADMIN_BOOTSTRAP_SECRET/);
});
test("administrator control center supports site settings, editing, and moderation", () => {
  for (const id of ["admin-settings-form","admin-users","admin-posts","admin-comments","admin-reports","admin-categories","admin-search"]) assert.ok(html.includes('id="'+id+'"'));
  for (const route of ["/api/admin/settings","/api/admin/posts/","/api/admin/comments/","/api/admin/categories/"]) assert.ok(worker.includes(route));
  assert.match(worker,/comments_require_approval/);
  assert.match(worker,/public_registration_enabled/);
});


test("admin user management supports profile edits, safe reset emails and guarded deletion", () => {
  assert.match(worker, /\/api\/admin\/users\//);
  assert.match(worker, /password-reset/);
  assert.match(worker, /issueEmailToken\(env,target,"reset_password"\)/);
  assert.match(worker, /password_hash/);
  assert.match(worker, /DELETE FROM users WHERE id=\?/);
  assert.match(worker, /آخرین مدیر سایت قابل حذف نیست/);
  assert.match(worker, /email_verified=CASE WHEN/);
  assert.match(js, /Send password reset link/);
  assert.match(js, /ویرایش اطلاعات کاربر/);
  assert.match(js, /DELETE/);
});


test("version 2 migration adds post revisions and administrator audit history without destructive statements", () => {
  const migration = read("../migrations/0007_v2_history_audit.sql");
  assert.match(migration, /CREATE TABLE IF NOT EXISTS post_revisions/);
  assert.match(migration, /CREATE TABLE IF NOT EXISTS admin_audit_logs/);
  assert.doesNotMatch(migration, /DROP TABLE|DELETE FROM|TRUNCATE/i);
});

test("post revision history is permission-checked and supports restoration", () => {
  assert.ok(worker.includes('path.endsWith("/revisions")&&method==="GET"'));
  assert.ok(worker.includes('path.endsWith("/restore")&&method==="POST"'));
  assert.ok(worker.includes("INSERT INTO post_revisions"));
  assert.ok(js.includes("loadPostRevisions"));
});

test("administrator audit trail is protected and available in the control center", () => {
  assert.ok(worker.includes('path==="/api/admin/audit"&&method==="GET"'));
  assert.ok(worker.includes("async function auditAdmin"));
  assert.ok(html.includes('id="admin-audit"'));
  assert.ok(js.includes('api("/api/admin/audit")'));
});


test("administrator audit records password reset, settings, post, comment, and category changes", () => {
  for (const action of [
    '"user.password_reset.request"',
    '"settings.update"',
    '"post.delete"',
    '"post.status"',
    '"comment.delete"',
    '"category.create"',
    '"category.update"',
    '"category.delete"'
  ]) assert.ok(worker.includes(action), "missing audit event " + action);
});

test("SEO exposes robots, a dynamic published-post sitemap, and crawlable canonical post pages", () => {
  assert.ok(worker.includes('path==="/robots.txt"'));
  assert.ok(worker.includes('path==="/sitemap.xml"'));
  assert.ok(worker.includes("FROM posts WHERE status='published'"));
  assert.ok(worker.includes('rel="canonical"'));
  assert.ok(worker.includes("og:url"));
  assert.ok(worker.includes("seoPostMatch"));
  assert.ok(js.includes("pathPost=location.pathname.match"));
});


test("version 2 staff roles are additive and permission-checked on the server", () => {
  const migration = read("../migrations/0008_staff_roles.sql");
  assert.match(migration, /CREATE TABLE IF NOT EXISTS staff_roles/);
  assert.match(migration, /role_key IN \('editor','moderator'\)/);
  assert.match(migration, /FOREIGN KEY\(user_id\) REFERENCES users\(id\) ON DELETE CASCADE/);
  assert.match(worker, /hasStaffPermission/);
  assert.match(worker, /posts\.manage/);
  assert.match(worker, /comments\.moderate/);
  assert.match(worker, /reports\.moderate/);
  assert.match(worker, /user\.staff_role\.update/);
  assert.match(js, /currentUser\.staff_role/);
  assert.match(js, /Staff role/);
  assert.doesNotMatch(migration, /DROP TABLE|DELETE FROM|TRUNCATE/i);
});


test("public search normalizes Persian Arabic variants and searches tags and categories", () => {
  assert.ok(worker.includes("const normalizeSearch=value=>"));
  assert.ok(worker.includes('replace(/[يى]/g,"ی")'));
  assert.ok(worker.includes('replace(/ك/g,"ک")'));
  assert.ok(worker.includes("const searchColumn=column=>"));
  assert.ok(worker.includes("FROM post_tags pt JOIN tags t"));
  assert.ok(worker.includes("FROM post_categories pc JOIN categories c"));
  assert.ok(worker.includes('q.split(" ")'));
  assert.ok(worker.includes("CASE WHEN "));
});


test("Persian search suggestions are public, bounded and only include published posts", () => {
  assert.ok(worker.includes('if(path==="/api/search/suggestions"&&method==="GET")'));
  assert.ok(worker.includes("p.status='published'"));
  assert.ok(worker.includes("LIMIT 6"));
  assert.ok(worker.includes('searchColumn("p.title")'));
  assert.ok(html.includes('list="search-suggestions"'));
  assert.ok(html.includes('id="search-suggestions"'));
  assert.ok(js.includes("suggestionTimer"));
  assert.ok(js.includes("/api/search/suggestions?q="));
});

 
test("Persian and Arabic search normalization is consistent between query and stored text", () => {
  assert.match(worker, /SEARCH_CHAR_REPLACEMENTS/);
  assert.match(worker, /\["ئ","ی"\]/);
  assert.match(worker, /\["‌"," "\]/);
  assert.match(worker, /\["َ",""\]/);
  assert.match(worker, /SEARCH_CHAR_REPLACEMENTS\.reduce/);
  assert.match(worker, /replace\(\/ئ\/g,"ی"\)/);
});


test("admin backup export is protected, bounded and excludes authentication secrets", () => {
  const start = worker.indexOf('if(path==="/api/admin/backup"&&method==="GET")');
  assert.ok(start >= 0);
  const end = worker.indexOf('if(path==="/api/admin/overview"', start);
  const route = worker.slice(start, end);
  assert.match(route, /if\(!adminUser\(user\)\)/);
  assert.doesNotMatch(route, /password_hash|FROM sessions|FROM email_tokens|FROM rate_limits/);
  assert.match(route, /LIMIT 5001/);
  assert.match(route, /post_view_totals/);
  assert.match(route, /staff_roles/);
  assert.match(route, /moderation_reports/);
  assert.match(route, /8\*1024\*1024/);
  assert.match(route, /content-disposition/);
  assert.match(route, /backup\.export/);
  assert.match(html, /href="\/api\/admin\/backup"/);
  assert.match(html, /backupLimit/);
  assert.match(js, /backupDownload/);
});


test("version 2 renders threaded replies and supports individual notification read state", () => {
  assert.match(js, /const commentMap=new Map\(d\.comments\.map/);
  assert.match(js, /comment-replies/);
  assert.match(js, /Mark as read/);
  assert.match(js, /\/api\/notifications\//);
  assert.match(js, /encodeURIComponent\(n\.id\)/);
  assert.match(js, /unread=items\.filter/);
  assert.match(worker, /path\.startsWith\("\/api\/notifications\/"\)&&method==="PATCH"/);
});


test("email requests discard unusable one-time tokens when the provider fails without exposing account existence", () => {
  assert.match(worker, /if\(!response\.ok\)console\.warn\("Email provider request failed with status"/);
  assert.match(worker, /catch\(error\)\{\s*console\.warn\("Email provider request failed"\);\s*return false/);
  assert.match(worker, /if\(!sent\)await env\.DB\.prepare\("DELETE FROM email_tokens WHERE user_id=\? AND purpose='verify_email'"/);
  assert.match(worker, /if\(!sent\)await env\.DB\.prepare\("DELETE FROM email_tokens WHERE user_id=\? AND purpose='reset_password'"/);
  assert.equal((worker.match(/message:"درخواست بررسی شد\. اگر حسابی با این ایمیل وجود داشته باشد و ارسال ایمیل موفق باشد/g)||[]).length,2);
  assert.match(js, /emailRequestStatus:/);
});

test("screen-reader users receive focus at the heading after in-app navigation", () => {
  assert.match(js, /function focusSection\(id\)/);
  assert.match(js, /heading\.focus\(\{preventScroll:true\}\)/);
  assert.match(js, /focusSection\("account"\)/);
  assert.match(js, /focusSection\(id\)/);
  assert.match(js, /focusSection\("post-view"\)/);
  assert.match(css, /\.route-focus:focus/);
});


test("Persian and English dictionaries stay in sync and every static translation key exists", () => {
  const match = js.match(/const words=\\{\\s*fa:\\{([\\s\\S]*?)\\},\\s*en:\\{([\\s\\S]*?)\\}\\};/);
  assert.ok(match, "translation dictionaries should be discoverable");
  const keys = (block) => [...block.matchAll(/(?:^|,)([A-Za-z_$][\\w$]*):/g)].map((item) => item[1]).sort();
  assert.deepEqual(keys(match[1]), keys(match[2]), "Persian and English translation keys must match");
  const available = new Set(keys(match[1]));
  const referenced = [...html.matchAll(/data-i18n(?:-(?:aria|placeholder|title|content))?="([^"]+)"/g)].map((item) => item[1]);
  assert.deepEqual([...new Set(referenced.filter((key) => !available.has(key)))], [], "HTML translation references must exist in both dictionaries");
  assert.match(js, /document\\.documentElement\\.lang=lang/);
  assert.match(js, /document\\.documentElement\\.dir=lang===\\"fa\\"\?\\"rtl\\":\\"ltr\\"/);
  assert.match(js, /meta\\[data-i18n-content\\]/);
});

test("mobile reading layout uses one post column and comfortable touch target heights", () => {
  assert.match(css, /@media \\(max-width: 760px\\)\\s*\\{[\\s\\S]*?\\.post-grid\\s*\\{\\s*grid-template-columns: minmax\\(0, 1fr\\)/);
  assert.match(css, /\\.category-filter\\s*\\{\\s*min-height: 2\\.75rem/);
  assert.match(css, /\\.header-actions \\.button\\s*\\{\\s*min-height: 2\\.75rem/);
});

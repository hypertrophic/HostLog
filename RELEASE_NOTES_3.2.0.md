# HostLog 3.2.0 — release notes

A security and detection-quality release. Read the upgrade notes before deploying: blocking moved from `.htaccess` into the logger, and the dashboard has a new `bootstrap.php`.

## Security fixes

- **Login lockout is per visitor IP.** Before, five wrong passwords from anyone locked the owner out of the dashboard for 15 minutes, and a script could keep it locked forever. Now each IP has its own counter, repeat lockouts double (capped at 24 hours), the counter file is locked during updates, and old entries are pruned.
- **IP blocking works behind Cloudflare and other proxies.** `.htaccess` `Deny from` rules checked the proxy's address, so blocked visitors still got through while the dashboard said "Blocked". Blocks are now stored in `blocklist.json` and enforced by the logger, which knows the real visitor IP. Blocks can expire (1 hour to 30 days, or permanent), and the dashboard refuses to block your own current IP.
- **Forwarded-IP spoofing fixed.** With a trusted proxy configured, HostLog used the first `X-Forwarded-For` entry, which visitors control. It now reads the header right to left and takes the first address that is not a trusted proxy, in both the logger and the dashboard. This also makes Cloudflare in front of Hostinger CDN work, where `CF-Connecting-IP` is stripped.
- **Optional two-factor login (TOTP)** with replay protection. Run `php totp-setup.php` to create a secret.
- **Session cookie hardening:** `HttpOnly`, `SameSite=Strict`, `Secure` on HTTPS, strict session mode, cookie cleared on logout.
- **Security headers:** strict Content-Security-Policy with no inline scripts (all inline `onclick` handlers were replaced), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- **Logout is a POST with a CSRF token**, so other sites cannot log you out.
- **`whitelist.json` moved outside the web root**, into the `hostlog-config` folder.
- **No third-party requests:** Google Fonts replaced with bundled font files (SIL OFL 1.1).
- **Logger no longer leaks variables or function names** into WordPress or your app; it runs inside a closure with prefixed helper functions.
- **Stricter input checks** in dashboard actions (dates, domain arrays, string types, value length), and the dashboard `.htaccess` now uses Apache 2.4 syntax with a fallback.

## Detection fixes

- **Evasion-resistant path matching** in both analyzers. Paths are URL-decoded up to three times, lowercased, and cleaned of `//`, `./` and `../` before matching, and rules match in sub-folders. Previously missed examples that are now caught: `/%73hell.php`, `//shell.php`, `/wp-content/uploads/shell.php` (now rated as a shell probe, not reconnaissance), `/blog/xmlrpc.php`, `/app/.env`, `/%2eenv`, and brute force against `/blog/wp-login.php`.
- **Folder-boundary matching** removes false matches such as `/configurator` being treated as `/config`.
- **User enumeration** also detected through `?rest_route=/wp/v2/users` and `?author=` on any path.
- **Persistent threat alerts only for IPs that also sent flagged requests.** Search engines and normal returning visitors were previously rated MEDIUM threats.
- **HTTP status codes are logged** (`Status:200`), written when the request finishes. Old log lines without a status still parse.
- **Possible successful login after brute force:** when a burst of login POSTs includes a redirect (WordPress's answer to a correct password), the alert says so.
- **Flagged requests show their status code** in the dashboard and the Markdown report.
- **Configurable timezone** for the logger (`LOG_TIMEZONE`) and dashboard (`HOSTLOG_TIMEZONE`).
- **Dashboard analyses the last 7 days by default** with a period selector (24 hours to all logs), so large log folders no longer hit hosting time or memory limits.

## Easier and safer to install

- **New Quick start** for Hostinger with the real folder layout (`/home/u123456789/domains/yourdomain.com/public_html`) and an "Undo everything" table.
- **The logger can no longer take a website down.** A missing config file, a typo in it, or any runtime error now just turns logging off; the site keeps working. (In 3.1 a missing comma in the logger config made every page fail.)
- **Almost nothing to edit.** Logs go to a `logs` folder next to the logger by default, the dashboard finds `hostlog-config` automatically, lists every logged site by itself, and blocking needs no configuration (`logs/blocklist.json`). New users edit one domain line and paste one password line.
- **First-time password setup in the browser.** Until a password is set, the login page turns your chosen password into the config line, so nobody needs an online bcrypt generator. Nothing is saved and nobody can log in until the line is in `config.php`.
- **Setup check page** with plain-language checks (logger running, logs arriving, files writable, HTTPS, two-factor) and the exact `.htaccess` line for your account.
- **Two-factor wizard** that tests your authenticator code before you turn it on, so a mistyped key cannot lock you out.
- **`www.` handled automatically**: `example.com` in the logger config also logs `www.example.com`.
- **Friendly error pages** for a missing config folder or a typo in the dashboard config (with the line number).
- **Safer blocking default:** new blocks last 24 hours unless you choose otherwise.

## Hostinger CDN compatibility

- Works with no extra setup on Hostinger web hosting: the server puts the visitor's address in `REMOTE_ADDR`, so leave `$trusted_proxies` empty.
- The 403 sent to blocked IPs is marked `Cache-Control: private, no-store`, so the CDN never caches it for other visitors.
- Pages served from the CDN cache (or LiteSpeed's server cache) never reach PHP, so they are not logged or blocked. Logins, `wp-admin`, `xmlrpc.php` and form posts are not cached and are fully covered. See the README's "Hostinger CDN users" section.

## Not changed (by design)

- HostLog still only sees requests that run PHP. Static files (including a real `backup.zip` in `public_html`) are not logged or blocked; the README now explains this.
- "Good bot" user agents are not verified by reverse DNS. With the persistent-threat change above, a fake bot user agent no longer avoids any alert that matters: path-based detections still apply to it.

## Upgrade warning

1. Back up configs, `.htaccess` files, `whitelist.json` and logs.
2. Do not overwrite your existing `config.php` files; your paths and domains keep working. Upload the new `lib.php` and the new `bootstrap.php`. New settings have safe defaults, and blocking uses `blocklist.json` inside your existing `LOG_BASE_PATH` with no change needed.
3. The dashboard finds `hostlog-config` automatically when it sits in a folder above the dashboard; otherwise write its path in `bootstrap.php`. The three old `require_once` paths are gone.
4. Move `public_html/dashboard/whitelist.json` into `hostlog-config/`.
5. Old `# HostLog block` rules in `.htaccess` are no longer written. Set `HTACCESS_PATH` to that file to list and remove them from the dashboard, re-block the IPs you still need, then clear `HTACCESS_PATH`.
6. Cloudflare users: add Cloudflare's IP ranges to `$trusted_proxies` in both configs. Hostinger CDN users: leave it empty.

As before: test on a copy of your site first. Automated tests do not prove production readiness.

# HostLog - v3.2.0
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/hypertrophic/HostLog)

A logging, analysis, and threat detection system for PHP sites hosted on **Hostinger Web Hosting**. Built to fill the gap left by Hostinger's lack of accessible raw access logs.

---

## Three parts, one system

| | Logger | Analyzer | Dashboard |
|---|---|---|---|
| **Language** | PHP | Python | PHP |
| **Runs on** | Your Hostinger server | Your local machine | Your Hostinger server |
| **What it does** | Logs every request to daily files | Reads downloaded logs and generates a report | Live browser-based interface for analysis, blocking, and log management |
| **Output** | `.log` files outside `public_html` | Markdown report + blocklist file | Interactive dashboard |

### Repository structure

```
HostLog/
    README.md
    LICENSE
    PRIVATE/
        hostinger-logger/
            logger.php          ← upload outside public_html
            config.php          ← logger configuration
            .htaccess           ← drop in each site root
        hostlog-config/
            config.php          ← dashboard configuration (keep outside public_html)
            analyzer.php        ← dashboard analysis engine (keep outside public_html)
            lib.php             ← sessions, login protection, 2FA, blocklist (keep outside public_html)
            totp-setup.php      ← command-line helper to create a 2FA secret
    PUBLIC/
        dashboard/
            bootstrap.php       ← the one file you edit: path to hostlog-config
            index.php           ← login page
            dashboard.php       ← main dashboard view
            actions.php         ← AJAX endpoint for all dashboard actions
            assets/
                style.css
                app.js
                fonts/          ← bundled fonts (no Google Fonts requests)
            .htaccess           ← blocks directory listing and private files
    local-analyzer/
        analyzer.py             ← run locally after downloading logs
        config.json             ← analyzer configuration
        logs/                   ← place your downloaded logs here (read Note.md)
        reports/                ← reports saved here automatically (read Note.md)
```

> **Security note:** Everything inside `PRIVATE/` must be uploaded **outside** `public_html` on your server. Everything inside `PUBLIC/` goes inside `public_html`. See the [Logger Installation](#installation) and [Dashboard Installation](#dashboard-installation) sections.

---

## Why this exists

Hostinger shared hosting does not provide terminal access or raw Apache/Nginx log files. HostLog fills that gap — the logger runs automatically before every page load via `auto_prepend_file`, and the analyzer and dashboard process those logs to surface threats and suspicious activity.

### What HostLog cannot see

`auto_prepend_file` only runs when PHP runs. Files the web server sends directly — images, CSS, a `backup.zip`, a `.sql` dump or `.git/config` that really exists inside `public_html` — are **never logged and never blocked** by HostLog. Requests for such files that do *not* exist usually fall through to WordPress (or your PHP 404 page) and are logged normally. So HostLog will catch scanners looking for backups, but it cannot tell you that a real backup file was downloaded. Keep backups and dumps out of `public_html`.

---

## Part 1 — Logger

### Features

- Cloudflare and proxy-aware IP detection — supports `CF-Connecting-IP`, `X-Real-IP`, and `X-Forwarded-For`
- Proxy headers are only trusted from configured proxy IPs/CIDRs; untrusted headers are ignored
- Log injection prevention — strips newlines and control characters from all fields
- Automatic daily log files — one file per domain per day
- Automatic log rotation — archives files that exceed a configurable size limit
- Write-lock protected — prevents file corruption from concurrent requests
- Multi-domain support — log multiple sites into separate folders from one file
- Optional custom field — extract any value from the URL path per domain, with optional regex validation
- IP exclusion — skip logging for specific IPs (e.g., internal server IPs or your personal static IP)
- HTTP status code — each line is written when the request finishes, so it records the real status (200, 302, 404, 403…)
- IP blocking — refuses IPs on the dashboard's blocklist with a 403 before your site runs; uses the real visitor IP, so it works behind Cloudflare
- No side effects on your site — all logger code runs inside a function, so no variables leak into WordPress or your app
- Zero dependencies — pure PHP, no libraries, no Composer

### Log format

Each request is logged as a single pipe-separated line:

```
[2026-03-18 14:32:01] | 41.142.97.7 | GET /about | Status:200 | Ref:- | UA:Mozilla/5.0...
[2026-03-18 14:33:10] | 41.142.97.7 | GET /shop/item-123 | Status:200 | Ref:- | UA:... | ProductID:item-123
```

Logs written by versions before 3.2 have no `Status` field; the analyzer and dashboard read both formats.

| Field | Description |
|---|---|
| Timestamp | `Y-m-d H:i:s` |
| IP address | Real visitor IP, Cloudflare and proxy aware |
| Method + path | HTTP method and full request URI |
| Status | HTTP status code sent to the visitor (`-` if unknown) |
| Referer | Origin page if available, `-` if not |
| User agent | Browser or bot identifier |
| Custom field | Optional — any value extracted from the URL path |

### Installation

**Step 1 — Upload logger files**

From the `PRIVATE/hostinger-logger/` folder, upload `logger.php` and `config.php` to a folder **outside** `public_html`. On Hostinger this is typically:

```
/home/your-username/logger.php
/home/your-username/config.php
```

Use Hostinger's File Manager or SFTP to upload. Make sure you access your full hosting file system — not just your domain's `public_html` folder — so you can place the files outside the web root.

**Step 2 — Configure**

Edit `config.php` to match your setup:

```php
define('LOG_BASE_PATH', '/home/your-username/logs');

$host_map = [
    'example.com'     => 'Main',
    'sub.example.com' => 'Sub',
];

$ignore_ips = ['127.0.0.1', '::1'];
```

**Step 3 — Add .htaccess**

Add this line to the `.htaccess` file in the root of each site you want to log. Create it if it doesn't exist:

```apacheconf
# Add this line to your .htaccess for each website
php_value auto_prepend_file "/home/your-username/logger.php"
# Replace your-username with your actual Hostinger username
```

**Step 4 — Verify**

Visit your site and check the logs folder. You should see:

```
/home/your-username/logs/Main/access-2026-04-12.log
```

### Log file structure

```
/home/your-username/logs/
    Main/
        access-2026-04-12.log
        access-2026-04-11.log
    Sub/
        access-2026-04-12.log
        access-2026-04-12-1744123456.log   ← rotated file (size limit reached)
```

### Configuration reference

| Option | Type | Description |
|---|---|---|
| `LOG_BASE_PATH` | `string` | Absolute path to log storage folder |
| `$host_map` | `array` | Domain → folder name mapping |
| `$ignore_ips` | `array` | IPs that will never be logged |
| `$trusted_proxies` | `array` | Trusted proxy IPs or CIDRs allowed to supply forwarding headers; empty by default |
| `$custom_field` | `array\|null` | Custom field extraction config, or `null` to disable |
| `LOG_MAX_SIZE` | `int` | Max log file size in bytes before rotation (default: 5MB) |
| `CUSTOM_FIELD_PATTERN` | `string\|null` | Optional regex to validate extracted custom field values. Set to `null` to accept any value. |
| `BLOCKLIST_FILE` | `string` | Path to `blocklist.json` in your `hostlog-config` folder (written by the dashboard). Empty turns blocking off. |
| `LOG_TIMEZONE` | `string` | Timezone for timestamps and daily file names, e.g. `Africa/Casablanca`. Empty = server default. Use the same value as the dashboard's `HOSTLOG_TIMEZONE`. |

### Custom field

The logger can extract a value from the URL path for a specific domain. Useful for tracking identifiers like member IDs, product slugs, or any path-based parameter.

```php
$custom_field = [
    'domain' => 'sub.example.com',
    'label'  => 'MemberID',
];
```

To restrict the extracted value to a specific format, set a validation pattern:

```php
define('CUSTOM_FIELD_PATTERN', '#^ID\d+$#i');
```

This prevents noise like `robots.txt` from appearing as custom field values in your logs. Set to `null` to accept any value.

### Hostinger CDN users

No setup is needed. On Hostinger web hosting the server already replaces `REMOTE_ADDR` with the visitor's address when a request comes through Hostinger CDN, so HostLog logs and blocks real visitor IPs with `$trusted_proxies` left empty. Do **not** add Hostinger CDN addresses to `$trusted_proxies`.

Things to know when Hostinger CDN is on:

- **Cached requests never reach your site.** Static files are cached at the edge, and HTML pages are cached only if your site asks for it (for example the LiteSpeed Cache plugin marking a page public). A cached page view is not logged and cannot be blocked by HostLog. Logins, `wp-admin`, `xmlrpc.php`, form posts and most attack traffic are not cached, so they are logged and blocked as normal. The same applies to pages served from LiteSpeed's own server-side cache.
- **CDN-level blocks are invisible to HostLog.** Countries or bots blocked in the Hostinger CDN settings get a 403 at the edge and never appear in your logs.
- **Direct-to-server requests** that bypass the CDN are logged with their own address, and any forwarded headers they carry are ignored.
- **HostLog's own 403 for blocked IPs is sent with `Cache-Control: private, no-store`**, so the CDN never stores it and shows it to other visitors.
- **Cloudflare in front of Hostinger CDN:** Hostinger recommends using only one of the two. If you do run both, add Cloudflare's IP ranges to `$trusted_proxies`. Hostinger CDN removes `CF-Connecting-IP`, so HostLog finds the visitor by reading `X-Forwarded-For` from the right and skipping Cloudflare's addresses.

### Cloudflare users

By default forwarded IP headers are ignored. To log visitor IPs behind Cloudflare or another reverse proxy, add its current IP ranges as IPs or CIDRs to `$trusted_proxies` in the logger config. HostLog uses `CF-Connecting-IP` when present, otherwise reads `X-Forwarded-For` from right to left and takes the first address that is not a trusted proxy, so forged entries a visitor adds on the left are ignored. Keep the provider's published ranges up to date. When updating an existing installation, add this setting to your existing logger config.

### Security notes

- Keep `logger.php` and `config.php` outside `public_html`
- The logs folder is created with `0750` permissions — not world-readable
- Log entries are sanitized to prevent log injection attacks

---

## Part 2 — Analyzer

A local Python script that reads your downloaded log files and generates a detailed markdown report with threat detection, IP classification, and a blocklist file.

### Requirements

- Python 3.7+
- No external libraries required — standard library only
- Optional: `pip install tqdm` for a progress bar when reading large log sets

### Features

- Reads all log files for a domain at once — drop 30 days of logs and scan them together
- Cross-day IP tracking — detects slow attacks that stay under hourly thresholds
- Per-domain threshold overrides — set different limits for high-traffic or low-traffic domains
- Admin session detection — automatically excludes your own `/wp-admin/` activity from alerts
- Hosting infrastructure detection — auto-excludes server IPs by IPv6 prefix
- Threat classification with severity levels (HIGH / MEDIUM / LOW)
- Evasion-resistant path matching — paths are URL-decoded (repeatedly), lowercased, and cleaned of `//`, `./` and `../` before any rule runs, and rules match in sub-folders too, so `/%73hell.php`, `//xmlrpc.php` and `/blog/wp-login.php` are all caught
- Successful-login hint — when a brute-force burst ends in a redirect (how WordPress answers a correct password), the alert says so
- Custom field report section — aggregates and ranks any custom URL field values

**Detections:**

| Detection | Severity | Description |
|---|---|---|
| Request threshold exceeded | HIGH | IP exceeds req/hour limit — DDoS indicator |
| Daily request threshold | HIGH | IP exceeds req/day limit — DoS indicator |
| Login brute force | HIGH | 10+ POSTs to a login path in one hour; notes a possible successful login if one got a redirect |
| XML-RPC abuse | HIGH | 5+ POSTs to `xmlrpc.php` |
| User enumeration | HIGH/MEDIUM | Probe of `/wp-json/wp/v2/users` or `/?author=` |
| Shell / backdoor probe | HIGH | Request to known PHP shell filenames |
| Suspicious login referer | HIGH | Login POST from an external domain |
| Persistent threat | MEDIUM | IP that sent flagged requests and was active across 3+ distinct days (normal returning visitors are not alerted) |
| Distributed scan | MEDIUM | Multiple IPs sending uniform requests in same minute |
| Sensitive file exposure | MEDIUM | Request to backup or dump file paths |
| Reconnaissance / scan | MEDIUM | Request to sensitive paths |
| Automated scanner | LOW | Known scanner user agent or empty user agent |
| Probe | LOW | Disallowed HTTP method |

### Usage

**Step 1 — Download your logs**

Download your log files from Hostinger File Manager and place them in the `local-analyzer/logs/` folder:

```
local-analyzer/
    logs/
        Main/
            access-2026-04-01.log
            access-2026-04-02.log
            ...
        Sub/
            access-2026-04-01.log
```

**Step 2 — Configure**

Edit `local-analyzer/config.json` to match your domains and set your thresholds:

```json
"domains": {
    "example.com": {
        "folder": "Main"
    },
    "sub.example.com": {
        "folder": "Sub",
        "thresholds": {
            "requests_per_hour": 1000,
            "requests_per_day": 8000
        }
    }
}
```

Domains without a `thresholds` block inherit the global thresholds. Per-domain overrides only affect the thresholds you specify — all others fall back to the global values.

**Step 3 — Run**

```bash
cd local-analyzer
python analyzer.py
```

Or on some systems:

```bash
cd local-analyzer
python3 analyzer.py
```

**Step 4 — Check reports**

Reports are saved in `local-analyzer/reports/`:

```
local-analyzer/
    reports/
        report-example-com-2026-04-13_10-00-00.md
        blocklist-example-com.txt
```

The blocklist file contains all HIGH severity IPs, one per line, ready to paste into your `.htaccess` or firewall.

### Whitelist

Add trusted IPs, paths, or user agents to `config.json` to exclude them from analysis:

```json
"whitelist": {
    "ips": ["your.ip.here"],
    "paths": [],
    "user_agents": []
}
```

> **Note:** Your own IP may appear in flagged requests if you access your site's admin panel or make multiple requests in a short period. This is normal — simply add your IP to the whitelist before running the analyzer. Keep in mind that your IP may change every time you reconnect to the internet, so check it before each scan using a service like [whatismyip.com](https://www.whatismyip.com).

> **Important:** Remove your own IPs from the whitelist before sharing `config.json` anywhere.

### Configuration reference

| Key | Description |
|---|---|
| `logs_base_path` | Folder where your downloaded logs are placed |
| `domains` | Domain → folder mapping, with optional per-domain `thresholds` |
| `thresholds.requests_per_hour` | Global alert threshold per IP per hour |
| `thresholds.requests_per_day` | Global alert threshold per IP per day |
| `thresholds.login_posts_per_hour` | Brute force detection threshold |
| `thresholds.persistent_ip_days` | Days before an IP is flagged as persistent |
| `thresholds.xmlrpc_posts_per_session` | XML-RPC abuse threshold |
| `thresholds.distributed_scan_min_ips` | Min IPs in same minute to trigger distributed scan alert |
| `thresholds.distributed_scan_min_avg` | Min average requests per IP before distributed scan fires |
| `hosting_ipv6_prefixes` | IPv6 prefixes (full CIDR) auto-classified as hosting infrastructure |
| `wordpress_internal_paths` | Paths silently ignored (wp-cron, admin-ajax, etc.) |
| `sensitive_paths` | Paths that trigger reconnaissance alerts. All path lists match anywhere in the cleaned path at a folder boundary: `/config` matches `/config.php` and `/app/config/`, not `/configurator`. An entry containing `?` matches a query parameter (`/?author=`). |
| `shell_probe_paths` | Known PHP shell filenames — trigger HIGH alerts |
| `exposure_paths` | Backup and dump file paths |
| `xmlrpc_paths` | XML-RPC endpoint paths |
| `user_enumeration_paths` | User enumeration endpoint paths |
| `whitelist.ips` | IPs excluded from analysis |
| `whitelist.paths` | Paths excluded from analysis |
| `whitelist.user_agents` | User agents excluded from analysis |

---

## Part 3 — Dashboard

A browser-based interface hosted on your server. Password protected. Runs the full analysis engine in PHP 8.0 or newer — no Python or terminal required.

### Features

**Overview**
- Analysis period selector — last 24 hours, 7, 30 or 90 days, or all logs (default set by `DEFAULT_ANALYSIS_DAYS`, so busy sites stay fast)
- Per-domain summary table — entries, unique IPs, alert counts, log period
- Stat cards — total entries, HIGH alerts, flagged requests, blocked IPs

**Alerts & threat detection**
- Full PHP port of the analyzer's detection engine — same logic, same severity levels, runs live on the server
- Alerts panel grouped by severity (HIGH / MEDIUM / LOW) with one-click blocking
- Flagged requests table with threat classification and per-entry block button

**IP management**
- IP rankings by request count with inline bar chart
- One-click block for 1 hour, 24 hours, 7 days, 30 days or permanently — stored in `blocklist.json` and enforced by the logger with the real visitor IP, so it works behind Cloudflare
- Refuses to block your own current IP
- One-click unblock per IP, with expiry shown
- Unblock all button — also removes old `.htaccess` rules left by version 3.1 or earlier
- Classification labels — Admin session, Hosting infrastructure, Blocked

**Whitelist manager**
- Add or remove IPs, paths, or user agents at runtime
- Changes are stored in `whitelist.json` in your `hostlog-config` folder (outside the web root) and merged with config on next load. Entries defined in the dashboard config must be removed from that file.

**Log management**
- Download raw or filtered logs by domain and date range
- Delete logs by domain that are older than 30 / 60 / 90 days, or from a specific day
- Confirmation step before deletion

**Custom field export** *(only shown if a custom field is configured)*
- Aggregates URL-extracted values per domain with a date range selector
- CSV export sorted by count descending

**Auth and hardening**
- bcrypt password verification
- Optional two-factor login with any authenticator app (TOTP), with replay protection
- Lockout per visitor IP after 5 failed attempts, doubling on repeat (max 24 hours) — an attacker can only lock out themselves, never the owner
- Session cookie marked `HttpOnly`, `SameSite=Strict` and `Secure` on HTTPS; strict session mode
- CSRF token on all state-changing actions, including logout
- Session timeout after 30 minutes of inactivity
- Strict Content-Security-Policy (no inline scripts), `X-Frame-Options: DENY`, `no-store` caching
- No third-party requests — fonts are bundled locally

**UI**
- Dark and light theme with toggle, persisted in `localStorage`
- Animated grid login page, section transitions, hover lifts, toast notifications
- JetBrains Mono + Syne typography (bundled, SIL Open Font License)

### Dashboard installation

**Step 1 — Upload files to the correct locations**

The repository is split into `PRIVATE/` and `PUBLIC/` to make this straightforward:

Upload the contents of `PRIVATE/hostlog-config/` outside `public_html`:
```
/home/your-username/hostlog-config/
    config.php      ← dashboard configuration (never web-accessible)
    analyzer.php    ← analysis engine (never web-accessible)
    lib.php         ← shared security helpers (never web-accessible)
    totp-setup.php  ← optional, only needed to create a 2FA secret
```
PHP must be able to write to this folder: the dashboard stores `blocklist.json`, `whitelist.json` and login counters here.

Upload the contents of `PUBLIC/dashboard/` inside `public_html`:
```
/home/your-username/public_html/dashboard/
    index.php
    dashboard.php
    actions.php
    assets/
        style.css
        app.js
    .htaccess
```

Your full server layout should look like this:
```
/home/your-username/
    hostlog-config/
        config.php
        analyzer.php
        lib.php
    logs/
        Main/
        Sub/
    public_html/
        dashboard/
            bootstrap.php
            index.php
            dashboard.php
            actions.php
            assets/
                style.css
                app.js
                fonts/
            .htaccess
```

**Step 2 — Point the dashboard at its config**

Open `bootstrap.php` and replace `your-username` with your actual Hostinger username. This is the only path you edit in the dashboard files:

```php
define('HOSTLOG_CONFIG_DIR', '/home/your-username/hostlog-config');
```

**Step 3 — Keep the dashboard `.htaccess`**

Upload `PUBLIC/dashboard/.htaccess` with the other files. It turns off directory listing and refuses private files if one is ever copied into the web folder. It works on Apache 2.4, older Apache and LiteSpeed (Hostinger).

**Step 4 — Configure `config.php`**

Edit the dashboard `config.php` to set your password hash, log path, `.htaccess` path, and domain map:

```php
define('DASHBOARD_PASSWORD_HASH', '$2y$12$your-bcrypt-hash-here');
define('LOG_BASE_PATH',           '/home/your-username/logs');

$host_map = [
    'example.com'     => 'Main',
    'sub.example.com' => 'Sub',
];
```

To generate a bcrypt password hash without terminal access, use an online bcrypt generator or ask your local PHP environment:

```bash
php -r "echo password_hash('your-password', PASSWORD_BCRYPT);"
```

**Step 5 — Turn on blocking in the logger**

In the **logger's** `config.php`, set `BLOCKLIST_FILE` to the blocklist in your dashboard config folder:

```php
define('BLOCKLIST_FILE', '/home/your-username/hostlog-config/blocklist.json');
```

If you use Cloudflare, add its IP ranges to `$trusted_proxies` in **both** the logger and dashboard configs, so blocking and login protection see real visitor IPs. With Hostinger CDN, leave it empty.

**Step 6 — Turn on two-factor login (recommended)**

Run `php totp-setup.php` (on your own computer if your hosting has no terminal). Paste the printed `define('TOTP_SECRET', '...');` line into the dashboard `config.php`, and add the printed link or secret to an authenticator app (Google Authenticator, Aegis, 1Password, etc.). The login page then asks for a 6-digit code.

**Step 7 — Access the dashboard**

Visit `https://yourdomain.com/dashboard/` — you will be prompted to log in.

### Dashboard configuration reference

| Option | Description |
|---|---|
| `DASHBOARD_PASSWORD_HASH` | bcrypt hash of your dashboard password |
| `TOTP_SECRET` | Base32 secret for two-factor login; empty disables it |
| `COOKIE_SECURE` | `'auto'` (Secure on HTTPS), or `true` to always require HTTPS |
| `HOSTLOG_TIMEZONE` | Must match the logger's `LOG_TIMEZONE`; empty = server default |
| `$trusted_proxies` | Proxy IPs/CIDRs allowed to supply the visitor IP (same as the logger) |
| `BLOCKLIST_FILE` | Where blocks are stored; the logger's `BLOCKLIST_FILE` must point to the same file |
| `WHITELIST_FILE` | Where runtime whitelist edits are stored |
| `DEFAULT_ANALYSIS_DAYS` | Days analysed when the dashboard opens (default 7, `0` = all logs) |
| `SESSION_TIMEOUT` | Auto-logout after inactivity in seconds (default: 30 min) |
| `MAX_LOGIN_ATTEMPTS` | Failed attempts from one IP before that IP is locked out (default: 5) |
| `LOCKOUT_DURATION` | First lockout in seconds (default: 15 min); doubles on each repeat, max 24 hours |
| `LOG_BASE_PATH` | Must match your logger's `LOG_BASE_PATH` |
| `HTACCESS_PATH` | Upgrades only: the `.htaccess` holding old `# HostLog block` rules, so they can be listed and removed. Leave empty on new installs |
| `$host_map` | Must match your logger's `$host_map` |
| `$thresholds` | Global analysis thresholds |
| `$domain_thresholds` | Per-domain threshold overrides |

---

## Upgrading from 3.1

1. Back up your config files, `.htaccess` files, `whitelist.json` and logs.
2. Upload the new files, including `lib.php`. Do **not** overwrite your `config.php` files. In the **logger** config, add `BLOCKLIST_FILE` (required for blocking) and optionally `LOG_TIMEZONE`. New dashboard settings have safe defaults when your 3.1 config does not define them; add the ones you want to change (see the configuration table above).
3. Edit `bootstrap.php` instead of the three old `require_once` lines.
4. Move `public_html/dashboard/whitelist.json`, if you have one, into your `hostlog-config` folder.
5. Keep `HTACCESS_PATH` pointing at your old `.htaccess` for now, open **IP Blocking**, re-block the IPs you still want blocked, then click **Unblock All** once to remove the old rules — or clear `HTACCESS_PATH` and delete the `# HostLog block` lines yourself.

See `RELEASE_NOTES_3.2.0.md` for the full list of changes.

## Regression tests

Run `python3 -m unittest discover -s tests -v` from the repository root. The suite covers the logger (proxy handling, blocking, rotation), both analyzers (including evasion paths and PHP/Python parity), the dashboard over HTTP (per-IP lockout, cookies, headers, CSRF, logout, blocking) and TOTP. PHP is required for the PHP and dashboard integration tests; tests requiring PHP are skipped if it is unavailable. For the optional browser checks, install Playwright (`npm install --no-save playwright`), install Chromium, then run `node tests/browser_test.cjs` with `CHROMIUM_PATH` set to the Chromium executable if it is not `/usr/bin/chromium`.

## License

MIT — free to use, modify, and distribute with attribution.  
Created by [Wissam Boubkir](https://github.com/hypertrophic)

---

*Built for Hostinger Web Hosting. Tested on WordPress and static PHP sites.*

# HostLog - v3.2.1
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

## Quick start (Hostinger, about 10 minutes)

You need: a Hostinger web hosting plan, a PHP website (WordPress or any PHP site) and File Manager in hPanel. No terminal, no Cloudflare, no coding. Hostinger CDN can stay on.

**1. Download** the latest release zip from the [Releases page](https://github.com/hypertrophic/HostLog/releases) and unzip it on your computer.

**2. Open your home folder.** In hPanel go to **Websites → your site → File Manager**. File Manager opens inside your website's folder; click the **house icon (Home)** at the start of the path bar. You are in the right place when you see a `domains` folder (or `public_html`). This folder is private: nothing in it is reachable from the web except `public_html`.

**3. Upload two folders into the home folder:** `hostinger-logger` and `hostlog-config` (both are inside `PRIVATE/` in the zip). You should now have:

```
/home/u123456789/            ← your home folder (the number is your username)
    domains/
    hostinger-logger/        ← logger.php, config.php
    hostlog-config/          ← config.php, lib.php, analyzer.php, totp-setup.php
```

**4. Tell the logger your domain.** Open `hostinger-logger/config.php`, find the line `'example.com' => 'example.com',` and change both `example.com` to your domain (no `www.`, no `https://`). Keep the quotes and the comma. That is the only edit in this file. A typo here cannot break your site: the logger simply stops logging and the dashboard tells you.

**5. Upload the dashboard.** Open `domains/yourdomain.com/public_html` and upload the `dashboard` folder from `PUBLIC/`. Tip: rename it to something only you know, for example `hl-7f3k`, so bots do not find the login page.

**6. Set your password.** Visit `https://yourdomain.com/dashboard/` (or your renamed folder). The page shows **First-time setup**: type a password (12+ characters), click **Create config line**, and paste the line it gives you over the `DASHBOARD_PASSWORD_HASH` line in `hostlog-config/config.php`. Reload the page and log in.

**7. Switch the logger on.** In the dashboard open **Setup check**. It shows the exact line to add and the file to add it to, for example:

```apacheconf
php_value auto_prepend_file "/home/u123456789/hostinger-logger/logger.php"
```

Open `domains/yourdomain.com/public_html/.htaccess`, paste the line at the very top, save, and visit your site. If the site shows an error, delete the line again and the site is back immediately (the path was probably mistyped; copy it from Setup check).

**8. Check everything is green.** Reload **Setup check**. Turn on two-factor login from the same page if you like: it lets you test your authenticator code before anything changes.

That's it. Repeat step 4 (one more line in `$host_map`) and step 7 (the same line in that site's `.htaccess`) for each other website on the same hosting account.

### Undo everything

Every change is reversible from File Manager, and none of them can lock you out of your hosting:

| To… | Do this |
|---|---|
| Turn the logger off | Delete the `php_value auto_prepend_file` line from the site's `.htaccess` |
| Remove all IP blocks | Delete `logs/blocklist.json` in your home folder |
| Get back into the dashboard after too many wrong passwords | Delete `hostlog-config/.lockout.json` (or wait, the lockout is per IP and expires) |
| Turn off two-factor login (lost phone) | Set `define('TOTP_SECRET', '');` in `hostlog-config/config.php` |
| Reset the dashboard password | Put the original placeholder line back from the release zip; the login page shows First-time setup again |
| Remove HostLog completely | Delete the `.htaccess` line, the `dashboard` folder, `hostinger-logger`, `hostlog-config` and `logs` |

### Good to know

- **Your logs contain visitors' IP addresses**, which privacy laws such as the GDPR treat as personal data. Delete what you no longer need (Logs → Delete, e.g. older than 30 or 90 days) and mention logging in your privacy policy.
- **Prefer timed blocks** (the default is 24 hours). Mobile and home internet addresses are often shared by many people and change owners, so a permanent block can hit innocent visitors later.
- **You cannot block yourself** from the dashboard: it refuses your current IP.
- **Cloudflare is optional.** You only need the proxy settings below if you put Cloudflare in front of your site.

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

Follow the [Quick start](#quick-start-hostinger-about-10-minutes) above. In short: upload the `hostinger-logger` folder to your home folder (outside `public_html`), put your domain in `$host_map` in its `config.php`, and add one line to the top of the site's `.htaccess`:

```apacheconf
php_value auto_prepend_file "/home/u123456789/hostinger-logger/logger.php"
```

Your real path is shown in the dashboard's **Setup check**, or in hPanel under **Files → FTP Accounts** (the part before `/domains/...`). Logs appear in `/home/u123456789/logs/yourdomain.com/access-YYYY-MM-DD.log` after the first visit.

The logger is fail-safe: if its `config.php` is missing or has a typo, it logs nothing and your site keeps working. The only mistake that can break the site is a wrong path in the `.htaccess` line; deleting the line fixes it at once.

### Log file structure

```
/home/u123456789/logs/
    blocklist.json                         ← IPs blocked from the dashboard
    example.com/
        access-2026-04-12.log
        access-2026-04-11.log
    shop.example.com/
        access-2026-04-12.log
        access-2026-04-12-1744123456.log   ← rotated file (size limit reached)
```

### Configuration reference

| Option | Type | Description |
|---|---|---|
| `LOG_BASE_PATH` | `string` | Log folder. Default: `logs` next to the `hostinger-logger` folder |
| `$host_map` | `array` | Your domains → log folder names. `www.` is matched automatically |
| `$ignore_ips` | `array` | IPs that will never be logged |
| `$trusted_proxies` | `array` | Leave empty unless you use Cloudflare (see below) |
| `$custom_field` | `array\|null` | Custom field extraction config, or `null` to disable |
| `LOG_MAX_SIZE` | `int` | Max log file size in bytes before rotation (default: 5MB) |
| `CUSTOM_FIELD_PATTERN` | `string\|null` | Optional regex to validate extracted custom field values. Set to `null` to accept any value. |
| `BLOCKLIST_FILE` | `string` | Optional. Default: `blocklist.json` in the log folder, where the dashboard saves blocks. `''` turns blocking off. |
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
- Hosting infrastructure detection — server IPs (by IPv6 prefix) are left out of volume alerts, but their requests are still checked for attacks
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

The local analyzer is optional: the dashboard does the same analysis on your server. To use it, download the site folders from `logs/` in your Hostinger home folder and place them in the `local-analyzer/logs/` folder:

```
local-analyzer/
    logs/
        example.com/
            access-2026-04-01.log
            access-2026-04-02.log
            ...
        shop.example.com/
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
| `hosting_ipv6_prefixes` | IPv6 prefixes (full CIDR) treated as hosting infrastructure: left out of request-volume alerts and rankings, but still checked for attacks such as shell probes |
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
- IPv6 addresses are blocked per /64 network, because one IPv6 connection can switch between billions of addresses in its /64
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
- Lockout per visitor IP (per /64 network for IPv6) after 5 failed attempts, doubling on repeat (max 24 hours) — an attacker can only lock out themselves, never the owner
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

Follow steps 3, 5, 6 and 8 of the [Quick start](#quick-start-hostinger-about-10-minutes). Summary:

- `PRIVATE/hostlog-config/` goes in your **home folder**, outside `public_html`. PHP must be able to write to it (it is by default on Hostinger).
- `PUBLIC/dashboard/` goes inside the site's `public_html`; rename the folder if you like.
- The dashboard finds `hostlog-config` by itself by looking in the folders above it. Only if you put it somewhere unusual, write its full path in `dashboard/bootstrap.php`.
- The only required setting is the password: the login page creates the `DASHBOARD_PASSWORD_HASH` line for you on first visit. You never need an online "bcrypt generator".
- The dashboard lists every site the logger writes to; you do not have to repeat your domains in its config.
- **Setup check** in the dashboard confirms the logger is running, logs are arriving, files can be saved, HTTPS is on and two-factor login is set up, and tells you how to fix anything that is not.
- If the dashboard config has a typo, the dashboard shows which line to fix; your website is not affected.

Two-factor login can also be set up from a terminal with `php totp-setup.php` inside `hostlog-config`.

### Dashboard configuration reference

| Option | Description |
|---|---|
| `DASHBOARD_PASSWORD_HASH` | bcrypt hash of your dashboard password |
| `TOTP_SECRET` | Base32 secret for two-factor login; empty disables it |
| `COOKIE_SECURE` | `'auto'` (Secure on HTTPS), or `true` to always require HTTPS |
| `HOSTLOG_TIMEZONE` | Must match the logger's `LOG_TIMEZONE`; empty = server default |
| `LOG_BASE_PATH` | Default: `logs` next to `hostlog-config`, the same folder the logger uses by default |
| `$host_map` | Leave empty to show every logged site; fill only to rename sites in the dashboard |
| `$trusted_proxies` | Proxy IPs/CIDRs allowed to supply the visitor IP (same as the logger) |
| `BLOCKLIST_FILE` | Optional. Default: `blocklist.json` in `LOG_BASE_PATH`, which is where the logger looks |
| `WHITELIST_FILE` | Where runtime whitelist edits are stored |
| `DEFAULT_ANALYSIS_DAYS` | Days analysed when the dashboard opens (default 7, `0` = all logs) |
| `SESSION_TIMEOUT` | Auto-logout after inactivity in seconds (default: 30 min) |
| `MAX_LOGIN_ATTEMPTS` | Failed attempts from one IP before that IP is locked out (default: 5) |
| `LOCKOUT_DURATION` | First lockout in seconds (default: 15 min); doubles on each repeat, max 24 hours |
| `HTACCESS_PATH` | Upgrades only: the `.htaccess` holding old `# HostLog block` rules, so they can be listed and removed. Leave empty on new installs |
| `$thresholds` | Global analysis thresholds |
| `$domain_thresholds` | Per-domain threshold overrides |

---

## Upgrading from 3.1

1. Back up your config files, `.htaccess` files, `whitelist.json` and logs.
2. Upload the new files, including `lib.php`. Do **not** overwrite your `config.php` files: your existing paths and domains keep working. New settings have safe defaults when your 3.1 configs do not define them. Blocking uses `blocklist.json` inside your existing `LOG_BASE_PATH`, so it works without any change.
3. The dashboard finds `hostlog-config` by itself. If yours is not in a folder above the dashboard, write its path in `bootstrap.php`.
4. Move `public_html/dashboard/whitelist.json`, if you have one, into your `hostlog-config` folder.
5. Keep `HTACCESS_PATH` pointing at your old `.htaccess` for now, open **IP Blocking**, re-block the IPs you still want blocked, then click **Unblock All** once to remove the old rules — or clear `HTACCESS_PATH` and delete the `# HostLog block` lines yourself.

See the [v3.2.0 release notes](https://github.com/hypertrophic/HostLog/releases/tag/v3.2.0) for the full list of changes.

## Regression tests

Run `python3 -m unittest discover -s tests -v` from the repository root. The suite covers the logger (proxy handling, blocking, rotation), both analyzers (including evasion paths and PHP/Python parity), the dashboard over HTTP (per-IP lockout, cookies, headers, CSRF, logout, blocking) and TOTP. PHP is required for the PHP and dashboard integration tests; tests requiring PHP are skipped if it is unavailable. For the optional browser checks, install Playwright (`npm install --no-save playwright`), install Chromium, then run `node tests/browser_test.cjs` with `CHROMIUM_PATH` set to the Chromium executable if it is not `/usr/bin/chromium`.

## License

MIT — free to use, modify, and distribute with attribution.  
Created by [Wissam Boubkir](https://github.com/hypertrophic)

---

*Built for Hostinger Web Hosting. Tested on WordPress and static PHP sites.*

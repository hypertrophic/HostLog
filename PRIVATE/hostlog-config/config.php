<?php
// ============================================================
//  CONFIG.PHP — HostLog Dashboard Configuration
//  Keep this file outside public_html.
//  To generate a password hash, run:
//      php -r "echo password_hash('your-password', PASSWORD_BCRYPT);"
// ============================================================

// --- CREDENTIALS ---
// Replace with your bcrypt-hashed password
define('DASHBOARD_PASSWORD_HASH', '$2y$12$REPLACE_THIS_WITH_YOUR_ACTUAL_HASH');

// --- TWO-FACTOR LOGIN (optional, recommended) ---
// Generate a secret with:  php totp-setup.php   (run it from this folder)
// then scan the printed link with an authenticator app. Leave empty to disable.
define('TOTP_SECRET', '');

// --- SESSION SETTINGS ---
define('SESSION_TIMEOUT',    30 * 60);   // Auto-logout after 30 minutes of inactivity
define('SESSION_NAME',       'hostlog_session');

// --- LOCKOUT SETTINGS ---
define('MAX_LOGIN_ATTEMPTS', 5);         // Failed attempts before lockout
define('LOCKOUT_DURATION',   15 * 60);  // Lockout duration in seconds (15 min)
define('LOCKOUT_FILE',       __DIR__ . '/.lockout.json');   // Per-IP counters, outside web root
define('TOTP_STATE_FILE',    __DIR__ . '/.totp-state.json'); // Stops a 2FA code being used twice

// --- COOKIES ---
// 'auto' marks the session cookie Secure when the dashboard is served over HTTPS.
// Set to true to always require HTTPS (recommended once your site has SSL).
define('COOKIE_SECURE',      'auto');

// --- TIMEZONE ---
// Must match LOG_TIMEZONE in the logger config. Empty = server default.
define('HOSTLOG_TIMEZONE',   '');

// --- TRUSTED PROXIES ---
// Same list as the logger: forwarded IP headers are only trusted from these IPs/CIDRs.
// Hostinger CDN on web hosting: leave empty (REMOTE_ADDR is already the visitor).
// Cloudflare: list its IP ranges so login protection counts attempts per visitor.
$trusted_proxies = [];

// --- PATHS ---
// Must match your logger's config.php LOG_BASE_PATH
define('LOG_BASE_PATH',      '/home/your-username/logs');
define('BLOCKLIST_FILE',     __DIR__ . '/blocklist.json');  // Read by the logger; set the same path in its config
define('WHITELIST_FILE',     __DIR__ . '/whitelist.json');  // Runtime whitelist edits, outside web root

// Upgrading from 3.1 or earlier: the path of the .htaccess that holds old
// "# HostLog block" rules, so the dashboard can list and remove them. New blocks
// are never written there. Leave empty on new installs.
define('HTACCESS_PATH',      '');

// --- DASHBOARD ---
// How many days of logs the dashboard analyses by default (0 = all). Keeps page loads fast.
define('DEFAULT_ANALYSIS_DAYS', 7);

// --- DOMAIN MAP ---
// Must match your logger's config.php $host_map
$host_map = [
    'example.com'     => 'Main',
    'sub.example.com' => 'Sub',
];

// --- ANALYSIS THRESHOLDS ---
$thresholds = [
    'requests_per_hour'          => 300,
    'requests_per_day'           => 1000,
    'login_posts_per_hour'       => 10,
    'persistent_ip_days'         => 3,
    'xmlrpc_posts_per_session'   => 5,
    'distributed_scan_min_ips'   => 5,
    'distributed_scan_min_avg'   => 3,
];

// Per-domain threshold overrides (optional)
$domain_thresholds = [
    // 'sub.example.com' => ['requests_per_hour' => 1000, 'requests_per_day' => 8000],
];

// --- WHITELIST (separate from the local analyzer config.json) ---
$whitelist = [
    'ips'          => [],
    'paths'        => [],
    'user_agents'  => [],
];

// --- PATH LISTS ---
// Paths are URL-decoded, lowercased and cleaned (// and ../ removed) before matching.
// Each entry matches anywhere in the path, at a folder boundary: '/xmlrpc.php' also
// matches '/blog/xmlrpc.php', and '/config' matches '/config.php' but not '/configurator'.
// An entry with '?' matches a query parameter, e.g. '/?author=' matches '/blog/?author=1'.
$login_paths = ['/wp-login.php', '/login', '/admin/login'];

$wordpress_internal_paths = [
    '/wp-cron.php', '/wp-admin/admin-ajax.php',
    '/wp-admin/load-scripts.php', '/wp-admin/load-styles.php',
    '/wp-admin/async-upload.php', '/jetpack',
];

$sensitive_paths = [
    '/wp-login.php', '/wp-admin', '/xmlrpc.php', '/wp-config.php',
    '/.env', '/.git', '/wp-content/uploads', '/wp-includes',
    '/readme.html', '/license.txt', '/wp-json/wp/v2/users',
    '/wp-content/debug.log', '/phpmyadmin', '/config',
];

$shell_probe_paths = [
    '/wp_filemanager.php', '/filemanager.php', '/shell.php',
    '/cmd.php', '/c99.php', '/r57.php', '/b374k.php', '/alfa.php', '/wso.php',
];

$exposure_paths = [
    '/backup', '/backup.zip', '/backup.sql', '/db.sql',
    '/dump.sql', '/database.sql', '/wp-backup', '/.backup',
];

$xmlrpc_paths        = ['/xmlrpc.php'];
$user_enum_paths     = ['/wp-json/wp/v2/users', '/?author=', '/?rest_route=/wp/v2/users'];
$allowed_methods     = ['GET', 'POST'];

$suspicious_user_agents = [
    'sqlmap', 'nikto', 'wpscan', 'masscan', 'nmap', 'zgrab', 'nuclei',
    'python-requests', 'python-urllib', 'go-http-client', 'curl/',
    'wget/', 'scrapy', 'libwww-perl', 'semrush', 'ahrefsbot',
    'dotbot', 'majestic', 'petalbot',
];

$hosting_ipv6_prefixes = ['2a02:4780::/32'];

$known_good_bots = [
    'googlebot', 'bingbot', 'yandexbot', 'applebot',
    'claudebot', 'facebookexternalhit',
];

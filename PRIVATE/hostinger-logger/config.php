<?php
// ============================================================
//  CONFIG.PHP — Logger Configuration
//  Edit this file to match your hosting setup.
//  Include this file at the top of logger.php.
// ============================================================

// --- LOG STORAGE PATH ---
// Absolute path to the folder where logs will be stored.
// Must be outside public_html so logs are not browser-accessible.
// On Hostinger, this is typically: /home/your-username/logs
define('LOG_BASE_PATH', '/home/your-username/logs');

// --- DOMAIN → FOLDER MAP ---
// Map each domain or subdomain to a folder name under LOG_BASE_PATH.
// Logs for each domain will be saved in their own subfolder.
// Add or remove entries as needed.
$host_map = [
    'example.com'        => 'Main',
    'sub.example.com'    => 'Sub',
];

// --- IGNORE IPS ---
// IPs that will never be logged.
// Add your server's internal IPs and any static IP you want to exclude.
$ignore_ips = ['127.0.0.1', '::1'];

// --- TRUSTED PROXIES ---
// Forwarded IP headers are ignored unless REMOTE_ADDR matches one of these
// IPs or CIDR ranges.
// Hostinger CDN on Hostinger web hosting: leave this EMPTY. The server already
// puts the visitor's address in REMOTE_ADDR.
// Cloudflare: list the current official Cloudflare IP ranges.
$trusted_proxies = [];

// --- CUSTOM FIELD ---
// Optionally extract a custom value from the URL path for a specific domain.
// Useful for tracking identifiers like member IDs, product slugs, etc.
// Set to null to disable.
$custom_field = [
    'domain' => 'sub.example.com',   // Which domain to extract from
    'label'  => 'MemberID',          // Label used in the log entry
];
// Set to null to disable custom field extraction entirely:
// $custom_field = null;

// --- CUSTOM FIELD VALIDATION (optional) ---
// If set, only values matching this pattern will be logged.
// Leave as null to accept any value from the URL path.
define('CUSTOM_FIELD_PATTERN', null);
// Example: define('CUSTOM_FIELD_PATTERN', '#^ID\d+$#i');

// --- BLOCKLIST ---
// Path to the blocklist written by the HostLog dashboard (blocklist.json in your
// hostlog-config folder). Requests from listed IPs get a 403 before your site runs.
// This uses the real visitor IP, so blocking works behind Cloudflare.
// Leave empty to turn blocking off.
define('BLOCKLIST_FILE', '/home/your-username/hostlog-config/blocklist.json');

// --- TIMEZONE ---
// Timezone for log timestamps and daily file names, e.g. 'Africa/Casablanca' or 'UTC'.
// Use the same value as HOSTLOG_TIMEZONE in the dashboard config. Empty = server default.
define('LOG_TIMEZONE', '');

// --- LOG ROTATION SIZE ---
// Maximum log file size in bytes before rotation kicks in.
// Default: 5MB. A new file is created when this limit is reached.
define('LOG_MAX_SIZE', 5 * 1024 * 1024);

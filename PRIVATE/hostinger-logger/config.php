<?php
// ============================================================
//  CONFIG.PHP — Logger Configuration
//  Usually the ONLY thing to change here is $host_map (your domain names).
//  A typo in this file never breaks your website: the logger just stops
//  logging, and the dashboard's Setup check tells you.
// ============================================================

// --- LOG STORAGE PATH ---
// Folder where logs are stored. Must be outside public_html.
// The default puts it next to this folder: if this file is in
// /home/u123456789/hostinger-logger/, logs go to /home/u123456789/logs
// No change needed if you followed the Quick start.
define('LOG_BASE_PATH', dirname(__DIR__) . '/logs');

// --- YOUR DOMAINS ---  ← EDIT THIS
// Put your own domain on the left. The right side is the folder name its logs
// are saved in (letters, numbers, dots, dashes). "www." is handled automatically:
// 'example.com' also logs visits to www.example.com.
// One line per website. Keep the quotes and the comma at the end of each line.
$host_map = [
    'example.com' => 'example.com',
    // 'shop.example.com' => 'shop.example.com',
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
// Off by default. Example:
// $custom_field = [
//     'domain' => 'shop.example.com',  // Which domain to extract from
//     'label'  => 'ProductID',         // Label used in the log entry
// ];
$custom_field = null;

// --- CUSTOM FIELD VALIDATION (optional) ---
// If set, only values matching this pattern will be logged.
// Leave as null to accept any value from the URL path.
define('CUSTOM_FIELD_PATTERN', null);
// Example: define('CUSTOM_FIELD_PATTERN', '#^ID\d+$#i');

// --- BLOCKLIST ---
// The dashboard saves blocked IPs to blocklist.json inside the logs folder, and the
// logger refuses them with a 403. Nothing to set up. To use another file, or ''
// to turn blocking off:
// define('BLOCKLIST_FILE', '');

// --- TIMEZONE ---
// Timezone for log timestamps and daily file names, e.g. 'Africa/Casablanca' or 'UTC'.
// Use the same value as HOSTLOG_TIMEZONE in the dashboard config. Empty = server default.
define('LOG_TIMEZONE', '');

// --- LOG ROTATION SIZE ---
// Maximum log file size in bytes before rotation kicks in.
// Default: 5MB. A new file is created when this limit is reached.
define('LOG_MAX_SIZE', 5 * 1024 * 1024);

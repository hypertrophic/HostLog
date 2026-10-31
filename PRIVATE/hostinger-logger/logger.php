<?php
// ============================================================
//  LOGGER.PHP — Secure Visitor Logger for Hostinger
//  Location: outside public_html (e.g. /home/your-username/)
//  Triggered automatically via auto_prepend_file in .htaccess
// ============================================================

require_once __DIR__ . '/config.php';

// --- 1. GET REAL IP ---
// Forwarded headers are attacker-controlled unless the immediate peer is trusted.
function ip_in_cidr(string $ip, string $cidr): bool {
    $parts = explode('/', $cidr, 2);
    $address = @inet_pton($ip);
    $network = @inet_pton($parts[0]);
    if ($address === false || $network === false || strlen($address) !== strlen($network)) return false;
    $maxBits = strlen($address) * 8;
    if (isset($parts[1]) && (!ctype_digit($parts[1]) || (int)$parts[1] > $maxBits)) return false;
    $bits = isset($parts[1]) ? (int)$parts[1] : $maxBits;
    $bytes = intdiv($bits, 8);
    if (substr($address, 0, $bytes) !== substr($network, 0, $bytes)) return false;
    $remaining = $bits % 8;
    return !$remaining || ((ord($address[$bytes]) ^ ord($network[$bytes])) & (0xff << (8 - $remaining))) === 0;
}

function get_real_ip(): string {
    global $trusted_proxies;
    $peer = $_SERVER['REMOTE_ADDR'] ?? '';
    if (!filter_var($peer, FILTER_VALIDATE_IP)) return '0.0.0.0';
    $trusted = false;
    foreach ($trusted_proxies ?? [] as $range) {
        if (ip_in_cidr($peer, $range)) { $trusted = true; break; }
    }
    if ($trusted) {
        // Only configure proxies that overwrite/clean these headers themselves.
        foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR'] as $header) {
            if (empty($_SERVER[$header])) continue;
            $candidate = trim(explode(',', $_SERVER[$header])[0]);
            if (filter_var($candidate, FILTER_VALIDATE_IP)) return $candidate;
        }
    }
    return $peer;
}

// --- 2. SANITIZE STRINGS (prevent log injection) ---
function sanitize_log_field(string $value, int $max_length = 300): string {
    $value = preg_replace('/[\r\n\t|]/', ' ', $value);
    $value = preg_replace('/[\x00-\x1F\x7F]/', '', $value);
    return substr(trim($value), 0, $max_length);
}

// --- 3. RESOLVE HOST TO FOLDER ---
$host        = $_SERVER['HTTP_HOST'] ?? 'unknown';
$folder_name = $host_map[$host] ?? null;

// If the host is not in the map, skip logging entirely
if ($folder_name === null) return;

// --- 4. COLLECT AND SANITIZE REQUEST DATA ---
$ip = get_real_ip();

// Skip ignored IPs (internal server IPs, static personal IPs, etc.)
if (isset($ignore_ips) && in_array($ip, $ignore_ips)) return;

$time       = date('Y-m-d H:i:s');
$method     = sanitize_log_field($_SERVER['REQUEST_METHOD']  ?? 'UNKNOWN', 10);
$request    = sanitize_log_field($_SERVER['REQUEST_URI']     ?? '/', 500);
$user_agent = sanitize_log_field($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown');
$referer    = sanitize_log_field($_SERVER['HTTP_REFERER']    ?? '-') ?: '-';

// --- 5. EXTRACT CUSTOM FIELD (optional, configured in config.php) ---
$custom_value = '';
if (!empty($custom_field) && $host === $custom_field['domain']) {
    $path         = parse_url($request, PHP_URL_PATH) ?? '/';
    $raw_value    = sanitize_log_field(basename($path), 100);
    $pattern      = defined('CUSTOM_FIELD_PATTERN') ? CUSTOM_FIELD_PATTERN : null;
    if ($pattern === null || preg_match($pattern, $raw_value)) {
        $custom_value = $raw_value;
    }
}

// --- 6. LOG FOLDER SETUP ---
$domain_logs_folder = LOG_BASE_PATH . '/' . $folder_name;

if (!is_dir($domain_logs_folder)) {
    if (!@mkdir($domain_logs_folder, 0750, true) && !is_dir($domain_logs_folder)) return;
}

// --- 7. LOG PATH ---
$log_file = $domain_logs_folder . '/access-' . date('Y-m-d') . '.log';

// --- 8. BUILD LOG ENTRY ---
$log_parts = [
    "[{$time}]",
    $ip,
    "{$method} {$request}",
    "Ref:{$referer}",
    "UA:{$user_agent}",
];

if ($custom_value !== '' && !empty($custom_field)) {
    $log_parts[] = "{$custom_field['label']}:{$custom_value}";
}

$log_entry = implode(' | ', $log_parts) . "\n";

// --- 9. WRITE TO LOG (with write-lock to prevent corruption) ---
// Lock a separate stable file so rotation and append cannot race each other.
$lock = fopen($domain_logs_folder . '/.hostlog.lock', 'c');
if ($lock && flock($lock, LOCK_EX)) {
    clearstatcache(true, $log_file);
    if (is_file($log_file) && filesize($log_file) >= LOG_MAX_SIZE) {
        $archive = $domain_logs_folder . '/access-' . date('Y-m-d') . '-' . time() . '-' . bin2hex(random_bytes(4)) . '.log';
        if (!rename($log_file, $archive)) { flock($lock, LOCK_UN); fclose($lock); return; }
    }
    file_put_contents($log_file, $log_entry, FILE_APPEND);
    flock($lock, LOCK_UN);
}
if ($lock) fclose($lock);

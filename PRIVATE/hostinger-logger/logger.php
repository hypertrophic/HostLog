<?php
// ============================================================
//  LOGGER.PHP — Secure Visitor Logger for Hostinger
//  Location: outside public_html (e.g. /home/your-username/)
//  Triggered automatically via auto_prepend_file in .htaccess
//
//  Runs before every PHP request. It:
//    1. works out the real visitor IP (proxy-aware, spoof-resistant)
//    2. refuses IPs on the HostLog blocklist (works behind Cloudflare)
//    3. writes one log line when the request finishes, with its status code
//  Everything runs inside a function so no variables leak into your site.
// ============================================================

if (!function_exists('hostlog_logger_ip_in_cidr')) {

function hostlog_logger_ip_in_cidr(string $ip, string $cidr): bool {
    $parts   = explode('/', $cidr, 2);
    $address = @inet_pton($ip);
    $network = @inet_pton($parts[0]);
    if ($address === false || $network === false || strlen($address) !== strlen($network)) return false;
    $maxBits = strlen($address) * 8;
    if (isset($parts[1]) && (!ctype_digit($parts[1]) || (int)$parts[1] > $maxBits)) return false;
    $bits  = isset($parts[1]) ? (int)$parts[1] : $maxBits;
    $bytes = intdiv($bits, 8);
    if (substr($address, 0, $bytes) !== substr($network, 0, $bytes)) return false;
    $remaining = $bits % 8;
    return !$remaining || ((ord($address[$bytes]) ^ ord($network[$bytes])) & (0xff << (8 - $remaining))) === 0;
}

// Forwarded headers are attacker-controlled unless the immediate peer is trusted.
// On Hostinger web hosting with Hostinger CDN, REMOTE_ADDR is already the visitor,
// so leave $trusted_proxies empty there. Configure it only for a proxy that shows up
// as REMOTE_ADDR, such as Cloudflare.
function hostlog_logger_is_trusted(string $ip, array $trusted_proxies): bool {
    foreach ($trusted_proxies as $range) {
        if (hostlog_logger_ip_in_cidr($ip, $range)) return true;
    }
    return false;
}

function hostlog_logger_real_ip(array $trusted_proxies): string {
    $peer = $_SERVER['REMOTE_ADDR'] ?? '';
    if (!filter_var($peer, FILTER_VALIDATE_IP)) return '0.0.0.0';
    if (!hostlog_logger_is_trusted($peer, $trusted_proxies)) return $peer;

    // Cloudflare sets this and overwrites any client value. Hostinger CDN strips it.
    $cf = trim($_SERVER['HTTP_CF_CONNECTING_IP'] ?? '');
    if (filter_var($cf, FILTER_VALIDATE_IP)) return $cf;

    // X-Forwarded-For: each proxy appends the address that connected to it, so read
    // right to left and return the first address that is not one of our proxies.
    // Left-hand entries can be forged by the client and are never used.
    $xff = array_reverse(array_map('trim', explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '')));
    foreach ($xff as $candidate) {
        if (!filter_var($candidate, FILTER_VALIDATE_IP)) break;
        if (!hostlog_logger_is_trusted($candidate, $trusted_proxies)) return $candidate;
    }

    $real = trim($_SERVER['HTTP_X_REAL_IP'] ?? '');
    if (filter_var($real, FILTER_VALIDATE_IP) && !hostlog_logger_is_trusted($real, $trusted_proxies)) return $real;

    return $peer;
}

// Prevents log injection: no newlines, control characters or field separators.
function hostlog_logger_sanitize(string $value, int $max_length = 300): string {
    $value = preg_replace('/[\r\n\t|]/', ' ', $value);
    $value = preg_replace('/[\x00-\x1F\x7F]/', '', $value);
    return substr(trim($value), 0, $max_length);
}

// IPv6 users normally get a whole /64 network and can switch addresses inside it
// at will, so IPv6 blocks apply to the /64. IPv4 addresses are used as they are.
function hostlog_logger_block_key(string $ip): string {
    if (strpos($ip, ':') === false) return $ip;
    $bin = @inet_pton($ip);
    if ($bin === false || strlen($bin) !== 16) return $ip;
    return inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8)) . '/64';
}

function hostlog_logger_is_blocked(string $ip, string $file): bool {
    if ($file === '' || !is_file($file)) return false;
    // Shared lock: the dashboard rewrites this file under an exclusive lock.
    $fh = @fopen($file, 'r');
    if (!$fh) return false;
    flock($fh, LOCK_SH);
    $raw = stream_get_contents($fh);
    flock($fh, LOCK_UN);
    fclose($fh);
    if ($raw === false || $raw === '') return false;
    $list = json_decode($raw, true);
    if (!is_array($list)) return false;
    $entry = $list[hostlog_logger_block_key($ip)] ?? $list[$ip] ?? null;
    if (!is_array($entry)) return false;
    $until = (int)($entry['until'] ?? 0);
    return $until === 0 || $until > time();
}

function hostlog_logger_write(string $folder, string $entry, int $max_size): void {
    if (!is_dir($folder) && !@mkdir($folder, 0750, true) && !is_dir($folder)) return;
    $log_file = $folder . '/access-' . date('Y-m-d') . '.log';
    // Lock a separate stable file so rotation and append cannot race each other.
    $lock = @fopen($folder . '/.hostlog.lock', 'c');
    if (!$lock) return;
    if (flock($lock, LOCK_EX)) {
        clearstatcache(true, $log_file);
        if (is_file($log_file) && filesize($log_file) >= $max_size) {
            $archive = $folder . '/access-' . date('Y-m-d') . '-' . time() . '-' . bin2hex(random_bytes(4)) . '.log';
            if (!@rename($log_file, $archive)) { flock($lock, LOCK_UN); fclose($lock); return; }
        }
        @file_put_contents($log_file, $entry, FILE_APPEND);
        flock($lock, LOCK_UN);
    }
    fclose($lock);
}

}

(static function (): void {
  // Fail-safe: nothing in HostLog may ever take your website down. If the config is
  // missing or has a typo, or anything else goes wrong, logging is skipped and your
  // site keeps working. The dashboard's setup check reports the problem.
  try {
    $config = __DIR__ . '/config.php';
    if (!is_file($config)) return;
    try {
        require $config;   // defines $host_map, $ignore_ips, $trusted_proxies, $custom_field
    } catch (\Throwable $e) {
        error_log('HostLog: logger config.php could not be loaded (' . $e->getMessage() . '). Logging is off until it is fixed.');
        return;
    }
    if (!defined('LOG_BASE_PATH') || !isset($host_map) || !is_array($host_map)) return;
    $log_max_size  = defined('LOG_MAX_SIZE') ? (int)LOG_MAX_SIZE : 5 * 1024 * 1024;
    $blocklist     = defined('BLOCKLIST_FILE') ? (string)BLOCKLIST_FILE : LOG_BASE_PATH . '/blocklist.json';

    if (defined('LOG_TIMEZONE') && LOG_TIMEZONE !== '') @date_default_timezone_set(LOG_TIMEZONE);

    $ip       = hostlog_logger_real_ip(is_array($trusted_proxies ?? null) ? $trusted_proxies : []);
    $raw_host = (string)($_SERVER['HTTP_HOST'] ?? 'unknown');
    $host     = strtolower(preg_replace('/:\d+$/', '', $raw_host));
    $bare     = preg_replace('/^www\./', '', $host);
    // "www.example.com" and "example.com" share a folder unless both are listed.
    $folder_name = $host_map[$raw_host] ?? $host_map[$host] ?? $host_map[$bare] ?? $host_map['www.' . $bare] ?? null;
    if ($folder_name !== null && !preg_match('/^[A-Za-z0-9._-]+$/', (string)$folder_name)) $folder_name = null;
    $blocked  = hostlog_logger_is_blocked($ip, $blocklist);
    $ignored  = in_array($ip, is_array($ignore_ips ?? null) ? $ignore_ips : [], true);

    // --- LOG ON SHUTDOWN (so the final status code is known) ---
    if ($folder_name !== null && !$ignored) {
        $time       = date('Y-m-d H:i:s');
        $method     = hostlog_logger_sanitize($_SERVER['REQUEST_METHOD']  ?? 'UNKNOWN', 10);
        $request    = hostlog_logger_sanitize($_SERVER['REQUEST_URI']     ?? '/', 500);
        $user_agent = hostlog_logger_sanitize($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown');
        $referer    = hostlog_logger_sanitize($_SERVER['HTTP_REFERER']    ?? '-') ?: '-';

        // Optional custom field extracted from the URL path (configured in config.php)
        $custom_value = '';
        $custom_label = '';
        if (!empty($custom_field) && is_array($custom_field) && $bare === preg_replace('/^www\./', '', strtolower((string)($custom_field['domain'] ?? '')))) {
            $path      = parse_url($request, PHP_URL_PATH) ?? '/';
            $raw_value = hostlog_logger_sanitize(basename((string)$path), 100);
            $pattern   = defined('CUSTOM_FIELD_PATTERN') ? CUSTOM_FIELD_PATTERN : null;
            if ($pattern === null || @preg_match($pattern, $raw_value)) $custom_value = $raw_value;
            $custom_label = preg_replace('/\W/', '', (string)($custom_field['label'] ?? ''));
        }
        $folder = LOG_BASE_PATH . '/' . $folder_name;

        register_shutdown_function(static function () use ($time, $ip, $method, $request, $referer, $user_agent, $custom_label, $custom_value, $folder, $log_max_size): void {
            try {
                $status = http_response_code();
                $error  = error_get_last();
                if ($error && in_array($error['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) $status = 500;
                $parts = [
                    "[{$time}]",
                    $ip,
                    "{$method} {$request}",
                    'Status:' . (is_int($status) && $status > 0 ? $status : '-'),
                    "Ref:{$referer}",
                    "UA:{$user_agent}",
                ];
                if ($custom_value !== '' && $custom_label !== '') $parts[] = "{$custom_label}:{$custom_value}";
                hostlog_logger_write($folder, implode(' | ', $parts) . "\n", $log_max_size);
            } catch (\Throwable $e) {
                // Never let logging break the response.
            }
        });
    }

    // --- BLOCKLIST ---
    // Checked against the real visitor IP, so it also works behind Cloudflare.
    if ($blocked) {
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        // Never let a CDN cache this 403 and serve it to other visitors.
        header('Cache-Control: private, no-store, max-age=0');
        echo "Forbidden\n";
        exit;
    }
  } catch (\Throwable $e) {
    // Fail open: a HostLog problem must not stop your site.
  }
})();

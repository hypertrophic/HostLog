<?php
// ============================================================
//  LIB.PHP — Shared helpers for the HostLog dashboard
//  Keep this file outside public_html, next to config.php.
//  Sessions, login protection, TOTP, blocklist and whitelist.
// ============================================================

// ─── DEFAULTS FOR SETTINGS ADDED IN 3.2 ─────────────────────
// A 3.1 config.php keeps working: anything it does not define gets a safe default.

if (!defined('LOG_BASE_PATH'))         define('LOG_BASE_PATH',         dirname(__DIR__) . '/logs');
if (!defined('LOCKOUT_FILE'))          define('LOCKOUT_FILE',          __DIR__ . '/.lockout.json');
if (!defined('TOTP_SECRET'))           define('TOTP_SECRET',           '');
if (!defined('TOTP_STATE_FILE'))       define('TOTP_STATE_FILE',       __DIR__ . '/.totp-state.json');
if (!defined('COOKIE_SECURE'))         define('COOKIE_SECURE',         'auto');
if (!defined('HOSTLOG_TIMEZONE'))      define('HOSTLOG_TIMEZONE',      '');
if (!defined('BLOCKLIST_FILE'))        define('BLOCKLIST_FILE',        LOG_BASE_PATH . '/blocklist.json'); // the logger's default
if (!defined('WHITELIST_FILE'))        define('WHITELIST_FILE',        __DIR__ . '/whitelist.json');
if (!defined('HTACCESS_PATH'))         define('HTACCESS_PATH',         '');
if (!defined('DEFAULT_ANALYSIS_DAYS')) define('DEFAULT_ANALYSIS_DAYS', 7);
if (!isset($trusted_proxies))          $trusted_proxies = [];

define('HOSTLOG_PLACEHOLDER_HASH', '$2y$12$REPLACE_THIS_WITH_YOUR_ACTUAL_HASH');

// Empty $host_map: use every site folder the logger has created under LOG_BASE_PATH.
if (empty($host_map)) {
    $host_map = [];
    foreach (glob(LOG_BASE_PATH . '/*', GLOB_ONLYDIR) ?: [] as $folder) {
        $name = basename($folder);
        if (preg_match('/^[A-Za-z0-9._-]+$/', $name)) $host_map[$name] = $name;
    }
    ksort($host_map);
}

// ─── IP HELPERS ─────────────────────────────────────────────

function hostlog_ip_in_cidr(string $ip, string $cidr): bool {
    $parts   = explode('/', $cidr, 2);
    $address = @inet_pton($ip);
    $network = @inet_pton($parts[0]);
    if ($address === false || $network === false || strlen($address) !== strlen($network)) return false;
    $maxBits = strlen($address) * 8;
    if (isset($parts[1]) && (!ctype_digit($parts[1]) || (int)$parts[1] > $maxBits)) return false;
    $bits      = isset($parts[1]) ? (int)$parts[1] : $maxBits;
    $bytes     = intdiv($bits, 8);
    if (substr($address, 0, $bytes) !== substr($network, 0, $bytes)) return false;
    $remaining = $bits % 8;
    return !$remaining || ((ord($address[$bytes]) ^ ord($network[$bytes])) & (0xff << (8 - $remaining))) === 0;
}

function hostlog_is_trusted_proxy(string $ip): bool {
    global $trusted_proxies;
    foreach ($trusted_proxies ?? [] as $range) {
        if (hostlog_ip_in_cidr($ip, $range)) return true;
    }
    return false;
}

/**
 * Visitor IP, using the same rules as the logger. Forwarded headers are read only when
 * REMOTE_ADDR is a configured proxy; X-Forwarded-For is read right to left so forged
 * left-hand entries are ignored. Behind Hostinger CDN on web hosting REMOTE_ADDR is
 * already the visitor, so no proxy needs configuring.
 */
function hostlog_client_ip(): string {
    $peer = $_SERVER['REMOTE_ADDR'] ?? '';
    if (!filter_var($peer, FILTER_VALIDATE_IP)) return '0.0.0.0';
    if (!hostlog_is_trusted_proxy($peer)) return $peer;

    $cf = trim($_SERVER['HTTP_CF_CONNECTING_IP'] ?? '');
    if (filter_var($cf, FILTER_VALIDATE_IP)) return $cf;

    foreach (array_reverse(array_map('trim', explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'] ?? ''))) as $candidate) {
        if (!filter_var($candidate, FILTER_VALIDATE_IP)) break;
        if (!hostlog_is_trusted_proxy($candidate)) return $candidate;
    }

    $real = trim($_SERVER['HTTP_X_REAL_IP'] ?? '');
    if (filter_var($real, FILTER_VALIDATE_IP) && !hostlog_is_trusted_proxy($real)) return $real;

    return $peer;
}

function hostlog_is_valid_ip(string $ip): bool {
    return filter_var($ip, FILTER_VALIDATE_IP) !== false;
}

/**
 * Key used for lockouts and blocks. IPv6 users normally get a whole /64 network and
 * can switch addresses inside it at will, so IPv6 is handled per /64. Accepts an IP or
 * an IPv6 "/64" key; returns null for anything else.
 */
function hostlog_block_key(string $value): ?string {
    $value = trim($value);
    if (substr($value, -3) === '/64') $value = substr($value, 0, -3);
    $bin = @inet_pton($value);
    if ($bin === false || !hostlog_is_valid_ip($value)) return null;
    if (strlen($bin) === 4) return $value;
    return inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8)) . '/64';
}

// ─── SESSION AND HEADERS ────────────────────────────────────

function hostlog_is_https(): bool {
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') return true;
    if (($_SERVER['SERVER_PORT'] ?? '') == 443) return true;
    // Only affects the cookie's Secure flag, so a spoofed header cannot weaken anything.
    return strtolower($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
}

function hostlog_start_session(): void {
    if (defined('HOSTLOG_TIMEZONE') && HOSTLOG_TIMEZONE !== '') date_default_timezone_set(HOSTLOG_TIMEZONE);

    $secure = defined('COOKIE_SECURE') && COOKIE_SECURE !== 'auto' ? (bool)COOKIE_SECURE : hostlog_is_https();
    $path   = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/') . '/';

    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_trans_sid', '0');
    session_name(SESSION_NAME);
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => $path,
        'secure'   => $secure,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();

    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Cache-Control: no-store');
    header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'");
}

function hostlog_is_authenticated(): bool {
    return !empty($_SESSION['authenticated']) && !empty($_SESSION['last_activity'])
        && (time() - $_SESSION['last_activity']) <= SESSION_TIMEOUT;
}

function hostlog_end_session(): void {
    $_SESSION = [];
    if (session_status() === PHP_SESSION_ACTIVE) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires' => time() - 3600, 'path' => $p['path'], 'secure' => $p['secure'],
            'httponly' => true, 'samesite' => 'Strict',
        ]);
        session_destroy();
    }
}

function hostlog_csrf_token(): string {
    if (empty($_SESSION['csrf_token'])) $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf_token'];
}

function hostlog_csrf_valid($token): bool {
    return !empty($_SESSION['csrf_token']) && is_string($token) && hash_equals($_SESSION['csrf_token'], $token);
}

// ─── JSON FILE STORE (locked read-modify-write) ─────────────

/**
 * Runs $fn on the decoded JSON content of $path while holding an exclusive lock.
 * $fn receives the array by reference; its return value is passed back.
 */
function hostlog_json_update(string $path, callable $fn) {
    if (!is_dir(dirname($path))) @mkdir(dirname($path), 0750, true);
    $fh = @fopen($path, 'c+');
    if (!$fh) throw new RuntimeException('Cannot open ' . basename($path));
    try {
        if (!flock($fh, LOCK_EX)) throw new RuntimeException('Cannot lock ' . basename($path));
        $raw  = stream_get_contents($fh);
        $data = $raw !== '' ? json_decode($raw, true) : [];
        if (!is_array($data)) $data = [];
        $result = $fn($data);
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        fflush($fh);
        flock($fh, LOCK_UN);
        return $result;
    } finally {
        fclose($fh);
    }
}

function hostlog_json_read(string $path): array {
    if (!is_file($path)) return [];
    $fh = @fopen($path, 'r');
    if (!$fh) return [];
    flock($fh, LOCK_SH);
    $data = json_decode(stream_get_contents($fh), true);
    flock($fh, LOCK_UN);
    fclose($fh);
    return is_array($data) ? $data : [];
}

// ─── LOGIN PROTECTION (per IP) ──────────────────────────────

/** Seconds the given IP is still locked out for, or 0. */
function hostlog_lockout_remaining(string $ip): int {
    $ip   = hostlog_block_key($ip) ?? $ip;
    $data = hostlog_json_read(LOCKOUT_FILE);
    $until = (int)($data[$ip]['locked_until'] ?? 0);
    return max(0, $until - time());
}

/** Records a failed attempt. Returns seconds locked (0 if not locked yet) and attempts left. */
function hostlog_lockout_fail(string $ip): array {
    $ip = hostlog_block_key($ip) ?? $ip;
    return hostlog_json_update(LOCKOUT_FILE, function (array &$data) use ($ip) {
        $now = time();
        // Prune stale entries so a distributed attack cannot grow the file without limit.
        foreach ($data as $k => $v) {
            if (!is_array($v) || (($v['last'] ?? 0) < $now - 86400 && ($v['locked_until'] ?? 0) < $now)) unset($data[$k]);
        }
        if (count($data) > 5000) {
            uasort($data, fn($a, $b) => ($a['last'] ?? 0) <=> ($b['last'] ?? 0));
            $data = array_slice($data, -5000, null, true);
        }
        $e = $data[$ip] ?? ['attempts' => 0, 'locked_until' => 0, 'lockouts' => 0, 'last' => 0];
        // A quiet hour resets the counter.
        if ($e['last'] < $now - 3600 && $e['locked_until'] < $now) { $e['attempts'] = 0; }
        $e['attempts']++;
        $e['last'] = $now;
        $locked = 0;
        if ($e['attempts'] >= MAX_LOGIN_ATTEMPTS) {
            // Each repeat lockout doubles, capped at 24 hours.
            $e['lockouts']     = min(10, ($e['lockouts'] ?? 0) + 1);
            $locked            = min(86400, LOCKOUT_DURATION * (2 ** ($e['lockouts'] - 1)));
            $e['locked_until'] = $now + $locked;
            $e['attempts']     = 0;
        }
        $data[$ip] = $e;
        return ['locked' => $locked, 'left' => MAX_LOGIN_ATTEMPTS - $e['attempts']];
    });
}

function hostlog_lockout_clear(string $ip): void {
    $ip = hostlog_block_key($ip) ?? $ip;
    hostlog_json_update(LOCKOUT_FILE, function (array &$data) use ($ip) { unset($data[$ip]); });
}

// ─── TOTP (RFC 6238, optional second factor) ────────────────

function hostlog_totp_new_secret(): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $secret = '';
    foreach (str_split(random_bytes(20)) as $byte) $secret .= str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT);
    $out = '';
    foreach (str_split($secret, 5) as $chunk) $out .= $alphabet[bindec(str_pad($chunk, 5, '0'))];
    return $out;
}

function hostlog_totp_enabled(): bool {
    return defined('TOTP_SECRET') && TOTP_SECRET !== '';
}

function hostlog_base32_decode(string $b32): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $b32 = strtoupper(preg_replace('/[\s=]/', '', $b32));
    $bits = '';
    foreach (str_split($b32) as $c) {
        $v = strpos($alphabet, $c);
        if ($v === false) return '';
        $bits .= str_pad(decbin($v), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) $out .= chr(bindec($byte));
    }
    return $out;
}

function hostlog_totp_code(string $secret, int $counter): string {
    $key  = hostlog_base32_decode($secret);
    $hash = hash_hmac('sha1', pack('N2', intdiv($counter, 2 ** 32), $counter % (2 ** 32)), $key, true);
    $off  = ord($hash[19]) & 0x0f;
    $num  = ((ord($hash[$off]) & 0x7f) << 24) | (ord($hash[$off + 1]) << 16) | (ord($hash[$off + 2]) << 8) | ord($hash[$off + 3]);
    return str_pad((string)($num % 1000000), 6, '0', STR_PAD_LEFT);
}

/** Accepts the current code or one step either side, and refuses a code that was already used. */
function hostlog_totp_verify(string $code): bool {
    if (!preg_match('/^\d{6}$/', $code)) return false;
    $now = intdiv(time(), 30);
    foreach ([0, -1, 1] as $drift) {
        $counter = $now + $drift;
        if (!hash_equals(hostlog_totp_code(TOTP_SECRET, $counter), $code)) continue;
        return hostlog_json_update(TOTP_STATE_FILE, function (array &$data) use ($counter) {
            if (($data['last_counter'] ?? -1) >= $counter) return false; // replay
            $data['last_counter'] = $counter;
            return true;
        });
    }
    return false;
}

// ─── BLOCKLIST (enforced by the logger) ─────────────────────

/** Active blocks as key => ['until' => int (0 = permanent), 'added' => int]. Keys: IPv4 or IPv6 /64. */
function hostlog_blocklist(): array {
    $now  = time();
    $list = [];
    foreach (hostlog_json_read(BLOCKLIST_FILE) as $ip => $e) {
        $until = (int)($e['until'] ?? 0);
        if ($until === 0 || $until > $now) $list[$ip] = ['until' => $until, 'added' => (int)($e['added'] ?? 0)];
    }
    return $list;
}

function hostlog_block(string $ip, int $seconds): bool {
    $ip = hostlog_block_key($ip) ?? $ip;
    return hostlog_json_update(BLOCKLIST_FILE, function (array &$data) use ($ip, $seconds) {
        $now = time();
        foreach ($data as $k => $e) {
            if ((int)($e['until'] ?? 0) !== 0 && (int)$e['until'] <= $now) unset($data[$k]);
        }
        if (isset($data[$ip])) return false;
        $data[$ip] = ['until' => $seconds > 0 ? $now + $seconds : 0, 'added' => $now];
        return true;
    });
}

function hostlog_unblock(string $ip): bool {
    $legacyIp = $ip;
    $ip = hostlog_block_key($ip) ?? $ip;
    $removed = hostlog_json_update(BLOCKLIST_FILE, function (array &$data) use ($ip) {
        if (!isset($data[$ip])) return false;
        unset($data[$ip]);
        return true;
    });
    return hostlog_legacy_unblock($legacyIp) || $removed;
}

function hostlog_unblock_all(): int {
    $n = hostlog_json_update(BLOCKLIST_FILE, function (array &$data) {
        $c = count($data);
        $data = [];
        return $c;
    });
    return $n + hostlog_legacy_unblock(null);
}

// Versions before 3.2 wrote "Deny from" rules to .htaccess. Those rules do not work
// behind a CDN, so 3.2 lists them for clean-up but never writes new ones.

function hostlog_legacy_blocked(): array {
    if (!defined('HTACCESS_PATH') || HTACCESS_PATH === '' || !is_file(HTACCESS_PATH)) return [];
    preg_match_all('/# HostLog block\r?\nDeny from ([\d\.a-fA-F:]+)/', file_get_contents(HTACCESS_PATH), $m);
    return $m[1] ?? [];
}

/** Removes one legacy rule ($ip) or all of them (null). Returns the number removed. */
function hostlog_legacy_unblock(?string $ip): int {
    if (!defined('HTACCESS_PATH') || HTACCESS_PATH === '' || !is_file(HTACCESS_PATH)) return 0;
    $content = file_get_contents(HTACCESS_PATH);
    $target  = $ip === null ? '[\d\.a-fA-F:]+' : preg_quote($ip, '/');
    $new     = preg_replace('/\r?\n# HostLog block\r?\nDeny from ' . $target . '\r?\n/', "\n", $content, -1, $count);
    if ($count > 0) file_put_contents(HTACCESS_PATH, $new, LOCK_EX);
    return $count;
}

// ─── WHITELIST ──────────────────────────────────────────────

function hostlog_runtime_whitelist(): array {
    $wl = hostlog_json_read(WHITELIST_FILE);
    foreach (['ips', 'paths', 'user_agents'] as $k) $wl[$k] = array_values(array_filter((array)($wl[$k] ?? []), 'is_string'));
    return $wl;
}

function hostlog_effective_whitelist(): array {
    global $whitelist;
    $runtime = hostlog_runtime_whitelist();
    $out = [];
    foreach (['ips', 'paths', 'user_agents'] as $k) {
        $out[$k] = array_values(array_unique(array_merge($whitelist[$k] ?? [], $runtime[$k])));
    }
    return $out;
}

// ─── ANALYZER CONFIG ────────────────────────────────────────

function hostlog_analyzer_config(): array {
    global $thresholds, $login_paths, $wordpress_internal_paths, $sensitive_paths,
           $shell_probe_paths, $exposure_paths, $xmlrpc_paths, $user_enum_paths,
           $allowed_methods, $suspicious_user_agents, $known_good_bots, $hosting_ipv6_prefixes;
    return [
        'thresholds'               => $thresholds,
        'whitelist'                => hostlog_effective_whitelist(),
        'login_paths'              => $login_paths,
        'wordpress_internal_paths' => $wordpress_internal_paths,
        'sensitive_paths'          => $sensitive_paths,
        'shell_probe_paths'        => $shell_probe_paths,
        'exposure_paths'           => $exposure_paths,
        'xmlrpc_paths'             => $xmlrpc_paths,
        'user_enum_paths'          => $user_enum_paths,
        'allowed_methods'          => $allowed_methods,
        'suspicious_user_agents'   => $suspicious_user_agents,
        'known_good_bots'          => $known_good_bots,
        'hosting_ipv6_prefixes'    => $hosting_ipv6_prefixes,
    ];
}

// ─── SETUP CHECK ────────────────────────────────────────────

function hostlog_password_is_set(): bool {
    return DASHBOARD_PASSWORD_HASH !== HOSTLOG_PLACEHOLDER_HASH
        && (password_get_info(DASHBOARD_PASSWORD_HASH)['algo'] ?? null) !== null
        && password_get_info(DASHBOARD_PASSWORD_HASH)['algoName'] !== 'unknown';
}

/** Where the logger most likely is, so the setup check can print the exact .htaccess line. */
function hostlog_guess_logger_path(): ?string {
    $active = (string)ini_get('auto_prepend_file');
    if ($active !== '' && is_file($active)) return $active;
    $home = dirname(HOSTLOG_CONFIG_DIR);
    foreach ([$home . '/hostinger-logger/logger.php', $home . '/logger.php'] as $candidate) {
        if (is_file($candidate)) return $candidate;
    }
    return null;
}

/**
 * Plain-language checks for the Setup check panel.
 * Each item: ['status' => 'ok'|'warn'|'fail', 'title' => ..., 'detail' => ... (HTML-safe text)].
 */
function hostlog_setup_checks(): array {
    global $host_map;
    $checks = [];

    $loggerActive = function_exists('hostlog_logger_real_ip');
    $loggerPath   = hostlog_guess_logger_path();
    $siteHtaccess = rtrim((string)($_SERVER['DOCUMENT_ROOT'] ?? ''), '/') . '/.htaccess';
    if ($loggerActive) {
        $checks[] = ['status' => 'ok', 'title' => 'Logger is running on this website', 'detail' => ''];
    } else {
        $line = $loggerPath !== null
            ? 'php_value auto_prepend_file "' . $loggerPath . '"'
            : 'php_value auto_prepend_file "' . dirname(HOSTLOG_CONFIG_DIR) . '/hostinger-logger/logger.php"';
        $checks[] = ['status' => 'fail', 'title' => 'Logger is not running on this website',
            'detail' => ($loggerPath === null ? 'Upload the hostinger-logger folder to your home folder first. Then add' : 'Add')
                      . " this line at the top of {$siteHtaccess} (and of each other website you want to protect):\n{$line}\n"
                      . 'If your site shows an error afterwards, delete the line again: the site comes straight back.'];
    }

    if (!is_dir(LOG_BASE_PATH)) {
        $checks[] = ['status' => 'fail', 'title' => 'No logs folder yet',
            'detail' => 'Expected ' . LOG_BASE_PATH . '. The logger creates it on the first visit to a website listed in its $host_map. '
                      . 'Check that your domain is in hostinger-logger/config.php and visit your site once.'];
    } elseif (empty($host_map)) {
        $checks[] = ['status' => 'fail', 'title' => 'No websites are being logged yet',
            'detail' => 'Put your domain in $host_map in hostinger-logger/config.php, then visit your site once.'];
    } else {
        $stale = [];
        foreach ($host_map as $domain => $folder) {
            $files = glob(LOG_BASE_PATH . '/' . $folder . '/access-*.log') ?: [];
            $newest = $files ? max(array_map('filemtime', $files)) : 0;
            if ($newest < time() - 86400) $stale[] = $domain;
        }
        $checks[] = $stale
            ? ['status' => 'warn', 'title' => 'No logs in the last 24 hours for: ' . implode(', ', $stale),
               'detail' => 'Normal for a site with no visitors. Otherwise check the domain spelling in the logger config.']
            : ['status' => 'ok', 'title' => 'Logs are arriving for ' . count($host_map) . ' website(s)', 'detail' => ''];
    }

    $writable = is_dir(LOG_BASE_PATH) ? is_writable(LOG_BASE_PATH) : is_writable(dirname(LOG_BASE_PATH));
    $checks[] = $writable && is_writable(HOSTLOG_CONFIG_DIR)
        ? ['status' => 'ok', 'title' => 'Blocking and whitelist can be saved', 'detail' => '']
        : ['status' => 'fail', 'title' => 'HostLog cannot save files',
           'detail' => 'Make the logs folder and the hostlog-config folder writable (permissions 755 in File Manager).'];

    $checks[] = hostlog_is_https()
        ? ['status' => 'ok', 'title' => 'Dashboard uses HTTPS', 'detail' => '']
        : ['status' => 'fail', 'title' => 'Dashboard is not using HTTPS',
           'detail' => 'Your password is sent unencrypted. Turn on SSL for this domain in hPanel and open the dashboard with https://'];

    $checks[] = hostlog_totp_enabled()
        ? ['status' => 'ok', 'title' => 'Two-factor login is on', 'detail' => '']
        : ['status' => 'warn', 'title' => 'Two-factor login is off', 'detail' => 'Recommended. Use "Turn on two-factor login" below.'];

    if (basename(dirname($_SERVER['SCRIPT_FILENAME'] ?? '')) === 'dashboard') {
        $checks[] = ['status' => 'warn', 'title' => 'Dashboard is at the default address /dashboard/',
            'detail' => 'Optional: rename the dashboard folder to something only you know, to cut down on automated login attempts.'];
    }
    return $checks;
}

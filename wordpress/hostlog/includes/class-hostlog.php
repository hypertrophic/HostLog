<?php
if (!defined('ABSPATH')) exit;

final class HostLog {
    const OPTION = 'hostlog_settings';
    const CRON = 'hostlog_cleanup';
    private static $event = 'request';
    private static $skip = false;

    public static function defaults(): array {
        return [
            'configured' => 0, 'logging' => 0, 'sample' => 20, 'max_rows' => 2000, 'max_writes' => 60,
            'retention' => 7, 'mode' => 'off', 'limit' => 240,
            'trusted_proxies' => '', 'proxy_header' => 'none', 'allowlist' => '',
            'delete_on_uninstall' => 0,
        ];
    }
    public static function settings(): array {
        $settings = get_option(self::OPTION, []);
        return array_merge(self::defaults(), is_array($settings) ? $settings : []);
    }
    public static function table(): string {
        global $wpdb;
        return $wpdb->prefix . 'hostlog_events';
    }
    public static function activate($network_wide = false): void {
        if (is_multisite() && $network_wide) {
            wp_die(esc_html__('HostLog must be activated per site, not network-wide.', 'hostlog'));
        }
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $table = self::table();
        $collation = $wpdb->get_charset_collate();
        dbDelta("CREATE TABLE $table (
            slot int unsigned NOT NULL,
            happened_at datetime NOT NULL,
            ip varchar(45) NOT NULL,
            method varchar(12) NOT NULL,
            path varchar(255) NOT NULL,
            status smallint unsigned NOT NULL DEFAULT 0,
            event varchar(20) NOT NULL,
            PRIMARY KEY  (slot),
            KEY happened_at (happened_at)
        ) $collation;");
        if (get_option(self::OPTION, false) === false) add_option(self::OPTION, self::defaults(), '', false);
        if (!wp_next_scheduled(self::CRON)) wp_schedule_event(time() + 3600, 'twicedaily', self::CRON);
    }
    public static function deactivate(): void { wp_clear_scheduled_hook(self::CRON); }
    public static function boot(): void {
        add_action(self::CRON, [__CLASS__, 'cleanup']);
        add_action('init', [__CLASS__, 'protect'], 1);
        add_action('wp_login_failed', [__CLASS__, 'login_failed']);
        add_action('shutdown', [__CLASS__, 'log_request'], 1);
        if (is_admin()) HostLog_Admin::boot();
    }
    public static function cleanup(): void {
        global $wpdb;
        $settings = self::settings();
        $retention = max(1, min(90, (int) $settings['retention']));
        $table = self::table();
        $wpdb->query($wpdb->prepare("DELETE FROM $table WHERE happened_at < %s", gmdate('Y-m-d H:i:s', time() - $retention * DAY_IN_SECONDS)));
    }
    public static function valid_cidr(string $range): bool {
        $parts = explode('/', trim($range));
        if (count($parts) > 2 || !filter_var($parts[0], FILTER_VALIDATE_IP)) return false;
        $max = strpos($parts[0], ':') === false ? 32 : 128;
        return count($parts) === 1 || (ctype_digit($parts[1]) && (int) $parts[1] <= $max);
    }
    public static function in_cidr(string $ip, string $range): bool {
        if (!self::valid_cidr($range)) return false;
        $parts = explode('/', trim($range), 2);
        $address = @inet_pton($ip); $network = @inet_pton($parts[0]);
        if ($address === false || $network === false || strlen($address) !== strlen($network)) return false;
        $bits = isset($parts[1]) ? (int) $parts[1] : strlen($address) * 8;
        $bytes = intdiv($bits, 8); $remaining = $bits % 8;
        if (substr($address, 0, $bytes) !== substr($network, 0, $bytes)) return false;
        return !$remaining || (((ord($address[$bytes]) ^ ord($network[$bytes])) & (0xff << (8 - $remaining))) === 0);
    }
    public static function matches(string $ip, string $list): bool {
        foreach (preg_split('/[\s,]+/', trim($list), -1, PREG_SPLIT_NO_EMPTY) as $range) {
            if (self::in_cidr($ip, $range)) return true;
        }
        return false;
    }
    public static function client_ip(array $settings): string {
        $peer = isset($_SERVER['REMOTE_ADDR']) ? trim((string) $_SERVER['REMOTE_ADDR']) : '';
        if (!filter_var($peer, FILTER_VALIDATE_IP)) return '';
        if (!self::matches($peer, (string) $settings['trusted_proxies'])) return $peer;
        $map = ['cf_connecting_ip' => 'HTTP_CF_CONNECTING_IP', 'x_real_ip' => 'HTTP_X_REAL_IP'];
        $header = $map[$settings['proxy_header']] ?? null;
        if ($header && isset($_SERVER[$header])) {
            $candidate = trim((string) $_SERVER[$header]);
            if (filter_var($candidate, FILTER_VALIDATE_IP)) return $candidate;
        }
        return $peer;
    }
    public static function login_failed(): void {
        if (self::$event === 'request') self::$event = 'login_failed';
    }
    public static function protect(): void {
        $settings = self::settings();
        if (wp_doing_cron() || (defined('WP_CLI') && WP_CLI) || is_user_logged_in()) {
            self::$skip = true; return;
        }
        $ip = self::client_ip($settings);
        if ($ip === '' || self::matches($ip, (string) $settings['allowlist'])) return;
        $mode = $settings['mode'];
        if (!in_array($mode, ['monitor', 'enforce'], true) || !wp_using_ext_object_cache()) return;
        // Fixed-minute counter; requires a shared, persistent cache with atomic add/increment.
        $key = 'rate_' . hash_hmac('sha256', $ip . ':' . gmdate('YmdHi'), wp_salt('auth'));
        try {
            $added = wp_cache_add($key, 1, 'hostlog', 120);
            $count = $added ? 1 : wp_cache_incr($key, 1, 'hostlog');
        } catch (Throwable $error) { return; } // Fail open on cache-operation exceptions.
        if ($count === false) return; // Fail open if the cache cannot increment.
        $limit = max(1, min(100000, (int) $settings['limit']));
        if ($count <= $limit) return;
        self::$event = $mode === 'enforce' ? 'rate_limited' : 'rate_observed';
        if ($mode === 'enforce') {
            status_header(429);
            header('Retry-After: ' . (60 - (time() % 60)));
            nocache_headers();
            wp_die(esc_html__('Too many requests. Please try again shortly.', 'hostlog'), esc_html__('Too many requests', 'hostlog'), ['response' => 429]);
        }
    }
    public static function log_request(): void {
        $settings = self::settings();
        if (self::$skip || empty($settings['logging']) || (defined('WP_CLI') && WP_CLI) || wp_doing_cron() || is_user_logged_in()) return;
        $ip = self::client_ip($settings);
        if ($ip === '') return;
        $sample = max(1, min(10000, (int) $settings['sample']));
        try { if (random_int(1, $sample) !== 1) return; } catch (Throwable $e) { return; }
        // With a shared atomic object cache, cap actual writes per fixed minute.
        // Without one, only sampling applies; there is no hard write-rate cap.
        if (wp_using_ext_object_cache()) {
            $quota_key = 'writes_' . gmdate('YmdHi');
            try {
                $added = wp_cache_add($quota_key, 1, 'hostlog', 120);
                $writes = $added ? 1 : wp_cache_incr($quota_key, 1, 'hostlog');
            } catch (Throwable $error) { return; }
            if ($writes === false || $writes > max(1, min(5000, (int) $settings['max_writes']))) return;
        }
        // A deterministic, bounded number of slots caps table rows. Overwrites are random,
        // so records may be replaced before the retention period; this is sampled telemetry.
        $max = max(100, min(100000, (int) $settings['max_rows']));
        try { $slot = random_int(1, $max); } catch (Throwable $e) { return; }
        $uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '/';
        $path = explode('?', $uri, 2)[0]; // Never persist the query string.
        $path = substr(preg_replace('/[\x00-\x1f\x7f]/', '', $path), 0, 255);
        if (self::$event === 'request') {
            $candidate = strtolower(rawurldecode($path));
            foreach (['/.env', '/.git', '/wp-config.php', '/xmlrpc.php', '/phpmyadmin'] as $probe) {
                if (str_starts_with($candidate, $probe)) { self::$event = 'sensitive_probe'; break; }
            }
        }
        $method = preg_replace('/[^A-Z]/', '', strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')));
        $status = http_response_code();
        global $wpdb;
        $wpdb->replace(self::table(), [
            'slot' => $slot, 'happened_at' => gmdate('Y-m-d H:i:s'), 'ip' => $ip,
            'method' => substr($method, 0, 12), 'path' => $path ?: '/',
            'status' => is_int($status) ? max(0, min(999, $status)) : 0,
            'event' => self::$event,
        ], ['%d', '%s', '%s', '%s', '%s', '%d', '%s']);
    }
}

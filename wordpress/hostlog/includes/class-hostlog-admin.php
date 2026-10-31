<?php
if (!defined('ABSPATH')) exit;

final class HostLog_Admin {
    public static function boot(): void {
        add_action('admin_menu', [__CLASS__, 'menu']);
        add_action('admin_post_hostlog_save', [__CLASS__, 'save']);
        add_action('admin_post_hostlog_clear', [__CLASS__, 'clear']);
        add_action('admin_post_hostlog_export', [__CLASS__, 'export']);
    }
    public static function menu(): void {
        add_menu_page('HostLog', 'HostLog', 'manage_options', 'hostlog', [__CLASS__, 'page'], 'dashicons-shield', 80);
    }
    private static function authorize(string $action): void {
        if (!current_user_can('manage_options')) wp_die(esc_html__('You are not allowed to do this.', 'hostlog'), '', ['response' => 403]);
        check_admin_referer($action);
    }
    private static function url(string $tab = 'overview'): string {
        return add_query_arg(['page' => 'hostlog', 'tab' => $tab], admin_url('admin.php'));
    }
    private static function redirect(string $tab, string $message): void {
        wp_safe_redirect(add_query_arg('hostlog_notice', $message, self::url($tab))); exit;
    }
    private static function input(string $name): string {
        return isset($_POST[$name]) && is_scalar($_POST[$name]) ? trim((string) wp_unslash($_POST[$name])) : '';
    }
    public static function save(): void {
        self::authorize('hostlog_save');
        $old = HostLog::settings();
        $sample = (int) self::input('sample'); $rows = (int) self::input('max_rows');
        $retention = (int) self::input('retention'); $limit = (int) self::input('limit'); $writes = (int) self::input('max_writes');
        $mode = self::input('mode'); $header = self::input('proxy_header');
        $proxies = self::input('trusted_proxies'); $allowlist = self::input('allowlist');
        if ($sample < 1 || $sample > 10000 || $rows < 100 || $rows > 100000 || $retention < 1 || $retention > 90 || $writes < 1 || $writes > 5000 || $limit < 1 || $limit > 100000 || !in_array($mode, ['off','monitor','enforce'], true) || !in_array($header, ['none','cf_connecting_ip','x_real_ip'], true)) {
            wp_die(esc_html__('Invalid setting or value outside the permitted range.', 'hostlog'), '', ['response' => 400]);
        }
        if ($mode !== 'off' && !wp_using_ext_object_cache()) wp_die(esc_html__('A persistent object cache is required for monitoring and rate limiting. No settings were changed.', 'hostlog'), '', ['response' => 400]);
        foreach ([$proxies, $allowlist] as $list) {
            if (strlen($list) > 10000) wp_die(esc_html__('IP list is too long.', 'hostlog'), '', ['response' => 400]);
            foreach (preg_split('/[\s,]+/', $list, -1, PREG_SPLIT_NO_EMPTY) as $cidr) {
                if (!HostLog::valid_cidr($cidr) || preg_match('~/0+$~', $cidr)) wp_die(esc_html__('Invalid IP or CIDR, or an unsafe /0 range. No settings were changed.', 'hostlog'), '', ['response' => 400]);
            }
        }
        if ($header !== 'none' && $proxies === '') wp_die(esc_html__('Specify trusted proxy IPs before using a forwarded header.', 'hostlog'), '', ['response' => 400]);
        $settings = [
            'configured' => 1, 'logging' => empty($_POST['logging']) ? 0 : 1,
            'sample' => $sample, 'max_rows' => $rows, 'max_writes' => $writes, 'retention' => $retention,
            'mode' => $mode, 'limit' => $limit, 'proxy_header' => $header,
            'trusted_proxies' => $proxies, 'allowlist' => $allowlist,
            'delete_on_uninstall' => empty($_POST['delete_on_uninstall']) ? 0 : 1,
        ];
        update_option(HostLog::OPTION, $settings, false);
        if ($rows < (int) $old['max_rows']) {
            global $wpdb; $table = HostLog::table();
            $wpdb->query($wpdb->prepare("DELETE FROM $table WHERE slot > %d", $rows));
        }
        self::redirect('settings', 'saved');
    }
    public static function clear(): void {
        self::authorize('hostlog_clear');
        global $wpdb; $table = HostLog::table();
        $result = $wpdb->query("DELETE FROM $table");
        self::redirect('traffic', $result === false ? 'error' : 'cleared');
    }
    private static function csv_cell($value): string {
        $value = (string) $value;
        return preg_match('/^[\s]*[=+@\-]/', $value) ? "'" . $value : $value;
    }
    public static function export(): void {
        self::authorize('hostlog_export');
        global $wpdb; $table = HostLog::table();
        nocache_headers();
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="hostlog-' . gmdate('Y-m-d') . '.csv"');
        $out = fopen('php://output', 'w');
        fputcsv($out, ['Time (UTC)', 'IP', 'Method', 'Path (no query)', 'Status', 'Event']);
        // The table is capped; fetch in bounded pages to limit memory use.
        $offset = 0;
        do {
            $rows = $wpdb->get_results($wpdb->prepare("SELECT happened_at, ip, method, path, status, event FROM $table ORDER BY happened_at DESC, slot DESC LIMIT 500 OFFSET %d", $offset), ARRAY_A);
            if (!is_array($rows)) break;
            foreach ($rows as $row) fputcsv($out, array_map([__CLASS__, 'csv_cell'], array_values($row)));
            $offset += count($rows);
        } while (count($rows) === 500 && $offset < 100000);
        fclose($out); exit;
    }
    public static function page(): void {
        if (!current_user_can('manage_options')) return;
        global $wpdb; $table = HostLog::table(); $settings = HostLog::settings();
        $tab = isset($_GET['tab']) ? sanitize_key(wp_unslash($_GET['tab'])) : 'overview';
        if (!in_array($tab, ['overview','traffic','threats','settings','tools'], true)) $tab = 'overview';
        $count = (int) $wpdb->get_var("SELECT COUNT(*) FROM $table");
        $notice = isset($_GET['hostlog_notice']) ? sanitize_key(wp_unslash($_GET['hostlog_notice'])) : '';
        echo '<div class="wrap"><h1>HostLog <small>' . esc_html(HOSTLOG_VERSION) . '</small></h1>';
        if (isset(['saved'=>1,'cleared'=>1,'error'=>1][$notice])) {
            $messages = ['saved'=>'Settings saved.', 'cleared'=>'Log entries deleted.', 'error'=>'The database action failed.'];
            echo '<div class="notice notice-' . ($notice === 'error' ? 'error' : 'success') . ' is-dismissible"><p>' . esc_html($messages[$notice]) . '</p></div>';
        }
        if (empty($settings['configured'])) echo '<div class="notice notice-info"><p>Start in <a href="' . esc_url(self::url('settings')) . '">Settings</a>. Logging and protection are off until you opt in.</p></div>';
        echo '<nav class="nav-tab-wrapper" aria-label="HostLog sections">';
        foreach (['overview'=>'Overview','traffic'=>'Traffic','threats'=>'Threats','settings'=>'Settings & setup','tools'=>'Tools'] as $key => $label) {
            echo '<a class="nav-tab ' . ($tab === $key ? 'nav-tab-active' : '') . '" href="' . esc_url(self::url($key)) . '">' . esc_html($label) . '</a>';
        }
        echo '</nav>';
        if ($tab === 'overview') self::overview($settings, $count);
        elseif ($tab === 'traffic') self::traffic();
        elseif ($tab === 'threats') self::threats();
        elseif ($tab === 'settings') self::settings_form($settings);
        else self::tools($settings, $count);
        echo '</div>';
    }
    private static function overview(array $s, int $count): void {
        global $wpdb; $table = HostLog::table();
        $since = gmdate('Y-m-d H:i:s', time() - DAY_IN_SECONDS);
        $recent = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM $table WHERE happened_at >= %s", $since));
        $rate = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM $table WHERE happened_at >= %s AND event IN ('rate_observed','rate_limited')", $since));
        echo '<h2>Overview</h2><p>Stored samples: <strong>' . esc_html($count) . '</strong> / ' . esc_html($s['max_rows']) . ' slots. Recent samples (24h): <strong>' . esc_html($recent) . '</strong>. Rate-limit samples (24h): <strong>' . esc_html($rate) . '</strong>.</p>';
        echo '<p>Logging: <strong>' . (empty($s['logging']) ? 'Off' : 'On') . '</strong> · Rate limiting: <strong>' . esc_html(ucfirst($s['mode'])) . '</strong> · External object-cache drop-in: <strong>' . (wp_using_ext_object_cache() ? 'Detected' : 'Not detected') . '</strong></p>';
        if ($s['mode'] !== 'off' && !wp_using_ext_object_cache()) echo '<div class="notice notice-warning inline"><p>No external object-cache drop-in is detected: rate limiting is inactive.</p></div>';
        echo '<p>These are <strong>sampled records</strong>, not total traffic counts. Old records may be randomly overwritten before the retention period.</p><p>A WordPress plugin cannot stop network-level DDoS attacks. Use a CDN or WAF to block traffic before it reaches your server.</p>';
    }
    private static function traffic(): void {
        global $wpdb; $table = HostLog::table();
        $rows = $wpdb->get_results("SELECT happened_at, ip, method, path, status, event FROM $table ORDER BY happened_at DESC, slot DESC LIMIT 100", ARRAY_A);
        echo '<h2>Traffic samples</h2><p>Showing the most recent 100 retained samples. Query strings are not stored.</p>';
        $export = wp_nonce_url(admin_url('admin-post.php?action=hostlog_export'), 'hostlog_export');
        echo '<p><a class="button" href="' . esc_url($export) . '">Export CSV</a></p><table class="widefat striped"><thead><tr><th>UTC</th><th>IP</th><th>Method</th><th>Path</th><th>Status</th><th>Event</th></tr></thead><tbody>';
        if (empty($rows)) echo '<tr><td colspan="6">No samples stored.</td></tr>';
        foreach ($rows ?: [] as $row) { echo '<tr>'; foreach ($row as $value) echo '<td>' . esc_html($value) . '</td>'; echo '</tr>'; }
        echo '</tbody></table><form action="' . esc_url(admin_url('admin-post.php')) . '" method="post" onsubmit="return confirm(\'Delete all HostLog traffic samples?\')">';
        wp_nonce_field('hostlog_clear'); echo '<input type="hidden" name="action" value="hostlog_clear"><p><button class="button">Delete all samples</button></p></form>';
    }
    private static function threats(): void {
        global $wpdb; $table = HostLog::table();
        $rows = $wpdb->get_results("SELECT happened_at, ip, path, status, event FROM $table WHERE event <> 'request' ORDER BY happened_at DESC, slot DESC LIMIT 100", ARRAY_A);
        echo '<h2>Threat signals</h2><p>Recent sampled rate-limit events, failed logins, and requests to selected sensitive paths. These are indicators, not proof of an attack; totals are incomplete because logging is sampled.</p>';
        echo '<table class="widefat striped"><thead><tr><th>UTC</th><th>IP</th><th>Path</th><th>Status</th><th>Signal</th></tr></thead><tbody>';
        if (empty($rows)) echo '<tr><td colspan="5">No retained signals.</td></tr>';
        foreach ($rows ?: [] as $row) { echo '<tr>'; foreach ($row as $value) echo '<td>' . esc_html($value) . '</td>'; echo '</tr>'; }
        echo '</tbody></table>';
    }
    private static function settings_form(array $s): void {
        echo '<h2>Settings &amp; setup</h2><p>Save settings to complete setup. Everything is off by default.</p>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('hostlog_save'); echo '<input type="hidden" name="action" value="hostlog_save"><table class="form-table" role="presentation">';
        echo '<tr><th scope="row">Logging</th><td><label><input type="checkbox" name="logging" value="1" ' . checked($s['logging'], 1, false) . '> Enable sampled traffic logging</label><p class="description">Stores visitor IPs and URL paths in the WordPress database. Paths can contain personal data. Query strings are excluded; authenticated users and cron are excluded.</p></td></tr>';
        self::number('sample', 'Sampling', $s['sample'], 1, 10000, 'Record approximately 1 in N eligible requests. Sampling is probabilistic, not a hard write-rate limit.');
        self::number('max_writes', 'Maximum log writes per minute', $s['max_writes'], 1, 5000, 'Enforced only with a shared, atomic persistent object cache. Without one, sampling is the only write-volume control.');
        self::number('max_rows', 'Maximum sample slots', $s['max_rows'], 100, 100000, 'Random replacement bounds the number of stored rows. Lowering this value removes samples outside the new range.');
        self::number('retention', 'Retention (days)', $s['retention'], 1, 90, 'Cleanup uses WP-Cron and may run late on low-traffic sites. Samples may be overwritten earlier.');
        echo '<tr><th scope="row"><label for="mode">Protection mode</label></th><td><select id="mode" name="mode">';
        foreach (['off'=>'Off','monitor'=>'Monitor only','enforce'=>'Enforce HTTP 429'] as $k=>$label) echo '<option value="' . esc_attr($k) . '" ' . selected($s['mode'], $k, false) . '>' . esc_html($label) . '</option>';
        echo '</select><p class="description">Monitor/enforce requires a shared persistent object cache with atomic add and increment. Cache operations returning errors fail open; cache drop-in failures can still affect WordPress itself. This happens after WordPress loads and is not DDoS protection at the network edge. Logged-in users and cron are exempt.</p></td></tr>';
        self::number('limit', 'Requests per IP per minute', $s['limit'], 1, 100000, 'Fixed minute buckets. Test in monitor mode and tune for your site. Shared IPs may include many users.');
        echo '<tr><th scope="row"><label for="proxy_header">Forwarded IP header</label></th><td><select id="proxy_header" name="proxy_header">';
        foreach (['none'=>'Do not trust forwarded headers','cf_connecting_ip'=>'CF-Connecting-IP','x_real_ip'=>'X-Real-IP'] as $k=>$label) echo '<option value="' . esc_attr($k) . '" ' . selected($s['proxy_header'], $k, false) . '>' . esc_html($label) . '</option>';
        echo '</select><p class="description">Select only if your trusted proxy overwrites this header. Keep the proxy provider\'s published IP ranges up to date.</p></td></tr>';
        self::textarea('trusted_proxies','Trusted proxy IPs / CIDRs',$s['trusted_proxies'],'One IP or CIDR per line. Only these immediate peers may provide the chosen header. Never trust all IPs.');
        self::textarea('allowlist','Rate-limit allowlist',$s['allowlist'],'One IP or CIDR per line. These addresses bypass rate limiting but can still be logged.');
        echo '<tr><th scope="row">Uninstall</th><td><label><input type="checkbox" name="delete_on_uninstall" value="1" ' . checked($s['delete_on_uninstall'], 1, false) . '> Delete this site\'s HostLog settings and samples when the plugin is deleted</label></td></tr></table>';
        submit_button('Save settings'); echo '</form>';
    }
    private static function number(string $name, string $label, $value, int $min, int $max, string $description): void {
        echo '<tr><th scope="row"><label for="' . esc_attr($name) . '">' . esc_html($label) . '</label></th><td><input class="small-text" type="number" id="' . esc_attr($name) . '" name="' . esc_attr($name) . '" value="' . esc_attr($value) . '" min="' . esc_attr($min) . '" max="' . esc_attr($max) . '" required> <span class="description">' . esc_html($description) . '</span></td></tr>';
    }
    private static function textarea(string $name, string $label, string $value, string $description): void {
        echo '<tr><th scope="row"><label for="' . esc_attr($name) . '">' . esc_html($label) . '</label></th><td><textarea class="large-text code" rows="4" id="' . esc_attr($name) . '" name="' . esc_attr($name) . '">' . esc_textarea($value) . '</textarea><p class="description">' . esc_html($description) . '</p></td></tr>';
    }
    private static function tools(array $s, int $count): void {
        global $wpdb; $table = HostLog::table();
        $exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))) === $table;
        echo '<h2>Diagnostics</h2><ul><li>WordPress: ' . esc_html(get_bloginfo('version')) . '</li><li>PHP: ' . esc_html(PHP_VERSION) . '</li><li>Sample table: ' . ($exists ? 'Available' : 'Missing — try reactivating the plugin') . '</li><li>Stored samples: ' . esc_html($count) . '</li><li>External object-cache drop-in: ' . (wp_using_ext_object_cache() ? 'Detected (atomic behavior not verified)' : 'Not detected') . '</li><li>Next scheduled cleanup: ' . esc_html(wp_next_scheduled(HostLog::CRON) ? gmdate('Y-m-d H:i:s', wp_next_scheduled(HostLog::CRON)) . ' UTC' : 'Not scheduled') . '</li></ul>';
        echo '<p>Full-page caches may serve visitors without loading WordPress, bypassing HostLog. Existing 3.x logs are not imported in this development build. Back up and keep your existing logger until migration is available and verified.</p>';
    }
}

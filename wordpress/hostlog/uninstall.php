<?php
if (!defined('WP_UNINSTALL_PLUGIN')) exit;
// Per-site activation only. Preserve all data unless the administrator opted in.
$settings = get_option('hostlog_settings', []);
if (!empty($settings['delete_on_uninstall'])) {
    global $wpdb;
    $table = $wpdb->prefix . 'hostlog_events';
    $wpdb->query("DROP TABLE IF EXISTS $table");
    delete_option('hostlog_settings');
}
wp_clear_scheduled_hook('hostlog_cleanup');

<?php
/**
 * Plugin Name: HostLog
 * Plugin URI: https://github.com/hypertrophic/HostLog
 * Description: Bounded traffic logging and application-level monitoring for WordPress.
 * Version: 4.0.0-dev
 * Requires at least: 6.3
 * Requires PHP: 8.0
 * Author: HostLog contributors
 * License: MIT
 * Text Domain: hostlog
 */
if (!defined('ABSPATH')) exit;
define('HOSTLOG_VERSION', '4.0.0-dev');
define('HOSTLOG_DIR', plugin_dir_path(__FILE__));
require_once HOSTLOG_DIR . 'includes/class-hostlog.php';
require_once HOSTLOG_DIR . 'includes/class-hostlog-admin.php';
register_activation_hook(__FILE__, ['HostLog', 'activate']);
register_deactivation_hook(__FILE__, ['HostLog', 'deactivate']);
add_action('plugins_loaded', ['HostLog', 'boot']);

<?php
// ============================================================
//  BOOTSTRAP.PHP — Loads the private HostLog config
//  The ONLY file you edit after uploading the dashboard:
//  set the folder that holds config.php, analyzer.php and lib.php.
// ============================================================

define('HOSTLOG_CONFIG_DIR', '/home/your-username/hostlog-config');

if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') === 'bootstrap.php') { http_response_code(404); exit; }

require_once HOSTLOG_CONFIG_DIR . '/config.php';
require_once HOSTLOG_CONFIG_DIR . '/lib.php';
require_once HOSTLOG_CONFIG_DIR . '/analyzer.php';

hostlog_start_session();

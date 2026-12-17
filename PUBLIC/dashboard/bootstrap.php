<?php
// ============================================================
//  BOOTSTRAP.PHP — Loads the private HostLog config
//  Normally you do not need to edit this file: HostLog looks for a
//  folder named "hostlog-config" in the folders above the dashboard
//  (for example /home/u123456789/hostlog-config).
//  If you put it somewhere else, write its full path here:
// ============================================================

define('HOSTLOG_CONFIG_DIR_OVERRIDE', '');

if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') === 'bootstrap.php') { http_response_code(404); exit; }

/** Shows a plain setup message instead of a blank page or a PHP error. */
function hostlog_setup_error(string $title, string $html): void {
    http_response_code(500);
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>HostLog setup</title>'
       . '<style>body{font-family:system-ui,sans-serif;max-width:640px;margin:60px auto;padding:0 20px;line-height:1.55;color:#1b1f24}'
       . 'h1{font-size:1.3em}code{background:#f0f2f4;padding:2px 5px;border-radius:4px}.box{border:1px solid #e3e6ea;border-radius:8px;padding:16px 20px}</style></head>'
       . '<body><h1>HostLog: ' . htmlspecialchars($title) . '</h1><div class="box">' . $html . '</div></body></html>';
    exit;
}

(static function (): void {
    $dir = HOSTLOG_CONFIG_DIR_OVERRIDE;
    if ($dir === '') {
        // Walk up from the dashboard folder looking for hostlog-config/config.php
        $here = __DIR__;
        for ($i = 0; $i < 8 && $dir === ''; $i++) {
            $here = dirname($here);
            if (is_file($here . '/hostlog-config/config.php')) $dir = $here . '/hostlog-config';
            if ($here === dirname($here)) break;
        }
    }
    if ($dir === '' || !is_file($dir . '/config.php')) {
        hostlog_setup_error('config folder not found',
            '<p>The dashboard could not find the <code>hostlog-config</code> folder.</p>'
          . '<p>Upload it to your hosting <strong>home folder</strong> (the one that contains <code>domains</code> or <code>public_html</code>), '
          . 'not inside <code>public_html</code>. In Hostinger File Manager, click the house icon to get there.</p>'
          . '<p>If you placed it somewhere else on purpose, write its full path in <code>bootstrap.php</code>.</p>');
    }
    define('HOSTLOG_CONFIG_DIR', $dir);
})();

// Pick up config edits immediately, even when PHP's OPcache would serve the old copy.
if (function_exists('opcache_invalidate')) @opcache_invalidate(HOSTLOG_CONFIG_DIR . '/config.php', false);

try {
    require_once HOSTLOG_CONFIG_DIR . '/config.php';
} catch (\ParseError $e) {
    hostlog_setup_error('config.php has a typo',
        '<p>There is a mistake in <code>hostlog-config/config.php</code> on or just before <strong>line ' . (int)$e->getLine() . '</strong>.</p>'
      . '<p>Common causes: a missing <code>;</code> at the end of a line, a missing comma between lines in a list, or a missing quote. '
      . 'Your website is not affected; only the dashboard is.</p>');
}
foreach (['lib.php', 'analyzer.php'] as $file) {
    if (!is_file(HOSTLOG_CONFIG_DIR . '/' . $file)) {
        hostlog_setup_error('file missing', '<p>Upload <code>' . $file . '</code> into your <code>hostlog-config</code> folder.</p>');
    }
}
require_once HOSTLOG_CONFIG_DIR . '/lib.php';
require_once HOSTLOG_CONFIG_DIR . '/analyzer.php';

hostlog_start_session();

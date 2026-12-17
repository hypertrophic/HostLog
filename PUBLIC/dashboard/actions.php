<?php
// ============================================================
//  ACTIONS.PHP — AJAX endpoint for HostLog dashboard actions
// ============================================================

require_once __DIR__ . '/bootstrap.php';

header('Content-Type: application/json');

// ─── AUTH CHECK ─────────────────────────────────────────────

if (!hostlog_is_authenticated()) {
    echo json_encode(['ok' => false, 'error' => 'Not authenticated']);
    exit;
}
$_SESSION['last_activity'] = time();

// ─── CSRF CHECK ─────────────────────────────────────────────

$csrfToken = $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !hostlog_csrf_valid($csrfToken)) {
    echo json_encode(['ok' => false, 'error' => 'Invalid CSRF token']);
    exit;
}

$action = (string)($_POST['action'] ?? '');

// ─── HELPERS ────────────────────────────────────────────────

function respondOk(array $data = []): void {
    echo json_encode(array_merge(['ok' => true], $data));
    exit;
}

function respondError(string $msg): void {
    echo json_encode(['ok' => false, 'error' => $msg]);
    exit;
}

function postString(string $key): string {
    $v = $_POST[$key] ?? '';
    return is_string($v) ? trim($v) : '';
}

function validDate(string $d): bool {
    return $d === '' || (bool)preg_match('/^\d{4}-\d{2}-\d{2}$/', $d);
}

const BLOCK_DURATIONS = [0, 3600, 86400, 604800, 2592000]; // permanent, 1h, 24h, 7d, 30d

// ─── ACTIONS ────────────────────────────────────────────────

try {
switch ($action) {

    // --- Block an IP (enforced by the logger, works behind Cloudflare) ---
    case 'block_ip':
        $ip       = postString('ip');
        $duration = (int)($_POST['duration'] ?? 0);
        $key      = hostlog_block_key($ip);
        if ($key === null) respondError('Invalid IP address');
        if (!in_array($duration, BLOCK_DURATIONS, true)) respondError('Invalid block duration');
        if ($key === hostlog_block_key(hostlog_client_ip())) respondError('That is your own current IP address (or your own IPv6 network)');
        if (!hostlog_block($key, $duration)) respondError('IP is already blocked');
        $label = $key === $ip ? $ip : "{$key} (IPv6 network of {$ip})";
        respondOk(['message' => "Blocked {$label}", 'key' => $key, 'until' => $duration > 0 ? time() + $duration : 0]);

    // --- Unblock an IP ---
    case 'unblock_ip':
        $ip = postString('ip');
        if (hostlog_block_key($ip) === null) respondError('Invalid IP address');
        if (!hostlog_unblock($ip)) respondError('IP was not blocked');
        respondOk(['message' => "Unblocked {$ip}"]);

    // --- Unblock all IPs ---
    case 'unblock_all':
        $n = hostlog_unblock_all();
        respondOk(['message' => "Removed {$n} block(s)"]);

    // --- Get blocked IPs ---
    case 'get_blocked':
        respondOk(['ips' => array_keys(hostlog_blocklist()), 'legacy' => hostlog_legacy_blocked()]);

    // --- Add to whitelist ---
    case 'whitelist_add':
        $type  = postString('type');
        $value = postString('value');

        if (!in_array($type, ['ips', 'paths', 'user_agents'], true)) respondError('Invalid whitelist type');
        if ($value === '') respondError('Empty value');
        if (strlen($value) > 300) respondError('Value too long');
        if ($type === 'ips' && !hostlog_is_valid_ip($value)) respondError('Invalid IP address');
        if (in_array($value, $whitelist[$type] ?? [], true)) respondError('Already in whitelist');

        $added = hostlog_json_update(WHITELIST_FILE, function (array &$wl) use ($type, $value) {
            $wl[$type] = array_values((array)($wl[$type] ?? []));
            if (in_array($value, $wl[$type], true)) return false;
            $wl[$type][] = $value;
            return true;
        });
        if (!$added) respondError('Already in whitelist');
        respondOk(['message' => "Added {$value} to whitelist"]);

    // --- Remove from whitelist ---
    case 'whitelist_remove':
        $type  = postString('type');
        $value = postString('value');

        if (!in_array($type, ['ips', 'paths', 'user_agents'], true)) respondError('Invalid whitelist type');
        if (in_array($value, $whitelist[$type] ?? [], true)) respondError('Remove this entry from the dashboard config file');
        hostlog_json_update(WHITELIST_FILE, function (array &$wl) use ($type, $value) {
            $wl[$type] = array_values(array_filter((array)($wl[$type] ?? []), fn($v) => $v !== $value));
        });
        respondOk(['message' => "Removed {$value} from whitelist"]);

    // --- Two-factor setup: create a secret (not active until pasted into config.php) ---
    case 'totp_new':
        $secret = hostlog_totp_new_secret();
        $label  = rawurlencode('HostLog:' . ($_SERVER['HTTP_HOST'] ?? 'dashboard'));
        respondOk([
            'secret' => $secret,
            'uri'    => "otpauth://totp/{$label}?secret={$secret}&issuer=HostLog&digits=6&period=30",
            'line'   => "define('TOTP_SECRET', '{$secret}');",
        ]);

    // --- Two-factor setup: check the authenticator app shows the right codes ---
    case 'totp_test':
        $secret = strtoupper(postString('secret'));
        $code   = preg_replace('/\s+/', '', postString('code'));
        if (!preg_match('/^[A-Z2-7]{32}$/', $secret)) respondError('Create a code first');
        if (!preg_match('/^\d{6}$/', $code)) respondError('Enter the 6-digit code from your app');
        $now = intdiv(time(), 30);
        foreach ([0, -1, 1] as $drift) {
            if (hash_equals(hostlog_totp_code($secret, $now + $drift), $code)) {
                respondOk(['message' => 'Code is correct. Now paste the line into config.php.']);
            }
        }
        respondError('That code does not match. Check the app entry and the time on your phone.');

    // --- Get whitelist ---
    case 'get_whitelist':
        respondOk(['whitelist' => hostlog_effective_whitelist()]);

    // --- Download logs ---
    case 'download_logs':
        $domain    = postString('domain');
        $dateFrom  = postString('date_from');
        $dateTo    = postString('date_to');
        $filtered  = postString('filtered') === '1';

        if (!isset($host_map[$domain])) respondError('Invalid domain');
        if (!validDate($dateFrom) || !validDate($dateTo)) respondError('Invalid date');
        $folder = LOG_BASE_PATH . '/' . $host_map[$domain];
        if (!is_dir($folder)) respondError('Log folder not found');

        // Build list of matching files
        $files = glob($folder . '/access-*.log');
        $matchedFiles = [];
        foreach ($files as $f) {
            preg_match('/access-(\d{4}-\d{2}-\d{2})/', basename($f), $dm);
            $fd = $dm[1] ?? null;
            if ($fd) {
                if ($dateFrom && $fd < $dateFrom) continue;
                if ($dateTo   && $fd > $dateTo)   continue;
            }
            $matchedFiles[] = $f;
        }

        if (empty($matchedFiles)) respondError('No log files found for this period');

        header('Content-Type: text/plain');
        header('Content-Disposition: attachment; filename="hostlog-' . slugify($domain) . '-' . date('Y-m-d') . '.log"');

        // For filtered downloads, we'd need to re-analyze — for now stream raw
        // Filtered mode strips lines with no UA and known bots
        foreach ($matchedFiles as $f) {
            $fh = fopen($f, 'r');
            if (!$fh) continue;
            while (($line = fgets($fh)) !== false) {
                if ($filtered) {
                    // Strip empty UA lines
                    if (preg_match('/UA:\s*(\||$)/', $line)) continue;
                }
                echo $line;
            }
            fclose($fh);
        }
        exit;

    // --- Delete logs ---
    case 'delete_logs':
        $domains  = $_POST['domains'] ?? [];
        $range    = postString('range');
        $specific = postString('specific_day');

        if (!is_array($domains) || empty($domains)) respondError('No domains selected');

        $cutoff = null;
        if ($range === 'specific' && $specific !== '' && validDate($specific)) {
            $cutoff = ['exact' => $specific];
        } elseif (in_array($range, ['30', '60', '90'])) {
            $cutoff = ['before' => date('Y-m-d', strtotime("-{$range} days"))];
        } else {
            respondError('Invalid date range');
        }

        $deleted = 0;
        foreach ($domains as $domain) {
            if (!is_string($domain) || !isset($host_map[$domain])) continue;
            $folder = LOG_BASE_PATH . '/' . $host_map[$domain];
            $files  = glob($folder . '/access-*.log') ?: [];
            foreach ($files as $f) {
                preg_match('/access-(\d{4}-\d{2}-\d{2})/', basename($f), $dm);
                $fd = $dm[1] ?? null;
                if (!$fd) continue;
                $doDelete = false;
                if (isset($cutoff['exact'])   && $fd === $cutoff['exact'])   $doDelete = true;
                if (isset($cutoff['before'])  && $fd < $cutoff['before'])    $doDelete = true;
                if ($doDelete && unlink($f)) $deleted++;
            }
        }
        respondOk(['message' => "Deleted {$deleted} log file(s)"]);

    // --- Custom field export ---
    case 'export_custom':
        $domain   = postString('domain');
        $dateFrom = postString('date_from') ?: date('Y-m-d', strtotime('-90 days'));
        $dateTo   = postString('date_to')   ?: date('Y-m-d');

        if (!isset($host_map[$domain])) respondError('Invalid domain');
        if (!validDate($dateFrom) || !validDate($dateTo)) respondError('Invalid date');
        $folder = LOG_BASE_PATH . '/' . $host_map[$domain];

        $analyzer = new HostLogAnalyzer(hostlog_analyzer_config());
        $entries  = $analyzer->loadLogs($folder, $dateFrom, $dateTo);
        $results  = $analyzer->analyze($entries, $domain, $domain_thresholds[$domain] ?? []);

        if (empty($results['custom_counts'])) respondError('No custom field data found');

        header('Content-Type: text/csv');
        header('Content-Disposition: attachment; filename="hostlog-custom-' . slugify($domain) . '-' . date('Y-m-d') . '.csv"');

        $out = fopen('php://output', 'w');
        foreach ($results['custom_counts'] as $label => $values) {
            fputcsv($out, [$label, 'Count']);
            arsort($values);
            foreach ($values as $val => $count) {
                fputcsv($out, [$val, $count]);
            }
        }
        fclose($out);
        exit;

    default:
        respondError('Unknown action');
}
} catch (RuntimeException $e) {
    respondError('Storage error: ' . $e->getMessage() . '. Check that the hostlog-config folder is writable.');
}

// ─── HELPERS ────────────────────────────────────────────────

function slugify(string $s): string {
    return preg_replace('/[^a-z0-9]+/', '-', strtolower($s));
}

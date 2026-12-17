<?php
// ============================================================
//  DASHBOARD.PHP — HostLog Main Dashboard
// ============================================================

require_once __DIR__ . '/bootstrap.php';

// Auth guard
if (!hostlog_is_authenticated()) {
    hostlog_end_session();
    header('Location: index.php');
    exit;
}
$_SESSION['last_activity'] = time();

// Logout (POST with CSRF token, so other sites cannot log you out)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'logout') {
    if (hostlog_csrf_valid($_POST['csrf_token'] ?? '')) hostlog_end_session();
    header('Location: index.php');
    exit;
}

$csrf = hostlog_csrf_token();

// ─── DATE RANGE ─────────────────────────────────────────────
// Analysing every log on every page load gets slow on busy sites,
// so the dashboard looks at the last few days unless asked for more.

$rangeOptions = [1 => 'Last 24 hours', 7 => 'Last 7 days', 30 => 'Last 30 days', 90 => 'Last 90 days', 0 => 'All logs'];
$days = isset($_GET['days']) ? (int)$_GET['days'] : (int)DEFAULT_ANALYSIS_DAYS;
if (!array_key_exists($days, $rangeOptions)) $days = 7;
$dateFrom = $days > 0 ? date('Y-m-d', strtotime('-' . ($days - 1) . ' days')) : null;

// ─── RUN ANALYSIS ───────────────────────────────────────────

$effectiveWhitelist = hostlog_effective_whitelist();
$analyzer    = new HostLogAnalyzer(hostlog_analyzer_config());
$allResults  = [];
$totalAlerts = 0;

foreach ($host_map as $domain => $folder) {
    $folderPath = LOG_BASE_PATH . '/' . $folder;
    $dt         = $domain_thresholds[$domain] ?? [];
    $entries    = $analyzer->loadLogs($folderPath, $dateFrom);
    $res        = $analyzer->analyze($entries, $domain, $dt);
    $allResults[$domain] = $res;
    $totalAlerts += count($res['alerts']);
}

// Aggregate top IPs across all domains
$globalIpTotal = [];
foreach ($allResults as $domain => $res) {
    foreach ($res['ip_total'] as $ip => $count) {
        $globalIpTotal[$ip] = ($globalIpTotal[$ip] ?? 0) + $count;
    }
}
arsort($globalIpTotal);
$topIPs = array_slice($globalIpTotal, 0, 20, true);

// Aggregate all alerts
$allAlerts = [];
foreach ($allResults as $domain => $res) {
    foreach ($res['alerts'] as $alert) {
        $allAlerts[] = array_merge($alert, ['domain' => $domain]);
    }
}
usort($allAlerts, fn($a, $b) => match(true) {
    $a['severity'] !== $b['severity'] => ($a['severity'] === 'HIGH' ? -1 : ($b['severity'] === 'HIGH' ? 1 : ($a['severity'] === 'MEDIUM' ? -1 : 1))),
    default => $b['count'] - $a['count']
});

// Aggregate flagged entries
$allFlagged = [];
foreach ($allResults as $domain => $res) {
    foreach ($res['flagged'] as $f) {
        $allFlagged[] = array_merge($f, ['domain' => $domain]);
    }
}
usort($allFlagged, fn($a, $b) => strcmp($b['timestamp'], $a['timestamp']));

// Setup check
$setupChecks = hostlog_setup_checks();
$setupFails  = count(array_filter($setupChecks, fn($c) => $c['status'] === 'fail'));

// Blocked IPs (enforced by the logger) and old .htaccess rules from 3.1 or earlier
$blocklist   = hostlog_blocklist();
$legacyIPs   = hostlog_legacy_blocked();
$blockedIPs  = array_values(array_unique(array_merge(array_keys($blocklist), $legacyIPs)));

// Helpers
function severityClass(string $s): string {
    return match($s) { 'HIGH' => 'sev-high', 'MEDIUM' => 'sev-medium', default => 'sev-low' };
}
function blockExpiry(array $blocklist, string $ip): string {
    if (!isset($blocklist[$ip])) return 'Old .htaccess rule';
    return $blocklist[$ip]['until'] === 0 ? 'Never' : date('Y-m-d H:i', $blocklist[$ip]['until']);
}
function domainOptions(array $host_map): string {
    $out = '';
    foreach ($host_map as $domain => $_) {
        $out .= '<option value="' . htmlspecialchars($domain) . '">' . htmlspecialchars($domain) . '</option>';
    }
    return $out;
}
?>
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>HostLog Dashboard</title>
    <link rel="stylesheet" href="assets/style.css">
    <meta name="csrf-token" content="<?= htmlspecialchars($csrf, ENT_QUOTES) ?>">
</head>
<body class="dashboard-page">

<!-- ═══ SIDEBAR ══════════════════════════════════════════ -->
<aside class="sidebar" id="sidebar">
    <div class="sidebar-logo">
        <span class="logo-icon">⬡</span>
        <div>
            <span class="logo-text">HostLog</span>
            <div style="font-size:0.65em;font-family:var(--font-mono);color:rgba(226,230,238,0.3);margin-top:1px;letter-spacing:0.05em;">v3.2.1</div>
        </div>
    </div>
    <nav class="sidebar-nav">
        <a href="#overview"   class="nav-item active" data-section="overview">
            <span class="nav-icon">◈</span> Overview
        </a>
        <a href="#setup"      class="nav-item" data-section="setup">
            <span class="nav-icon">✓</span> Setup check
            <?php if ($setupFails > 0): ?>
            <span class="nav-badge"><?= $setupFails ?></span>
            <?php endif; ?>
        </a>
        <a href="#alerts"     class="nav-item" data-section="alerts">
            <span class="nav-icon">◉</span> Alerts
            <?php if ($totalAlerts > 0): ?>
            <span class="nav-badge"><?= $totalAlerts ?></span>
            <?php endif; ?>
        </a>
        <a href="#flagged"    class="nav-item" data-section="flagged">
            <span class="nav-icon">◎</span> Flagged
        </a>
        <a href="#ips"        class="nav-item" data-section="ips">
            <span class="nav-icon">◌</span> IP Rankings
        </a>
        <a href="#blocking"   class="nav-item" data-section="blocking">
            <span class="nav-icon">⊘</span> IP Blocking
        </a>
        <a href="#whitelist"  class="nav-item" data-section="whitelist">
            <span class="nav-icon">◇</span> Whitelist
        </a>
        <a href="#logs"       class="nav-item" data-section="logs">
            <span class="nav-icon">≡</span> Logs
        </a>
        <?php
        $hasCustom = false;
        foreach ($allResults as $res) { if (!empty($res['custom_counts'])) { $hasCustom = true; break; } }
        if ($hasCustom):
        ?>
        <a href="#custom"     class="nav-item" data-section="custom">
            <span class="nav-icon">◈</span> Custom Field
        </a>
        <?php endif; ?>
    </nav>
    <div class="sidebar-footer">
        <button class="theme-toggle" id="themeToggle" title="Toggle theme">
            <span class="theme-icon">◑</span>
        </button>
        <form method="POST" action="dashboard.php" class="logout-form" data-confirm="Log out?">
            <input type="hidden" name="action" value="logout">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES) ?>">
            <button type="submit" class="btn-logout">Logout</button>
        </form>
    </div>
</aside>

<!-- ═══ MAIN ═════════════════════════════════════════════ -->
<main class="main-content">

    <!-- TOAST -->
    <div class="toast-container" id="toastContainer"></div>

    <!-- ── OVERVIEW ─────────────────────────────────────── -->
    <section class="section active" id="overview">
        <div class="section-header">
            <h1>Overview</h1>
            <span class="section-sub">Last analysis — <?= date('Y-m-d H:i') ?></span>
            <form method="GET" class="range-form">
                <select name="days" class="range-select" aria-label="Analysis period">
                    <?php foreach ($rangeOptions as $value => $label): ?>
                    <option value="<?= $value ?>" <?= $value === $days ? 'selected' : '' ?>><?= htmlspecialchars($label) ?></option>
                    <?php endforeach; ?>
                </select>
            </form>
        </div>

        <?php if ($setupFails > 0): ?>
        <div class="card setup-alert">
            <div class="card-body">
                <strong><?= $setupFails ?> setup problem(s) need attention.</strong>
                <span class="text-muted small">HostLog may not be logging or protecting your site yet.</span>
                <a href="#setup" class="nav-link-inline" data-goto="setup">Open Setup check →</a>
            </div>
        </div>
        <?php endif; ?>

        <div class="stat-grid">
            <?php
            $totalEntries  = array_sum(array_column($allResults, 'total_count'));
            $totalFlagged  = array_sum(array_map(fn($r) => count($r['flagged']), $allResults));
            $totalBlocked  = count($blockedIPs);
            $highAlerts    = count(array_filter($allAlerts, fn($a) => $a['severity'] === 'HIGH'));
            ?>
            <div class="stat-card">
                <div class="stat-value"><?= number_format($totalEntries) ?></div>
                <div class="stat-label">Total Entries</div>
            </div>
            <div class="stat-card stat-danger">
                <div class="stat-value"><?= $highAlerts ?></div>
                <div class="stat-label">HIGH Alerts</div>
            </div>
            <div class="stat-card stat-warn">
                <div class="stat-value"><?= $totalFlagged ?></div>
                <div class="stat-label">Flagged Requests</div>
            </div>
            <div class="stat-card">
                <div class="stat-value"><?= $totalBlocked ?></div>
                <div class="stat-label">Blocked IPs</div>
            </div>
        </div>

        <!-- Per-domain summary -->
        <div class="card">
            <div class="card-header">Domain Summary</div>
            <table class="data-table">
                <thead>
                    <tr>
                        <th>Domain</th>
                        <th>Entries</th>
                        <th>Unique IPs</th>
                        <th>HIGH</th>
                        <th>MEDIUM</th>
                        <th>LOW</th>
                        <th>Flagged</th>
                        <th>Period</th>
                    </tr>
                </thead>
                <tbody>
                <?php foreach ($allResults as $domain => $res):
                    $high   = count(array_filter($res['alerts'], fn($a) => $a['severity'] === 'HIGH'));
                    $med    = count(array_filter($res['alerts'], fn($a) => $a['severity'] === 'MEDIUM'));
                    $low    = count(array_filter($res['alerts'], fn($a) => $a['severity'] === 'LOW'));
                    $period = !empty($res['all_dates'])
                        ? $res['all_dates'][0] . ' → ' . $res['all_dates'][count($res['all_dates'])-1]
                        : '—';
                ?>
                <tr>
                    <td><span class="mono"><?= htmlspecialchars($domain) ?></span></td>
                    <td><?= number_format($res['total_count']) ?></td>
                    <td><?= number_format(count($res['ip_total'])) ?></td>
                    <td><?= $high > 0 ? "<span style='color:var(--danger);font-weight:700;'>{$high}</span>" : '<span style="color:var(--text-muted);">0</span>' ?></td>
                    <td><?= $med  > 0 ? "<span style='color:var(--warn);font-weight:700;'>{$med}</span>"   : '<span style="color:var(--text-muted);">0</span>' ?></td>
                    <td><?= $low  > 0 ? "<span style='color:var(--info);font-weight:700;'>{$low}</span>"   : '<span style="color:var(--text-muted);">0</span>' ?></td>
                    <td><?= count($res['flagged']) ?></td>
                    <td><span class="mono text-muted"><?= htmlspecialchars($period) ?></span></td>
                </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>

    <!-- ── SETUP CHECK ───────────────────────────────────── -->
    <section class="section" id="setup">
        <div class="section-header">
            <h1>Setup check</h1>
        </div>
        <div class="card">
            <ul class="check-list">
                <?php foreach ($setupChecks as $c): ?>
                <li class="check-item check-<?= $c['status'] ?>">
                    <span class="check-icon"><?= ['ok' => '✓', 'warn' => '!', 'fail' => '✕'][$c['status']] ?></span>
                    <div>
                        <div class="check-title"><?= htmlspecialchars($c['title']) ?></div>
                        <?php if ($c['detail'] !== ''): ?><div class="check-detail mono"><?= htmlspecialchars($c['detail']) ?></div><?php endif; ?>
                    </div>
                </li>
                <?php endforeach; ?>
            </ul>
        </div>

        <?php if (!hostlog_totp_enabled()): ?>
        <div class="card">
            <div class="card-header">Turn on two-factor login</div>
            <div class="card-body">
                <ol class="setup-steps">
                    <li>Click <strong>Create code</strong>, then add it to an authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, 1Password…) by choosing "enter a setup key" and typing the key shown.</li>
                    <li>Type the 6-digit code the app shows and click <strong>Test</strong>.</li>
                    <li>Only when the test passes: paste the config line over the <code>TOTP_SECRET</code> line in <code>hostlog-config/config.php</code>.</li>
                </ol>
                <button class="btn btn-primary" data-action="totp-new">Create code</button>
                <div id="totpBox" hidden>
                    <div class="field-wrap"><label>Setup key</label><input type="text" id="totpSecret" class="mono" readonly></div>
                    <div class="field-row">
                        <div class="field-wrap flex-1"><label>Code from your app</label><input type="text" id="totpCode" class="mono" inputmode="numeric" maxlength="7" placeholder="123456"></div>
                        <div class="field-wrap field-btn"><label>&nbsp;</label><button class="btn btn-outline" data-action="totp-test">Test</button></div>
                    </div>
                    <div id="totpLineWrap" hidden>
                        <label class="small text-muted">Config line</label>
                        <textarea id="totpLine" class="setup-line mono" readonly rows="2"></textarea>
                    </div>
                    <p class="field-hint">Lost your phone? Set <code>TOTP_SECRET</code> back to <code>''</code> in config.php to turn two-factor off.</p>
                </div>
            </div>
        </div>
        <?php endif; ?>
    </section>

    <!-- ── ALERTS ────────────────────────────────────────── -->
    <section class="section" id="alerts">
        <div class="section-header">
            <h1>Alerts <span class="count-badge"><?= count($allAlerts) ?></span></h1>
        </div>

        <?php if (empty($allAlerts)): ?>
        <div class="empty-state">No alerts detected.</div>
        <?php else: ?>
        <div class="card">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>Severity</th>
                        <th>IP</th>
                        <th>Domain</th>
                        <th>When</th>
                        <th>Count</th>
                        <th>Threat</th>
                        <th>Reason</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>
                <?php foreach ($allAlerts as $alert): ?>
                <tr class="alert-row <?= severityClass($alert['severity']) ?>-row">
                    <td><span class="badge <?= severityClass($alert['severity']) ?>"><?= $alert['severity'] ?></span></td>
                    <td><span class="mono"><?= htmlspecialchars($alert['ip']) ?></span></td>
                    <td><span class="mono text-muted"><?= htmlspecialchars($alert['domain']) ?></span></td>
                    <td><span class="mono text-muted"><?= htmlspecialchars($alert['when']) ?></span></td>
                    <td><?= number_format($alert['count']) ?></td>
                    <td><?= htmlspecialchars($alert['threat']) ?></td>
                    <td class="text-muted small"><?= htmlspecialchars($alert['reason']) ?></td>
                    <td>
                        <?php if (filter_var($alert['ip'], FILTER_VALIDATE_IP)): ?>
                        <?php if (filter_var($alert['ip'], FILTER_VALIDATE_IP)): ?>
                        <button class="btn btn-sm btn-danger" data-action="block" data-ip="<?= htmlspecialchars($alert['ip'], ENT_QUOTES) ?>">Block</button>
                        <?php endif; ?>
                        <?php endif; ?>
                    </td>
                </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php endif; ?>
    </section>

    <!-- ── FLAGGED REQUESTS ──────────────────────────────── -->
    <section class="section" id="flagged">
        <div class="section-header">
            <h1>Flagged Requests <span class="count-badge"><?= count($allFlagged) ?></span></h1>
        </div>

        <?php if (empty($allFlagged)): ?>
        <div class="empty-state">No flagged requests.</div>
        <?php else: ?>
        <div class="card">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>Timestamp</th>
                        <th>IP</th>
                        <th>Method</th>
                        <th>Path</th>
                        <th>Status</th>
                        <th>Threat</th>
                        <th>Severity</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>
                <?php foreach (array_slice($allFlagged, 0, 200) as $f): ?>
                <tr>
                    <td><span class="mono text-muted"><?= htmlspecialchars($f['timestamp']) ?></span></td>
                    <td><span class="mono"><?= htmlspecialchars($f['ip']) ?></span></td>
                    <td><span class="badge badge-method"><?= htmlspecialchars($f['method']) ?></span></td>
                    <td><span class="mono small" title="<?= htmlspecialchars($f['path'], ENT_QUOTES) ?>"><?= htmlspecialchars(mb_strimwidth($f['path'], 0, 60, '…')) ?></span></td>
                    <td><span class="mono small text-muted"><?= htmlspecialchars($f['status'] ?? '-') ?></span></td>
                    <td><?= htmlspecialchars($f['threat']) ?></td>
                    <td><span class="badge <?= severityClass($f['severity']) ?>"><?= $f['severity'] ?></span></td>
                    <td>
                        <button class="btn btn-sm btn-danger" data-action="block" data-ip="<?= htmlspecialchars($f['ip'], ENT_QUOTES) ?>">Block</button>
                    </td>
                </tr>
                <?php endforeach; ?>
                <?php if (count($allFlagged) > 200): ?>
                <tr><td colspan="8" class="text-muted small text-center"><?= count($allFlagged) - 200 ?> additional entries not shown</td></tr>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
        <?php endif; ?>
    </section>

    <!-- ── IP RANKINGS ───────────────────────────────────── -->
    <section class="section" id="ips">
        <div class="section-header">
            <h1>IP Rankings</h1>
        </div>
        <div class="card">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>#</th>
                        <th>IP Address</th>
                        <th>Total Requests</th>
                        <th>Classification</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                <?php $rank = 1; foreach ($topIPs as $ip => $count):
                    $isBlocked = in_array($ip, $blockedIPs, true) || in_array(hostlog_block_key((string)$ip), $blockedIPs, true);
                    $isAdmin   = false;
                    $isHosting = false;
                    foreach ($allResults as $res) {
                        if (in_array($ip, $res['admin_ips']))   $isAdmin   = true;
                        if (in_array($ip, $res['hosting_ips'])) $isHosting = true;
                    }
                ?>
                <tr>
                    <td class="text-muted"><?= $rank++ ?></td>
                    <td><span class="mono"><?= htmlspecialchars($ip) ?></span></td>
                    <td>
                        <div class="bar-wrap">
                            <div class="bar" style="width:<?= min(100, round($count / max(1, reset($topIPs)) * 100)) ?>%"></div>
                            <span><?= number_format($count) ?></span>
                        </div>
                    </td>
                    <td>
                        <?php if ($isBlocked):  ?><span class="badge sev-high">Blocked</span><?php
                        elseif ($isAdmin):      ?><span class="badge badge-admin">Admin</span><?php
                        elseif ($isHosting):    ?><span class="badge badge-infra">Infrastructure</span><?php
                        else:                   ?><span class="text-muted">—</span><?php endif; ?>
                    </td>
                    <td class="action-cell">
                        <?php if ($isBlocked): ?>
                        <button class="btn btn-sm btn-outline" data-action="unblock" data-ip="<?= htmlspecialchars(in_array($ip, $blockedIPs, true) ? $ip : (string)hostlog_block_key((string)$ip), ENT_QUOTES) ?>">Unblock</button>
                        <?php else: ?>
                        <button class="btn btn-sm btn-danger" data-action="block" data-ip="<?= htmlspecialchars($ip, ENT_QUOTES) ?>">Block</button>
                        <?php endif; ?>
                        <button class="btn btn-sm btn-outline" data-action="whitelist-ip" data-ip="<?= htmlspecialchars($ip, ENT_QUOTES) ?>">Whitelist</button>
                    </td>
                </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>

    <!-- ── IP BLOCKING ───────────────────────────────────── -->
    <section class="section" id="blocking">
        <div class="section-header">
            <h1>IP Blocking</h1>
        </div>

        <div class="two-col">
            <!-- Manual block -->
            <div class="card">
                <div class="card-header">Manual Block</div>
                <div class="card-body">
                    <div class="field-wrap">
                        <label>IP Address</label>
                        <input type="text" id="manualBlockIP" placeholder="e.g. 192.168.1.1" class="mono">
                    </div>
                    <div class="field-wrap">
                        <label for="blockDuration">Block for</label>
                        <select id="blockDuration">
                            <option value="3600">1 hour</option>
                            <option value="86400" selected>24 hours</option>
                            <option value="604800">7 days</option>
                            <option value="2592000">30 days</option>
                            <option value="0">Permanently</option>
                        </select>
                    </div>
                    <p class="field-hint">Blocks are enforced by the HostLog logger using the real visitor IP, so they work behind Cloudflare. They apply to requests that run PHP; static files such as images are still served. Prefer timed blocks: mobile and home internet IPs are often shared by many people and change owners.</p>
                    <button class="btn btn-danger" data-action="block-manual">
                        Block IP
                    </button>
                </div>
            </div>

            <!-- Unblock all -->
            <div class="card">
                <div class="card-header">Bulk Actions</div>
                <div class="card-body">
                    <p class="text-muted small">Remove every HostLog block, including old rules left in .htaccess by version 3.1 or earlier.</p>
                    <button class="btn btn-outline btn-danger-outline" data-action="unblock-all">
                        Unblock All IPs
                    </button>
                </div>
            </div>
        </div>

        <!-- Blocked IPs list -->
        <div class="card">
            <div class="card-header">
                Currently Blocked
                <span class="count-badge" id="blockedCount"><?= count($blockedIPs) ?></span>
            </div>
            <div id="blockedList">
            <table class="data-table">
                <thead><tr><th>IP Address</th><th>Expires</th><th>Action</th></tr></thead>
                <tbody id="blockedTableBody">
                <?php if (empty($blockedIPs)): ?><tr><td colspan="3" class="empty-state">No IPs currently blocked.</td></tr><?php endif; ?>
                <?php foreach ($blockedIPs as $ip): ?>
                <tr data-blocked-ip="<?= htmlspecialchars($ip, ENT_QUOTES) ?>">
                    <td><span class="mono"><?= htmlspecialchars($ip) ?></span></td>
                    <td><span class="mono small text-muted"><?= htmlspecialchars(blockExpiry($blocklist, $ip)) ?></span></td>
                    <td><button class="btn btn-sm btn-outline" data-action="unblock" data-ip="<?= htmlspecialchars($ip, ENT_QUOTES) ?>">Unblock</button></td>
                </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
            </div>
        </div>
    </section>

    <!-- ── WHITELIST ─────────────────────────────────────── -->
    <section class="section" id="whitelist">
        <div class="section-header">
            <h1>Whitelist Manager</h1>
        </div>

        <div class="card">
            <div class="card-header">Add to Whitelist</div>
            <div class="card-body">
                <div class="field-row">
                    <div class="field-wrap flex-1">
                        <label>Type</label>
                        <select id="wlType">
                            <option value="ips">IP Address</option>
                            <option value="paths">Path</option>
                            <option value="user_agents">User Agent</option>
                        </select>
                    </div>
                    <div class="field-wrap flex-3">
                        <label>Value</label>
                        <input type="text" id="wlValue" placeholder="e.g. 192.168.1.1" class="mono">
                    </div>
                    <div class="field-wrap field-btn">
                        <label>&nbsp;</label>
                        <button class="btn btn-primary" data-action="whitelist-add">Add</button>
                    </div>
                </div>
                <p class="field-hint">Whitelist your own IP before running security scans to avoid false positives.</p>
            </div>
        </div>

        <div class="card">
            <div class="card-header">Current Whitelist</div>
            <div id="whitelistDisplay">
                <?php
                $types = ['ips' => 'IP Addresses', 'paths' => 'Paths', 'user_agents' => 'User Agents'];
                foreach ($types as $type => $label):
                    $items = $effectiveWhitelist[$type] ?? [];
                ?>
                <div class="wl-group">
                    <div class="wl-group-label"><?= $label ?></div>
                    <?php if (empty($items)): ?>
                    <span class="text-muted small">None</span>
                    <?php else: foreach ($items as $item): ?>
                    <div class="wl-item">
                        <span class="mono"><?= htmlspecialchars($item) ?></span>
                        <button class="btn btn-xs btn-ghost whitelist-remove" data-type="<?= htmlspecialchars($type, ENT_QUOTES) ?>" data-value="<?= htmlspecialchars($item, ENT_QUOTES) ?>">✕</button>
                    </div>
                    <?php endforeach; endif; ?>
                </div>
                <?php endforeach; ?>
            </div>
        </div>
    </section>

    <!-- ── LOGS ──────────────────────────────────────────── -->
    <section class="section" id="logs">
        <div class="section-header">
            <h1>Log Management</h1>
        </div>

        <!-- Download -->
        <div class="card">
            <div class="card-header">Download Logs</div>
            <div class="card-body">
                <div class="field-row">
                    <div class="field-wrap">
                        <label>Domain</label>
                        <select id="dlDomain"><?= domainOptions($host_map) ?></select>
                    </div>
                    <div class="field-wrap">
                        <label>From</label>
                        <input type="date" id="dlFrom" value="<?= date('Y-m-d', strtotime('-7 days')) ?>">
                    </div>
                    <div class="field-wrap">
                        <label>To</label>
                        <input type="date" id="dlTo" value="<?= date('Y-m-d') ?>">
                    </div>
                </div>
                <div class="btn-group">
                    <button class="btn btn-primary" data-action="download-raw">Download Raw</button>
                    <button class="btn btn-outline" data-action="download-filtered">Download Filtered</button>
                </div>
                <p class="field-hint warn-hint">⚠ Filtered download removes noisy entries. Legitimate requests may be excluded if incorrectly flagged.</p>
            </div>
        </div>

        <!-- Delete -->
        <div class="card card-danger-border">
            <div class="card-header">Delete Logs</div>
            <div class="card-body">
                <div class="field-row">
                    <div class="field-wrap">
                        <label>Domains</label>
                        <select id="delDomains" multiple>
                            <?= domainOptions($host_map) ?>
                        </select>
                    </div>
                    <div class="field-wrap">
                        <label>Range</label>
                        <select id="delRange">
                            <option value="30">Older than 30 days</option>
                            <option value="60">Older than 60 days</option>
                            <option value="90">Older than 90 days</option>
                            <option value="specific">Specific day</option>
                        </select>
                    </div>
                    <div class="field-wrap" id="specificDayWrap" style="display:none">
                        <label>Date</label>
                        <input type="date" id="specificDay" value="<?= date('Y-m-d') ?>">
                    </div>
                </div>
                <button class="btn btn-danger" data-action="delete-logs">Delete Selected Logs</button>
            </div>
        </div>
    </section>

    <!-- ── CUSTOM FIELD ───────────────────────────────────── -->
    <?php if ($hasCustom): ?>
    <section class="section" id="custom">
        <div class="section-header">
            <h1>Custom Field Export</h1>
        </div>

        <div class="card">
            <div class="card-header">Export</div>
            <div class="card-body">
                <div class="field-row">
                    <div class="field-wrap">
                        <label>Domain</label>
                        <select id="cfDomain"><?= domainOptions($host_map) ?></select>
                    </div>
                    <div class="field-wrap">
                        <label>From</label>
                        <input type="date" id="cfFrom" value="<?= date('Y-m-d', strtotime('-90 days')) ?>">
                    </div>
                    <div class="field-wrap">
                        <label>To</label>
                        <input type="date" id="cfTo" value="<?= date('Y-m-d') ?>">
                    </div>
                </div>
                <button class="btn btn-primary" data-action="export-custom">Export CSV</button>
            </div>
        </div>

        <!-- Preview -->
        <?php foreach ($allResults as $domain => $res):
            if (empty($res['custom_counts'])) continue;
            foreach ($res['custom_counts'] as $label => $values):
                arsort($values);
                $top = array_slice($values, 0, 10, true);
        ?>
        <div class="card">
            <div class="card-header"><?= htmlspecialchars($domain) ?> — <?= htmlspecialchars($label) ?></div>
            <table class="data-table">
                <thead><tr><th>#</th><th><?= htmlspecialchars($label) ?></th><th>Count</th></tr></thead>
                <tbody>
                <?php $r = 1; foreach ($top as $val => $count): ?>
                <tr>
                    <td class="text-muted"><?= $r++ ?></td>
                    <td><span class="mono"><?= htmlspecialchars($val) ?></span></td>
                    <td><?= number_format($count) ?></td>
                </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php endforeach; endforeach; ?>
    </section>
    <?php endif; ?>

</main>

<script src="assets/app.js"></script>
</body>
</html>

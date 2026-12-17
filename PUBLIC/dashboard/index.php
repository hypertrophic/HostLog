<?php
// ============================================================
//  INDEX.PHP — HostLog Dashboard Login
// ============================================================

require_once __DIR__ . '/bootstrap.php';

// Already authenticated → go to dashboard
if (hostlog_is_authenticated()) {
    header('Location: dashboard.php');
    exit;
}

$error  = '';
$locked = false;
$ip     = hostlog_client_ip();
$totp   = hostlog_totp_enabled();

// ─── LOCKOUT CHECK (per visitor IP) ─────────────────────────
// Counting per IP means an attacker can only lock out themselves, not the owner.

$remaining = hostlog_lockout_remaining($ip);
if ($remaining > 0) {
    $locked = true;
    $error  = 'Too many failed attempts. Try again in ' . ceil($remaining / 60) . ' minute(s).';
}

// ─── LOGIN HANDLER ──────────────────────────────────────────
// If the hostlog-config folder is not writable, login is refused rather than
// allowed without brute-force protection.

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !$locked) try {
    $password = (string)($_POST['password'] ?? '');
    $code     = preg_replace('/\s+/', '', (string)($_POST['totp'] ?? ''));

    // One generic error for both factors, so the response does not reveal which one failed.
    // The code is only checked after a correct password, so guesses cannot use up valid codes.
    $passwordOk = password_verify($password, DASHBOARD_PASSWORD_HASH);
    $totpOk     = !$totp || ($passwordOk && hostlog_totp_verify($code));

    if ($passwordOk && $totpOk) {
        hostlog_lockout_clear($ip);
        session_regenerate_id(true);
        $_SESSION = [
            'authenticated' => true,
            'last_activity' => time(),
            'csrf_token'    => bin2hex(random_bytes(32)),
        ];
        header('Location: dashboard.php');
        exit;
    }

    $result = hostlog_lockout_fail($ip);
    if ($result['locked'] > 0) {
        $locked = true;
        $error  = 'Too many failed attempts. Locked for ' . ceil($result['locked'] / 60) . ' minute(s).';
    } else {
        $error = ($totp ? 'Incorrect password or code.' : 'Incorrect password.') . " {$result['left']} attempt(s) remaining.";
    }
} catch (RuntimeException $e) {
    $error = 'HostLog cannot write to its hostlog-config folder. Check the folder permissions.';
}
?>
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>HostLog — Login</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body class="login-page">

<div class="login-bg">
    <div class="login-grid"></div>
</div>

<div class="login-wrap">
    <div class="login-card">
        <div class="login-logo">
            <span class="logo-icon">⬡</span>
            <span class="logo-text">HostLog</span>
        </div>
        <p class="login-sub">Security Dashboard</p>

        <?php if ($error): ?>
        <div class="login-error">
            <span class="error-icon">⚠</span> <?= htmlspecialchars($error) ?>
        </div>
        <?php endif; ?>

        <form method="POST" class="login-form" autocomplete="off">
            <div class="field-wrap">
                <label for="password">Password</label>
                <input
                    type="password"
                    id="password"
                    name="password"
                    autofocus
                    <?= $locked ? 'disabled' : '' ?>
                    placeholder="Enter password"
                >
            </div>
            <?php if ($totp): ?>
            <div class="field-wrap">
                <label for="totp">Authenticator code</label>
                <input
                    type="text"
                    id="totp"
                    name="totp"
                    inputmode="numeric"
                    autocomplete="one-time-code"
                    pattern="[0-9 ]{6,7}"
                    maxlength="7"
                    <?= $locked ? 'disabled' : '' ?>
                    placeholder="6-digit code"
                >
            </div>
            <?php endif; ?>
            <button type="submit" class="btn btn-primary btn-full" <?= $locked ? 'disabled' : '' ?>>
                <span>Access Dashboard</span>
                <span class="btn-arrow">→</span>
            </button>
        </form>

        <p class="login-footer">HostLog v3.2.0</p>
    </div>
</div>

<script src="assets/app.js"></script>
</body>
</html>

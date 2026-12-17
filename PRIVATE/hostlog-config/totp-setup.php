<?php
// ============================================================
//  TOTP-SETUP.PHP — Generates a two-factor secret for the dashboard
//  Run from a terminal:   php totp-setup.php
//  No terminal (Hostinger shared hosting)? Run it on your own computer.
//  Copy the secret into TOTP_SECRET in config.php, then add the link
//  (or the secret) to an authenticator app.
// ============================================================

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
$bytes    = random_bytes(20);
$bits     = '';
foreach (str_split($bytes) as $c) $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
$secret = '';
foreach (str_split($bits, 5) as $chunk) $secret .= $alphabet[bindec(str_pad($chunk, 5, '0'))];

$label = rawurlencode('HostLog:' . ($argv[1] ?? 'dashboard'));
echo "Secret:  {$secret}\n";
echo "Link:    otpauth://totp/{$label}?secret={$secret}&issuer=HostLog&digits=6&period=30\n";
echo "\nPut this line in config.php:\n";
echo "define('TOTP_SECRET', '{$secret}');\n";

<?php
// Execute through WP-CLI eval-file against a disposable installation.
function hl_assert($condition, $message) { if (!$condition) throw new RuntimeException($message); }
hl_assert(class_exists('HostLog'), 'Plugin is not active');
hl_assert(HostLog::in_cidr('192.0.2.12', '192.0.2.0/24'), 'IPv4 CIDR match');
hl_assert(!HostLog::in_cidr('192.0.3.1', '192.0.2.0/24'), 'IPv4 CIDR mismatch');
hl_assert(HostLog::in_cidr('2001:db8::123', '2001:db8::/32'), 'IPv6 CIDR match');
hl_assert(!HostLog::in_cidr('2001:db9::1', '2001:db8::/32'), 'IPv6 CIDR mismatch');
hl_assert(!HostLog::valid_cidr('192.0.2.1/33'), 'Invalid prefix');
$s = HostLog::defaults();
$_SERVER['REMOTE_ADDR'] = '198.51.100.10';
$_SERVER['HTTP_CF_CONNECTING_IP'] = '203.0.113.7';
hl_assert(HostLog::client_ip($s) === '198.51.100.10', 'Untrusted spoofed header ignored');
$s['trusted_proxies'] = '198.51.100.0/24'; $s['proxy_header'] = 'cf_connecting_ip';
hl_assert(HostLog::client_ip($s) === '203.0.113.7', 'Trusted proxy accepted');
$_SERVER['HTTP_CF_CONNECTING_IP'] = 'not an IP';
hl_assert(HostLog::client_ip($s) === '198.51.100.10', 'Invalid proxy value ignored');
global $wpdb;
$table = HostLog::table();
$wpdb->query("DELETE FROM $table");
foreach ([['2001-01-01 00:00:00',1], [gmdate('Y-m-d H:i:s'),2]] as [$date,$slot]) {
 $wpdb->insert($table, ['slot'=>$slot,'happened_at'=>$date,'ip'=>'198.51.100.1','method'=>'GET','path'=>'/','status'=>200,'event'=>'request']);
}
HostLog::cleanup();
hl_assert((int)$wpdb->get_var("SELECT COUNT(*) FROM $table") === 1, 'Retention cleanup');
$wpdb->query("DELETE FROM $table");
echo "PASS: IPv4/IPv6 proxy trust, spoofing rejection, validation and retention cleanup\n";

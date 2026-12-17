<?php
// ============================================================
//  ANALYZER.PHP — PHP port of the HostLog analysis engine
//  Used internally by the dashboard. Not directly accessible.
// ============================================================

class HostLogAnalyzer {

    private array $thresholds;
    private array $loginPaths;
    private array $wpInternal;
    private array $sensitivePaths;
    private array $shellPaths;
    private array $exposurePaths;
    private array $xmlrpcPaths;
    private array $userEnumPaths;
    private array $allowedMethods;
    private array $suspiciousUA;
    private array $knownGoodBots;
    private array $whitelist;
    private array $hostingPrefixes;

    private array $infraCache = [];

    public function __construct(array $config) {
        $this->thresholds      = $config['thresholds'];
        $this->loginPaths      = array_map('strtolower', $config['login_paths']);
        $this->wpInternal      = array_map('strtolower', $config['wordpress_internal_paths']);
        $this->sensitivePaths  = array_map('strtolower', $config['sensitive_paths']);
        $this->shellPaths      = array_map('strtolower', $config['shell_probe_paths']);
        $this->exposurePaths   = array_map('strtolower', $config['exposure_paths']);
        $this->xmlrpcPaths     = array_map('strtolower', $config['xmlrpc_paths']);
        $this->userEnumPaths   = array_map('strtolower', $config['user_enum_paths']);
        $this->allowedMethods  = array_map('strtoupper', $config['allowed_methods']);
        $this->suspiciousUA    = array_map('strtolower', $config['suspicious_user_agents']);
        $this->knownGoodBots   = array_map('strtolower', $config['known_good_bots']);
        $this->whitelist       = $config['whitelist'];
        $this->hostingPrefixes = $config['hosting_ipv6_prefixes'];
    }

    // ─── PARSE A SINGLE LOG LINE ────────────────────────────

    public function parseLine(string $line): ?array {
        $line = trim($line);
        if ($line === '') return null;

        // Status was added in 3.2; older lines without it still parse.
        $pattern = '/^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\s*\|\s*([\d\.a-fA-F:]+)\s*\|\s*([A-Z]+)\s+(\S+)(?:\s*\|\s*Status:(\d{3}|-))?\s*\|\s*Ref:(.*?)\s*\|\s*UA:(.*?)(?:\s*\|\s*(\w+):(.*))?$/';

        if (!preg_match($pattern, $line, $m)) return null;

        $ts = $m[1];
        [$normPath, $query] = self::normalizePath(trim($m[4]));
        return [
            'timestamp'    => $ts,
            'ts_hour'      => substr($ts, 0, 13),   // "2026-04-12 14"
            'ts_minute'    => substr($ts, 0, 16),   // "2026-04-12 14:32"
            'ts_day'       => substr($ts, 0, 10),   // "2026-04-12"
            'ip'           => trim($m[2]),
            'method'       => strtoupper(trim($m[3])),
            'path'         => trim($m[4]),
            'norm_path'    => $normPath,
            'query'        => $query,
            'status'       => isset($m[5]) && ctype_digit($m[5]) ? (int)$m[5] : null,
            'referer'      => trim($m[6]),
            'ua'           => trim($m[7]),
            'custom_key'   => isset($m[8]) && $m[8] !== '' ? trim($m[8]) : null,
            'custom_value' => isset($m[9]) && $m[9] !== '' ? trim($m[9]) : null,
        ];
    }

    // ─── LOAD ALL LOGS FOR A FOLDER ─────────────────────────

    public function loadLogs(string $folderPath, ?string $dateFrom = null, ?string $dateTo = null): \Generator {
        if (!is_dir($folderPath)) return;

        $files = glob($folderPath . '/access-*.log');
        if (!$files) return;
        sort($files);

        foreach ($files as $filepath) {
            // Filter by date range if provided
            if ($dateFrom || $dateTo) {
                preg_match('/access-(\d{4}-\d{2}-\d{2})/', basename($filepath), $dm);
                $fileDate = $dm[1] ?? null;
                if ($fileDate) {
                    if ($dateFrom && $fileDate < $dateFrom) continue;
                    if ($dateTo   && $fileDate > $dateTo)   continue;
                }
            }

            $fh = fopen($filepath, 'r');
            if (!$fh) continue;
            while (($line = fgets($fh)) !== false) {
                $entry = $this->parseLine($line);
                if ($entry) yield $entry;
            }
            fclose($fh);
        }
    }

    // ─── IP CLASSIFICATION ──────────────────────────────────

    private function isWhitelisted(array $entry): bool {
        if (in_array($entry['ip'], $this->whitelist['ips'])) return true;
        foreach ($this->whitelist['paths'] as $p) {
            if (str_starts_with($entry['norm_path'], strtolower($p))) return true;
        }
        $uaLower = strtolower($entry['ua']);
        foreach ($this->whitelist['user_agents'] as $ua) {
            if (str_contains($uaLower, strtolower($ua))) return true;
        }
        return false;
    }

    private function isHostingInfrastructure(string $ip): bool {
    if (isset($this->infraCache[$ip])) return $this->infraCache[$ip];
    if (!str_contains($ip, ':')) return $this->infraCache[$ip] = false;

    try {
        $ipBin = inet_pton($ip);
        if ($ipBin === false) return $this->infraCache[$ip] = false;

        foreach ($this->hostingPrefixes as $prefix) {
            if (!str_contains($prefix, '/')) continue;
            [$networkAddr, $bits] = explode('/', $prefix, 2);
            $bits       = (int)$bits;
            $networkBin = inet_pton($networkAddr);
            if ($networkBin === false) continue;

            $fullBytes     = intdiv($bits, 8);
            $remainingBits = $bits % 8;

            if (substr($ipBin, 0, $fullBytes) !== substr($networkBin, 0, $fullBytes)) continue;

            if ($remainingBits > 0) {
                $mask = 0xFF & (0xFF << (8 - $remainingBits));
                if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($networkBin[$fullBytes]) & $mask)) continue;
            }

            return $this->infraCache[$ip] = true;
        }
    } catch (\Throwable $e) {
        return $this->infraCache[$ip] = false;
    }

    return $this->infraCache[$ip] = false;
}

    // ─── THREAT CLASSIFICATION ──────────────────────────────

    public function classifyThreat(string $reason): string {
        $r = strtolower($reason);
        if (str_contains($r, 'shell') || str_contains($r, 'backdoor')) return 'Shell / backdoor probe';
        if (str_contains($r, 'xmlrpc'))       return 'XML-RPC abuse';
        if (str_contains($r, 'user enum'))    return 'User enumeration';
        if (str_contains($r, 'exposure') || str_contains($r, 'backup')) return 'Sensitive file exposure';
        if (str_contains($r, 'req/hour'))     return 'DDoS indicator';
        if (str_contains($r, 'req/day'))      return 'DoS indicator';
        if (str_contains($r, 'persistent'))   return 'Persistent threat';
        if (str_contains($r, 'referer'))      return 'Cross-site login attempt';
        if (str_contains($r, 'login'))        return 'Brute force';
        if (str_contains($r, 'distributed'))  return 'Distributed scan';
        if (str_contains($r, 'sensitive'))    return 'Reconnaissance / scan';
        if (str_contains($r, 'user agent'))   return 'Automated scanner';
        if (str_contains($r, 'empty') && str_contains($r, 'agent')) return 'Suspicious bot';
        if (str_contains($r, 'method'))       return 'Probe';
        return 'Suspicious activity';
    }

    public function alertSeverity(string $threat): string {
        $high = ['Shell / backdoor probe', 'XML-RPC abuse', 'User enumeration',
                 'Brute force', 'DDoS indicator', 'Cross-site login attempt'];
        $medium = ['Distributed scan', 'Persistent threat', 'Sensitive file exposure',
                   'DoS indicator', 'Reconnaissance / scan'];
        if (in_array($threat, $high))   return 'HIGH';
        if (in_array($threat, $medium)) return 'MEDIUM';
        return 'LOW';
    }

    // ─── PATH NORMALIZATION AND MATCHING ────────────────────
    // Attackers hide probes with encoding (/%73hell.php), extra slashes (//xmlrpc.php),
    // dot segments (/a/../wp-login.php) or sub-folders (/blog/xmlrpc.php). Every path is
    // cleaned the same way before any rule is checked. Keep in sync with analyzer.py.

    /** Returns [normalized lowercase path, normalized lowercase query]. */
    public static function normalizePath(string $raw): array {
        $q     = strpos($raw, '?');
        $path  = $q === false ? $raw : substr($raw, 0, $q);
        $query = $q === false ? '' : substr($raw, $q + 1);

        $path  = self::decodeRepeated($path);
        $query = self::decodeRepeated($query);

        $path = str_replace('\\', '/', $path);
        $path = preg_replace('/[\x00-\x1F\x7F]/', '', $path);
        $path = strtolower($path);

        $out = [];
        foreach (explode('/', $path) as $seg) {
            if ($seg === '' || $seg === '.') continue;
            if ($seg === '..') { array_pop($out); continue; }
            $out[] = $seg;
        }
        $norm = '/' . implode('/', $out);
        if ($norm !== '/' && str_ends_with($path, '/')) $norm .= '/';

        return [$norm, strtolower(preg_replace('/[\x00-\x1F\x7F]/', '', $query))];
    }

    private static function decodeRepeated(string $s): string {
        for ($i = 0; $i < 3; $i++) {
            $d = rawurldecode($s);
            if ($d === $s) break;
            $s = $d;
        }
        return $s;
    }

    /**
     * True if $needle appears in $path at a folder boundary and is followed by the
     * end of the path or one of / . - _ ~  ('/config' matches '/x/config.php',
     * not '/configurator'). A needle with '?' matches a query parameter instead.
     */
    public static function pathMatches(string $path, string $query, string $needle): bool {
        $needle = strtolower($needle);
        $qpos   = strpos($needle, '?');
        if ($qpos !== false) {
            $param = substr($needle, $qpos + 1);
            $np    = substr($needle, 0, $qpos);
            if ($param === '' || !str_contains('&' . $query, '&' . $param)) return false;
            return $np === '' || $np === '/' || self::pathMatches($path, '', $np);
        }
        $needle = rtrim($needle, '/');
        if ($needle === '') return $path === '/';
        $offset = 0;
        while (($pos = strpos($path, $needle, $offset)) !== false) {
            $after = $path[$pos + strlen($needle)] ?? '';
            if ($after === '' || strpbrk($after, '/.-_~') !== false) return true;
            $offset = $pos + 1;
        }
        return false;
    }

    private function matchesAny(array $e, array $needles): bool {
        foreach ($needles as $n) {
            if (self::pathMatches($e['norm_path'], $e['query'], $n)) return true;
        }
        return false;
    }

    // ─── MAIN ANALYSIS ──────────────────────────────────────

    public function analyze(\Generator $entries, string $domainName, array $domainThresholds = []): array {
        $t = array_merge($this->thresholds, $domainThresholds);

        $alerts        = [];
        $flagged       = [];
        $ipTotal       = [];
        $ipHourly      = [];
        $ipDaily       = [];
        $ipDailyCounts = [];
        $ipLoginHour   = [];
        $ipLoginOkHour = [];
        $ipFlaggedAny  = [];
        $ipXmlrpc      = [];
        $ipUserEnum    = [];
        $ipAdminHits   = [];
        $ipAdminPaths  = [];
        $ipAdminBrowser= [];
        $customCounts  = [];
        $cfMin = null; $cfMax = null;
        $minuteIps     = [];
        $minuteCounts  = [];
        $hostingIps    = [];
        $adminIps      = [];
        $allDays       = [];
        $totalCount    = 0;
        $flaggedCapped = false;

        $adminUA = ['mozilla', 'chrome', 'safari', 'firefox', 'edge'];

        foreach ($entries as $e) {
            $totalCount++;
            $ip = $e['ip'];

            // Hosting-network IPs (e.g. the server calling itself) are left out of the
            // volume statistics, but their requests are still checked for attacks:
            // the same range also contains rented servers that attackers use.
            $infra = $this->isHostingInfrastructure($ip);
            if ($infra) $hostingIps[$ip] = true;
            if ($this->isWhitelisted($e)) continue;

            $hour   = $e['ts_hour'];
            $minute = $e['ts_minute'];
            $day    = $e['ts_day'];
            $path   = $e['norm_path'];
            $ua     = strtolower($e['ua']);
            $method = $e['method'];

            $allDays[$day]                   = true;
            if (!$infra) {
                $ipTotal[$ip]                = ($ipTotal[$ip] ?? 0) + 1;
                $ipHourly[$ip][$hour]        = ($ipHourly[$ip][$hour] ?? 0) + 1;
                $ipDaily[$ip][$day]          = true;
                $ipDailyCounts[$ip][$day]    = ($ipDailyCounts[$ip][$day] ?? 0) + 1;
                $minuteIps[$minute][$ip]     = true;
                $minuteCounts[$minute][$ip]  = ($minuteCounts[$minute][$ip] ?? 0) + 1;
            }

            // Admin session tracking
            if (str_contains($path, '/wp-admin/')) {
                $ipAdminHits[$ip]                          = ($ipAdminHits[$ip] ?? 0) + 1;
                $ipAdminPaths[$ip][strtok($path, '?')]     = true;
                foreach ($adminUA as $kw) {
                    if (str_contains($ua, $kw)) { $ipAdminBrowser[$ip] = true; break; }
                }
            }

            // Login tracking. WordPress answers a failed login with 200 and a
            // successful one with a redirect, so a redirect is counted separately.
            $isLoginPost = $method === 'POST' && $this->matchesAny($e, $this->loginPaths);
            if ($isLoginPost) {
                $ipLoginHour[$ip][$hour] = ($ipLoginHour[$ip][$hour] ?? 0) + 1;
                if (in_array($e['status'], [301, 302, 303], true)) {
                    $ipLoginOkHour[$ip][$hour] = ($ipLoginOkHour[$ip][$hour] ?? 0) + 1;
                }
            }

            // XML-RPC tracking
            if ($method === 'POST' && $this->matchesAny($e, $this->xmlrpcPaths)) {
                $ipXmlrpc[$ip] = ($ipXmlrpc[$ip] ?? 0) + 1;
            }

            // User enum tracking
            if ($this->matchesAny($e, $this->userEnumPaths)) {
                $ipUserEnum[$ip][] = $e['ts_minute'];
            }

            // Custom field
            if ($e['custom_key'] !== null && $e['custom_value'] !== null) {
                $k = $e['custom_key'];
                $v = $e['custom_value'];
                $customCounts[$k][$v] = ($customCounts[$k][$v] ?? 0) + 1;
                if (!$cfMin || $e['timestamp'] < $cfMin) $cfMin = $e['timestamp'];
                if (!$cfMax || $e['timestamp'] > $cfMax) $cfMax = $e['timestamp'];
            }

            // Per-entry flagging (always evaluated; only storage is capped)
            $entryFlags = [];

            // Suspicious login referer
            if ($isLoginPost) {
                $ref = strtolower($e['referer']);
                if ($ref !== '-' && !str_contains($ref, strtolower($domainName))) {
                    $entryFlags[] = 'suspicious login referer';
                }
            }

            if ($this->matchesAny($e, $this->shellPaths)) {
                $entryFlags[] = 'shell probe';
            } elseif ($this->matchesAny($e, $this->exposurePaths)) {
                $entryFlags[] = 'exposure path (backup/dump)';
            } elseif ($this->matchesAny($e, $this->wpInternal)) {
                continue;
            } elseif ($this->matchesAny($e, $this->sensitivePaths)) {
                $entryFlags[] = 'sensitive path';
            }

            $isGoodBot = false;
            foreach ($this->knownGoodBots as $bot) {
                if (str_contains($ua, $bot)) { $isGoodBot = true; break; }
            }

            if (!$isGoodBot) {
                if ($ua === '' || $ua === 'unknown') {
                    $entryFlags[] = 'empty user agent';
                } else {
                    foreach ($this->suspiciousUA as $s) {
                        if (str_contains($ua, $s)) { $entryFlags[] = 'suspicious user agent'; break; }
                    }
                }
            }

            if (!in_array($method, $this->allowedMethods)) {
                $entryFlags[] = "disallowed method ({$method})";
            }

            if ($entryFlags) {
                $ipFlaggedAny[$ip] = true;
                if ($flaggedCapped) continue;
                $reason = implode(', ', $entryFlags);
                $threat = $this->classifyThreat($reason);
                $flagged[] = [
                    'timestamp' => $e['timestamp'],
                    'ip'        => $ip,
                    'method'    => $method,
                    'path'      => $e['path'],
                    'status'    => $e['status'],
                    'ua'        => $e['ua'],
                    'reasons'   => $entryFlags,
                    'threat'    => $threat,
                    'severity'  => $this->alertSeverity($threat),
                ];
                if (count($flagged) >= 500) $flaggedCapped = true;
            }
        }

        // Finalize admin sessions
        foreach ($ipTotal as $ip => $_) {
            if (($ipAdminHits[$ip] ?? 0) >= 3
                && !empty($ipAdminBrowser[$ip])
                && count($ipAdminPaths[$ip] ?? []) >= 3) {
                $adminIps[$ip] = true;
            }
        }

        // req/hour alerts
        foreach ($ipHourly as $ip => $hours) {
            if (isset($adminIps[$ip])) continue;
            foreach ($hours as $hour => $count) {
                if ($count >= $t['requests_per_hour']) {
                    $reason = "{$count} req/hour";
                    $threat = $this->classifyThreat($reason);
                    $alerts[] = ['ip' => $ip, 'when' => $hour, 'count' => $count,
                                 'reason' => $reason, 'threat' => $threat, 'severity' => 'HIGH'];
                }
            }
        }

        // req/day alerts
        foreach ($ipDailyCounts as $ip => $days) {
            if (isset($adminIps[$ip])) continue;
            foreach ($days as $day => $count) {
                if ($count >= $t['requests_per_day']) {
                    $reason = "{$count} req/day";
                    $threat = $this->classifyThreat($reason);
                    $alerts[] = ['ip' => $ip, 'when' => $day, 'count' => $count,
                                 'reason' => $reason, 'threat' => $threat, 'severity' => 'HIGH'];
                }
            }
        }

        // Persistent IP alerts — only for IPs that also sent flagged requests.
        // Returning visitors and search engines are normal and are not alerted.
        $persistDays = $t['persistent_ip_days'];
        foreach ($ipDaily as $ip => $days) {
            if (isset($adminIps[$ip]) || !isset($ipFlaggedAny[$ip])) continue;
            if (count($days) >= $persistDays) {
                $dayList = array_keys($days);
                sort($dayList);
                $reason = "flagged requests while active across " . count($days) . " days ({$dayList[0]} → {$dayList[count($dayList)-1]})";
                $alerts[] = ['ip' => $ip, 'when' => "{$dayList[0]} → {$dayList[count($dayList)-1]}",
                             'count' => $ipTotal[$ip], 'reason' => $reason,
                             'threat' => 'Persistent threat', 'severity' => 'MEDIUM'];
            }
        }

        // Login brute force
        foreach ($ipLoginHour as $ip => $hours) {
            foreach ($hours as $hour => $count) {
                if ($count >= $t['login_posts_per_hour']) {
                    $reason = "{$count} login POSTs in one hour";
                    $ok     = $ipLoginOkHour[$ip][$hour] ?? 0;
                    if ($ok > 0) $reason .= ", then {$ok} redirect(s) — possible successful login, check this account";
                    $threat = $this->classifyThreat($reason);
                    $alerts[] = ['ip' => $ip, 'when' => $hour, 'count' => $count,
                                 'reason' => $reason, 'threat' => $threat, 'severity' => 'HIGH'];
                }
            }
        }

        // XML-RPC abuse
        foreach ($ipXmlrpc as $ip => $count) {
            if ($count >= $t['xmlrpc_posts_per_session']) {
                $reason = "{$count} POST requests to xmlrpc.php";
                $alerts[] = ['ip' => $ip, 'when' => 'session', 'count' => $count,
                             'reason' => $reason, 'threat' => 'XML-RPC abuse', 'severity' => 'HIGH'];
            }
        }

        // User enumeration
        foreach ($ipUserEnum as $ip => $times) {
            $xmlrpcCount = $ipXmlrpc[$ip] ?? 0;
            $severity = $xmlrpcCount >= $t['xmlrpc_posts_per_session'] ? 'HIGH' : 'MEDIUM';
            $reason   = "probed user enumeration endpoint (" . count($times) . "x)";
            if ($severity === 'HIGH') $reason .= ' followed by XML-RPC attack';
            $alerts[] = ['ip' => $ip, 'when' => $times[0], 'count' => count($times),
                         'reason' => $reason, 'threat' => 'User enumeration', 'severity' => $severity];
        }

        // Distributed scan
        $minIps = $t['distributed_scan_min_ips'];
        $minAvg = $t['distributed_scan_min_avg'];
        foreach ($minuteIps as $minute => $ips) {
            if (count($ips) < $minIps) continue;
            $counts  = array_values($minuteCounts[$minute]);
            $avg     = array_sum($counts) / count($counts);
            if ($avg < $minAvg) continue;
            $uniform = true;
            foreach ($counts as $c) {
                if (abs($c - $avg) / $avg >= 0.2) { $uniform = false; break; }
            }
            if ($uniform) {
                $ipList = array_keys($ips);
                $reason = count($ips) . " different IPs sent uniform request counts in 1-minute window";
                $alerts[] = ['ip' => count($ips) . " IPs (e.g. {$ipList[0]}...)",
                             'when' => $minute, 'count' => count($ips),
                             'reason' => $reason, 'threat' => 'Distributed scan', 'severity' => 'MEDIUM'];
            }
        }

        // Sort IPs by total
        arsort($ipTotal);

        $sortedDays = array_keys($allDays);
        sort($sortedDays);

        return [
            'alerts'            => $alerts,
            'flagged'           => $flagged,
            'flagged_capped'    => $flaggedCapped,
            'ip_total'          => $ipTotal,
            'ip_daily'          => $ipDaily,
            'ip_daily_counts'   => $ipDailyCounts,
            'hosting_ips'       => array_keys($hostingIps),
            'admin_ips'         => array_keys($adminIps),
            'flagged_ips'       => array_keys($ipFlaggedAny),
            'custom_counts'     => $customCounts,
            'cf_min'            => $cfMin,
            'cf_max'            => $cfMax,
            'total_count'       => $totalCount,
            'all_dates'         => $sortedDays,
        ];
    }
}

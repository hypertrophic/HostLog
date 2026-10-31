import importlib.util
import concurrent.futures
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.parse
import urllib.request
import http.cookiejar
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('analyzer', ROOT / 'local-analyzer/analyzer.py')
a = importlib.util.module_from_spec(spec)
import sys
sys.modules[spec.name] = a
spec.loader.exec_module(a)


def line(day='2026-01-01', ua='Mozilla', ref='-', path='/', ip='198.51.100.1'):
    return f'[{day} 12:00:00] | {ip} | GET {path} | Ref:{ref} | UA:{ua}'

class AnalysisTests(unittest.TestCase):
    def test_parser_accepts_empty_ua_and_ref_with_spaces(self):
        entry = a.parse_line(line(ua='', ref='https://example.com/a b'))
        self.assertIsNotNone(entry)
        self.assertEqual(entry['ua'], '')
        self.assertEqual(entry['referer'], 'https://example.com/a b')

    def test_day_threshold_counts_each_day_not_whole_period(self):
        entries = [a.parse_line(line(day=d)) for d in ('2026-01-01','2026-01-01','2026-01-02','2026-01-02')]
        result = a.analyze(entries, 'example.com', {'requests_per_hour':99, 'requests_per_day':3, 'persistent_ip_days':99})
        self.assertFalse([x for x in result.alerts if 'req/day' in x['reason']])
        entries.append(a.parse_line(line(day='2026-01-02')))
        result = a.analyze(entries, 'example.com', {'requests_per_hour':99, 'requests_per_day':3, 'persistent_ip_days':99})
        daily = [x for x in result.alerts if 'req/day' in x['reason']]
        self.assertEqual([(x['when'], x['count']) for x in daily], [('2026-01-02', 3)])

    def test_referer_classification(self):
        self.assertEqual(a.classify_threat('suspicious login referer'), 'Cross-site login attempt')

    @unittest.skipUnless(shutil.which('php'), 'PHP unavailable')
    def test_php_analyzer_parity(self):
        script = r'''require $argv[1] . '/PRIVATE/hostlog-config/config.php';
require $argv[1] . '/PRIVATE/hostlog-config/analyzer.php';
$c = ['thresholds'=>$thresholds, 'whitelist'=>$whitelist, 'login_paths'=>$login_paths, 'wordpress_internal_paths'=>$wordpress_internal_paths, 'sensitive_paths'=>$sensitive_paths, 'shell_probe_paths'=>$shell_probe_paths, 'exposure_paths'=>$exposure_paths, 'xmlrpc_paths'=>$xmlrpc_paths, 'user_enum_paths'=>$user_enum_paths, 'allowed_methods'=>$allowed_methods, 'suspicious_user_agents'=>$suspicious_user_agents, 'known_good_bots'=>$known_good_bots, 'hosting_ipv6_prefixes'=>$hosting_ipv6_prefixes];
$a = new HostLogAnalyzer($c); $lines = json_decode(stream_get_contents(STDIN), true);
$gen = (function() use($a, $lines) {foreach ($lines as $line) { $e=$a->parseLine($line); if ($e) yield $e; }})();
echo json_encode(['parsed'=>$a->parseLine('[2026-01-01 12:00:00] | 198.51.100.1 | GET / | Ref:some ref | UA:'), 'result'=>$a->analyze($gen, 'example.com', ['requests_per_hour'=>99, 'requests_per_day'=>3, 'persistent_ip_days'=>99]), 'threat'=>$a->classifyThreat('suspicious login referer')]);'''
        lines = [line(day=d) for d in ('2026-01-01','2026-01-01','2026-01-02','2026-01-02','2026-01-02')]
        result = subprocess.run(['php','-r',script,str(ROOT)], input=json.dumps(lines), text=True, capture_output=True, check=True)
        data = json.loads(result.stdout)
        self.assertEqual(data['parsed']['ua'], '')
        self.assertEqual(data['parsed']['referer'], 'some ref')
        self.assertEqual(data['threat'], 'Cross-site login attempt')
        daily = [x for x in data['result']['alerts'] if 'req/day' in x['reason']]
        self.assertEqual([(x['when'],x['count']) for x in daily], [('2026-01-02',3)])

@unittest.skipUnless(shutil.which('php'), 'PHP unavailable')
class LoggerTests(unittest.TestCase):
    def test_untrusted_headers_ignored_trusted_accepted_and_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            shutil.copy(ROOT/'PRIVATE/hostinger-logger/logger.php', base/'logger.php')
            (base/'config.php').write_text("<?php define('LOG_BASE_PATH', __DIR__.'/logs'); define('LOG_MAX_SIZE', 1); define('CUSTOM_FIELD_PATTERN', null); $host_map=['example.com'=>'Main']; $ignore_ips=[]; $custom_field=null; $trusted_proxies=['192.0.2.0/24'];")
            php = r'''$_SERVER=['REMOTE_ADDR'=>$argv[2], 'HTTP_CF_CONNECTING_IP'=>'203.0.113.5','HTTP_HOST'=>'example.com','REQUEST_METHOD'=>'GET','REQUEST_URI'=>'/','HTTP_USER_AGENT'=>"ok | evil",'HTTP_REFERER'=>'-']; include $argv[1];'''
            for peer in ['198.51.100.3', '192.0.2.12', '192.0.2.12']:
                subprocess.run(['php','-r',php,str(base/'logger.php'),peer], check=True)
            logs=list((base/'logs/Main').glob('access-*.log'))
            self.assertEqual(len(logs),3)
            entries=[a.parse_line(p.read_text()) for p in logs]
            self.assertTrue(all(entries))
            self.assertCountEqual([e['ip'] for e in entries],['198.51.100.3','203.0.113.5','203.0.113.5'])
            self.assertTrue(all('|' not in e['ua'] for e in entries))



    def test_concurrent_rotation_preserves_all_entries(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            shutil.copy(ROOT/'PRIVATE/hostinger-logger/logger.php', base/'logger.php')
            (base/'config.php').write_text("<?php define('LOG_BASE_PATH', __DIR__.'/logs'); define('LOG_MAX_SIZE', 1); define('CUSTOM_FIELD_PATTERN', null); $host_map=['example.com'=>'Main']; $ignore_ips=[]; $custom_field=null; $trusted_proxies=[];")
            php = "$_SERVER=['REMOTE_ADDR'=>'198.51.100.3','HTTP_HOST'=>'example.com','REQUEST_METHOD'=>'GET','REQUEST_URI'=>'/','HTTP_USER_AGENT'=>'test']; include $argv[1];"
            def request(_):
                subprocess.run(['php','-r',php,str(base/'logger.php')], check=True, capture_output=True)
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                list(pool.map(request, range(40)))
            files = list((base/'logs/Main').glob('access-*.log'))
            self.assertEqual(len(files), 40)
            self.assertEqual(sum(len(f.read_text().splitlines()) for f in files), 40)


@unittest.skipUnless(shutil.which('php'), 'PHP unavailable')
class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        cls.web = cls.base/'dashboard'
        shutil.copytree(ROOT/'PUBLIC/dashboard', cls.web)
        cls.private = cls.base/'private'
        shutil.copytree(ROOT/'PRIVATE/hostlog-config', cls.private)
        cls.logs = cls.base/'logs'/'Main'
        cls.logs.mkdir(parents=True)
        config = cls.private/'config.php'
        content = config.read_text()
        hashed = subprocess.check_output(['php','-r',"echo password_hash('testpassword', PASSWORD_BCRYPT);"], text=True)
        content = content.replace('$2y$12$REPLACE_THIS_WITH_YOUR_ACTUAL_HASH', hashed)
        content = content.replace('/home/your-username/logs', str(cls.base/'logs'))
        content = content.replace('/home/your-username/public_html/.htaccess', str(cls.base/'site.htaccess'))
        config.write_text(content)
        for filename in ['index.php','dashboard.php','actions.php']:
            p=cls.web/filename
            p.write_text(p.read_text().replace('/home/your-username/hostlog-config/', str(cls.private)+'/'))
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            cls.port=sock.getsockname()[1]
        cls.server=subprocess.Popen(['php','-S',f'127.0.0.1:{cls.port}','-t',str(cls.web)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        cls.url=f'http://127.0.0.1:{cls.port}/'
        for _ in range(100):
            try:
                with urllib.request.urlopen(cls.url,timeout=1): break
            except OSError: time.sleep(.05)
        else: raise RuntimeError('PHP server failed to start')

    @classmethod
    def tearDownClass(cls):
        cls.server.terminate(); cls.server.wait(timeout=5); cls.tmp.cleanup()

    def test_login_actions_csrf_whitelist_and_safe_deletion(self):
        import re
        browser=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        def post(path, data):
            return browser.open(self.url+path, urllib.parse.urlencode(data, doseq=True).encode()).read().decode()
        # Empty token must not pass even if a new session has no token.
        self.assertFalse(json.loads(post('actions.php', {'action':'get_whitelist'}))['ok'])
        html=post('index.php', {'password':'testpassword'})
        csrf=re.search(r'const CSRF = "([a-f0-9]+)"',html).group(1)
        self.assertIn('Older than 30 days',html)
        self.assertIn('id="blockedTableBody"', html)
        def action(name, **kw):
            return json.loads(post('actions.php', dict(action=name,csrf_token=csrf,**kw)))
        self.assertFalse(json.loads(post('actions.php', {'action':'get_whitelist','csrf_token':'wrong'}))['ok'])
        malicious="a'\"<script>"
        self.assertTrue(action('whitelist_add',type='paths',value=malicious)['ok'])
        self.assertIn(malicious,action('get_whitelist')['whitelist']['paths'])
        self.assertTrue(action('whitelist_remove',type='paths',value=malicious)['ok'])
        self.assertFalse(action('whitelist_remove',type='bad',value='x')['ok'])
        self.assertTrue(action('block_ip',ip='198.51.100.3')['ok'])
        self.assertTrue(action('unblock_ip',ip='198.51.100.3')['ok'])
        from datetime import date, timedelta
        old=(date.today()-timedelta(days=35)).isoformat()
        recent=(date.today()-timedelta(days=2)).isoformat()
        for day in [old,recent]: (self.logs/f'access-{day}.log').write_text(line(day=day)+'\n')
        self.assertTrue(action('delete_logs', **{'domains[]':['example.com'],'range':'30'})['ok'])
        self.assertFalse((self.logs/f'access-{old}.log').exists())
        self.assertTrue((self.logs/f'access-{recent}.log').exists())


if __name__ == '__main__': unittest.main()

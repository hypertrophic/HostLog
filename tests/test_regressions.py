import importlib.util
import concurrent.futures
import json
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



    def logged_ip(self, trusted, server):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            shutil.copy(ROOT/'PRIVATE/hostinger-logger/logger.php', base/'logger.php')
            (base/'config.php').write_text("<?php define('LOG_BASE_PATH', __DIR__.'/logs'); define('LOG_MAX_SIZE', 5000000); define('CUSTOM_FIELD_PATTERN', null); $host_map=['example.com'=>'Main']; $ignore_ips=[]; $custom_field=null; $trusted_proxies=" + json.dumps(trusted) + ";")
            php = r'''$_SERVER=array_merge(['HTTP_HOST'=>'example.com','REQUEST_METHOD'=>'GET','REQUEST_URI'=>'/','HTTP_USER_AGENT'=>'t'], json_decode($argv[2], true)); include $argv[1];'''
            subprocess.run(['php','-r',php,str(base/'logger.php'),json.dumps(server)], check=True, capture_output=True)
            return a.parse_line(next((base/'logs/Main').glob('access-*.log')).read_text())['ip']

    def test_hostinger_cdn_web_hosting_needs_no_trusted_proxies(self):
        # Hostinger web hosting already puts the visitor in REMOTE_ADDR; forged headers must be ignored.
        ip = self.logged_ip([], {'REMOTE_ADDR': '203.0.113.10', 'HTTP_CF_CONNECTING_IP': '6.6.6.6',
                                 'HTTP_X_FORWARDED_FOR': '6.6.6.6', 'HTTP_X_REAL_IP': '6.6.6.6'})
        self.assertEqual(ip, '203.0.113.10')

    def test_forged_left_xff_entries_are_ignored(self):
        # A trusted proxy appends the real client as the LAST entry; the first entry is client-controlled.
        ip = self.logged_ip(['192.0.2.0/24'], {'REMOTE_ADDR': '192.0.2.1', 'HTTP_X_FORWARDED_FOR': '6.6.6.6, 203.0.113.11'})
        self.assertEqual(ip, '203.0.113.11')

    def test_cloudflare_in_front_of_hostinger_cdn(self):
        # REMOTE_ADDR and X-Real-IP are Cloudflare; Hostinger CDN strips CF-Connecting-IP;
        # the visitor is the XFF entry just left of the Cloudflare address.
        ip = self.logged_ip(['192.0.2.0/24'], {'REMOTE_ADDR': '192.0.2.9', 'HTTP_X_REAL_IP': '192.0.2.9',
                                               'HTTP_X_FORWARDED_FOR': '6.6.6.6, 203.0.113.12, 192.0.2.9'})
        self.assertEqual(ip, '203.0.113.12')

    def test_blocked_response_is_not_cacheable(self):
        src = (ROOT/'PRIVATE/hostinger-logger/logger.php').read_text()
        self.assertIn("Cache-Control: private, no-store", src)


    def run_site(self, config_text, host='example.com'):
        """Runs a request through the logger exactly like auto_prepend_file does; returns (site output, log lines)."""
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            (home/'hostinger-logger').mkdir()
            shutil.copy(ROOT/'PRIVATE/hostinger-logger/logger.php', home/'hostinger-logger'/'logger.php')
            (home/'hostinger-logger'/'config.php').write_text(config_text)
            site = home/'index.php'
            site.write_text('<?php echo "SITE OK";')
            php = ['php', '-d', f"auto_prepend_file={home/'hostinger-logger'/'logger.php'}", '-r',
                   f"$_SERVER=['REMOTE_ADDR'=>'203.0.113.20','HTTP_HOST'=>'{host}','REQUEST_METHOD'=>'GET','REQUEST_URI'=>'/','HTTP_USER_AGENT'=>'t']; include '{home/'hostinger-logger'/'logger.php'}'; include '{site}';"]
            out = subprocess.run(php, capture_output=True, text=True).stdout
            logs = [l for f in (home/'logs').rglob('access-*.log') for l in f.read_text().splitlines()] if (home/'logs').exists() else []
            return out, logs

    def test_shipped_config_works_unchanged_and_handles_www(self):
        shipped = (ROOT/'PRIVATE/hostinger-logger/config.php').read_text()
        out, logs = self.run_site(shipped, host='www.example.com')
        self.assertIn('SITE OK', out)
        self.assertEqual(len(logs), 1, 'logs go to ../logs by default and www. matches the bare domain')

    def test_typo_in_config_never_breaks_the_site(self):
        broken = (ROOT/'PRIVATE/hostinger-logger/config.php').read_text().replace("'example.com' => 'example.com',", "'example.com' => 'example.com'\n    'oops'")
        out, logs = self.run_site(broken)
        self.assertIn('SITE OK', out)
        self.assertEqual(logs, [])

    def test_missing_or_empty_config_never_breaks_the_site(self):
        out, _ = self.run_site('<?php // nothing here')
        self.assertIn('SITE OK', out)


    def test_ipv6_block_applies_to_whole_64(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            shutil.copy(ROOT/'PRIVATE/hostinger-logger/logger.php', base/'logger.php')
            (base/'config.php').write_text("<?php define('LOG_BASE_PATH', __DIR__.'/logs'); $host_map=['example.com'=>'Main']; $ignore_ips=[]; $custom_field=null; $trusted_proxies=[];")
            (base/'logs').mkdir()
            (base/'logs'/'blocklist.json').write_text(json.dumps({'2001:db8:1:2::/64': {'until': 0}}))
            php = r'''$_SERVER=['REMOTE_ADDR'=>$argv[2],'HTTP_HOST'=>'example.com','REQUEST_METHOD'=>'GET','REQUEST_URI'=>'/','HTTP_USER_AGENT'=>'t']; include $argv[1]; echo "SITE RAN";'''
            run = lambda ip: subprocess.run(['php','-r',php,str(base/'logger.php'),ip], capture_output=True, text=True, check=True).stdout
            self.assertEqual(run('2001:db8:1:2:ffff::9').strip(), 'Forbidden')
            self.assertIn('SITE RAN', run('2001:db8:1:3::9'))

    def test_blocklist_uses_real_ip_behind_proxy_and_expires(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            shutil.copy(ROOT/'PRIVATE/hostinger-logger/logger.php', base/'logger.php')
            (base/'config.php').write_text("<?php define('LOG_BASE_PATH', __DIR__.'/logs'); define('LOG_MAX_SIZE', 5000000); define('CUSTOM_FIELD_PATTERN', null); define('BLOCKLIST_FILE', __DIR__.'/blocklist.json'); $host_map=['example.com'=>'Main']; $ignore_ips=[]; $custom_field=null; $trusted_proxies=['192.0.2.0/24'];")
            (base/'blocklist.json').write_text(json.dumps({'203.0.113.5': {'until': 0}, '203.0.113.6': {'until': int(time.time()) - 10}}))
            php = r'''$_SERVER=['REMOTE_ADDR'=>'192.0.2.1','HTTP_CF_CONNECTING_IP'=>$argv[2],'HTTP_HOST'=>'example.com','REQUEST_METHOD'=>'GET','REQUEST_URI'=>'/','HTTP_USER_AGENT'=>'t']; include $argv[1]; echo "SITE RAN"; var_dump(isset($ip) || isset($host_map));'''
            blocked = subprocess.run(['php','-r',php,str(base/'logger.php'),'203.0.113.5'], capture_output=True, text=True, check=True).stdout
            self.assertEqual(blocked.strip(), 'Forbidden')
            expired = subprocess.run(['php','-r',php,str(base/'logger.php'),'203.0.113.6'], capture_output=True, text=True, check=True).stdout
            self.assertIn('SITE RAN', expired)
            self.assertIn('bool(false)', expired, 'logger variables must not leak into the site')
            lines = next((base/'logs/Main').glob('access-*.log')).read_text().splitlines()
            entries = {e['ip']: e for e in map(a.parse_line, lines)}
            self.assertEqual(entries['203.0.113.5']['status'], 403)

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
        cls.private = cls.base/'hostlog-config'   # found automatically by bootstrap.php
        shutil.copytree(ROOT/'PRIVATE/hostlog-config', cls.private)
        cls.logs = cls.base/'logs'/'Main'
        cls.logs.mkdir(parents=True)
        config = cls.private/'config.php'
        content = config.read_text()
        hashed = subprocess.check_output(['php','-r',"echo password_hash('testpassword', PASSWORD_BCRYPT);"], text=True)
        content = content.replace('$2y$12$REPLACE_THIS_WITH_YOUR_ACTUAL_HASH', hashed)
        content = content.replace("dirname(__DIR__) . '/logs'", repr(str(cls.base/'logs')))
        content = content.replace("$host_map = [];", "$host_map = ['example.com' => 'Main'];")
        content = content.replace("define('HTACCESS_PATH',      '');", f"define('HTACCESS_PATH',      '{cls.base/'site.htaccess'}');")
        content = content.replace("$trusted_proxies = [];", "$trusted_proxies = ['127.0.0.1'];")
        config.write_text(content)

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

    def client(self, ip='198.51.100.20'):
        browser=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        browser.addheaders=[('X-Forwarded-For', ip)]
        def post(path, data):
            return browser.open(self.url+path, urllib.parse.urlencode(data, doseq=True).encode()).read().decode()
        return browser, post

    def login(self, ip='198.51.100.20'):
        import re
        browser, post = self.client(ip)
        html = post('index.php', {'password':'testpassword'})
        csrf = re.search(r'name="csrf-token" content="([a-f0-9]+)"', html).group(1)
        def action(name, **kw):
            return json.loads(post('actions.php', dict(action=name, csrf_token=csrf, **kw)))
        return browser, post, html, csrf, action

    def test_login_actions_csrf_whitelist_and_safe_deletion(self):
        import re
        browser, post = self.client()
        # Empty token must not pass even if a new session has no token.
        self.assertFalse(json.loads(post('actions.php', {'action':'get_whitelist'}))['ok'])
        html=post('index.php', {'password':'testpassword'})
        csrf=re.search(r'name="csrf-token" content="([a-f0-9]+)"',html).group(1)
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
        # Runtime whitelist is stored outside the web root
        self.assertFalse((self.web/'whitelist.json').exists())
        self.assertTrue((self.private/'whitelist.json').exists())
        from datetime import date, timedelta
        old=(date.today()-timedelta(days=35)).isoformat()
        recent=(date.today()-timedelta(days=2)).isoformat()
        for day in [old,recent]: (self.logs/f'access-{day}.log').write_text(line(day=day)+'\n')
        self.assertTrue(action('delete_logs', **{'domains[]':['example.com'],'range':'30'})['ok'])
        self.assertFalse((self.logs/f'access-{old}.log').exists())
        self.assertTrue((self.logs/f'access-{recent}.log').exists())



    def test_auto_discovers_sites_and_setup_check_lists_problems(self):
        _, _, html, _, _ = self.login('198.51.100.25')
        self.assertIn('Setup check', html)
        self.assertIn('Logger is not running on this website', html)
        self.assertIn('php_value auto_prepend_file', html)

    def test_two_factor_wizard_tests_code_before_showing_line(self):
        _, _, _, _, action = self.login('198.51.100.26')
        res = action('totp_new')
        self.assertTrue(res['ok']); self.assertRegex(res['secret'], r'^[A-Z2-7]{32}$')
        code = subprocess.run(['php', '-r', f"define('LOG_BASE_PATH','/tmp'); require '{ROOT}/PRIVATE/hostlog-config/lib.php'; echo hostlog_totp_code('{res['secret']}', intdiv(time(), 30));"], capture_output=True, text=True, check=True).stdout
        self.assertTrue(action('totp_test', secret=res['secret'], code=code)['ok'])


    def test_ipv6_rotation_inside_a_64_cannot_dodge_lockout(self):
        for i in range(5):
            _, attacker = self.client(f'2001:db8:aa:bb::{i + 1}')
            attacker('index.php', {'password': 'wrong'})
        _, other = self.client('2001:db8:aa:bb::99')
        self.assertIn('Too many failed attempts', other('index.php', {'password': 'testpassword'}))
        _, _, html, _, _ = self.login('2001:db8:cc:dd::1')   # a different network is unaffected
        self.assertIn('Overview', html)

    def test_ipv6_block_covers_the_64_and_refuses_own_network(self):
        _, _, _, _, action = self.login('2001:db8:ee:ff::1')
        self.assertFalse(action('block_ip', ip='2001:db8:ee:ff::abcd', duration='3600')['ok'])
        res = action('block_ip', ip='2001:db8:1:2::5', duration='3600')
        self.assertTrue(res['ok']); self.assertEqual(res['key'], '2001:db8:1:2::/64')
        self.assertTrue(action('unblock_ip', ip='2001:db8:1:2::/64')['ok'])

    def test_lockout_is_per_ip_so_attacker_cannot_lock_out_owner(self):
        _, attacker = self.client('203.0.113.66')
        for _ in range(5):
            attacker('index.php', {'password': 'wrong'})
        self.assertIn('Too many failed attempts', attacker('index.php', {'password': 'testpassword'}))
        _, _, html, _, _ = self.login('198.51.100.77')
        self.assertIn('Overview', html)

    def test_session_cookie_flags_and_security_headers(self):
        browser, post = self.client('198.51.100.21')
        resp = browser.open(self.url + 'index.php')
        headers = resp.headers
        cookie = headers.get('Set-Cookie', '')
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Strict', cookie)
        self.assertIn("script-src 'self'", headers.get('Content-Security-Policy', ''))
        self.assertEqual(headers.get('X-Frame-Options'), 'DENY')
        html = resp.read().decode()
        self.assertNotIn('fonts.googleapis.com', html)
        self.assertNotIn('onclick=', html)

    def test_dashboard_has_no_inline_handlers_or_third_party_requests(self):
        _, _, html, _, _ = self.login('198.51.100.22')
        self.assertNotIn('onclick=', html)
        self.assertNotIn('onchange=', html)
        self.assertNotIn('googleapis', html)
        self.assertNotIn('<script>', html)

    def test_logout_requires_post_with_token(self):
        browser, post, html, csrf, action = self.login('198.51.100.23')
        browser.open(self.url + 'dashboard.php?logout=1').read()
        self.assertTrue(action('get_blocked')['ok'], 'GET logout link must not end the session')
        post('dashboard.php', {'action': 'logout', 'csrf_token': csrf})
        self.assertFalse(action('get_blocked')['ok'])

    def test_blocks_go_to_blocklist_with_expiry_and_legacy_rules_are_cleaned(self):
        _, _, _, _, action = self.login('198.51.100.24')
        htaccess = self.base/'site.htaccess'
        htaccess.write_text('RewriteEngine On\nOrder deny,allow\n\n# HostLog block\nDeny from 192.0.2.44\n')
        self.assertIn('192.0.2.44', action('get_blocked')['legacy'])
        self.assertFalse(action('block_ip', ip='198.51.100.24')['ok'], 'must refuse to block your own IP')
        self.assertFalse(action('block_ip', ip='192.0.2.45', duration='123')['ok'])
        self.assertTrue(action('block_ip', ip='192.0.2.45', duration='3600')['ok'])
        data = json.loads((self.base/'logs'/'blocklist.json').read_text())
        self.assertGreater(data['192.0.2.45']['until'], time.time())
        self.assertNotIn('192.0.2.45', htaccess.read_text(), 'new blocks must not be written to .htaccess')
        self.assertTrue(action('unblock_ip', ip='192.0.2.44')['ok'])
        self.assertNotIn('Deny from 192.0.2.44', htaccess.read_text())
        self.assertIn('RewriteEngine On', htaccess.read_text())
        self.assertTrue(action('unblock_all')['ok'])
        self.assertEqual(action('get_blocked')['ips'], [])


@unittest.skipUnless(shutil.which('php'), 'PHP unavailable')
class FirstRunTests(unittest.TestCase):
    """A brand-new install: shipped configs, nothing edited yet."""
    def test_unconfigured_dashboard_offers_password_setup_and_never_logs_in(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            shutil.copytree(ROOT/'PRIVATE/hostlog-config', home/'hostlog-config')
            web = home/'domains'/'example.com'/'public_html'/'dashboard'
            shutil.copytree(ROOT/'PUBLIC/dashboard', web)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
            server = subprocess.Popen(['php', '-S', f'127.0.0.1:{port}', '-t', str(web)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                url = f'http://127.0.0.1:{port}/'
                for _ in range(100):
                    try:
                        page = urllib.request.urlopen(url, timeout=1).read().decode(); break
                    except OSError: time.sleep(.05)
                self.assertIn('First-time setup', page, 'config folder found automatically from domains/<site>/public_html')
                data = urllib.parse.urlencode({'new_password': 'correct horse battery', 'confirm_password': 'correct horse battery'}).encode()
                page = urllib.request.urlopen(url, data).read().decode()
                self.assertIn("define(&#039;DASHBOARD_PASSWORD_HASH&#039;, &#039;$2y$", page)
                self.assertNotIn('Overview', page)
                short = urllib.request.urlopen(url, urllib.parse.urlencode({'new_password': 'short', 'confirm_password': 'short'}).encode()).read().decode()
                self.assertIn('at least 12 characters', short)
                # Even "logging in" with the placeholder must fail
                page = urllib.request.urlopen(url, urllib.parse.urlencode({'password': ''}).encode()).read().decode()
                self.assertNotIn('Overview', page)
            finally:
                server.terminate(); server.wait(timeout=5)

    def test_dashboard_config_typo_shows_friendly_message(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            shutil.copytree(ROOT/'PRIVATE/hostlog-config', home/'hostlog-config')
            cfg = home/'hostlog-config'/'config.php'
            cfg.write_text(cfg.read_text().replace("define('SESSION_TIMEOUT',    30 * 60);", "define('SESSION_TIMEOUT',    30 * 60)"))
            shutil.copytree(ROOT/'PUBLIC/dashboard', home/'public_html'/'dashboard')
            out = subprocess.run(['php', '-r', f"$_SERVER['SCRIPT_FILENAME']='index.php'; chdir('{home/'public_html'/'dashboard'}'); include 'index.php';"], capture_output=True, text=True).stdout
            self.assertIn('config.php has a typo', out)
            self.assertIn('line', out)


@unittest.skipUnless(shutil.which('php'), 'PHP unavailable')
class TotpTests(unittest.TestCase):
    def php(self, code):
        boot = f"define('TOTP_SECRET', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'); define('TOTP_STATE_FILE', '{self.state}'); require '{ROOT}/PRIVATE/hostlog-config/lib.php';"
        return subprocess.run(['php', '-r', boot + code], capture_output=True, text=True, check=True).stdout

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name)/'state.json'

    def tearDown(self):
        self.tmp.cleanup()

    def test_rfc6238_vector(self):
        # RFC 6238 SHA-1 vector: T=59s -> 94287082 (last 6 digits)
        self.assertEqual(self.php("echo hostlog_totp_code(TOTP_SECRET, 1);"), '287082')

    def test_code_cannot_be_reused(self):
        out = self.php("$c = hostlog_totp_code(TOTP_SECRET, intdiv(time(), 30)); var_export([hostlog_totp_verify($c), hostlog_totp_verify($c), hostlog_totp_verify('12345')]);")
        self.assertEqual(out.replace('\n', '').replace(' ', ''), 'array(0=>true,1=>false,2=>false,)')


def full(day='2026-01-01', time_='12:00:00', ip='198.51.100.1', method='GET', path='/', status=None, ua='Mozilla/5.0', ref='-'):
    st = f' | Status:{status}' if status is not None else ''
    return f'[{day} {time_}] | {ip} | {method} {path}{st} | Ref:{ref} | UA:{ua}'


class DetectionTests(unittest.TestCase):
    EVASIONS = {
        '/shell.php': 'Shell / backdoor probe',
        '/%73hell.php': 'Shell / backdoor probe',
        '/%2573hell.php': 'Shell / backdoor probe',
        '//shell.php': 'Shell / backdoor probe',
        '/wp-content/uploads/shell.php': 'Shell / backdoor probe',
        '/x/../wp-content/./uploads/cmd.php': 'Shell / backdoor probe',
        '/blog/xmlrpc.php': 'Reconnaissance / scan',
        '/app/.env': 'Reconnaissance / scan',
        '/%2eenv': 'Reconnaissance / scan',
        '/site/backup.sql': 'Sensitive file exposure',
    }

    def flagged_paths(self, lines):
        res = a.analyze([a.parse_line(l) for l in lines], 'example.com')
        return {f['entry']['path']: f['threat'] for f in res.flagged_entries}, res

    def test_normalization(self):
        self.assertEqual(a.normalize_path('//A/./b/../%2e%2e/%57P-login.php?Author=1'), ('/wp-login.php', 'author=1'))

    def test_evasion_paths_are_flagged(self):
        flagged, _ = self.flagged_paths([full(path=p, ip=f'198.51.100.{i+2}') for i, p in enumerate(self.EVASIONS)])
        self.assertEqual(flagged, self.EVASIONS)

    def test_boundary_matching_avoids_false_matches(self):
        flagged, _ = self.flagged_paths([full(path='/configurator'), full(path='/backups-guide', ip='198.51.100.3'), full(path='/shop/config.php', ip='198.51.100.4')])
        self.assertEqual(flagged, {'/shop/config.php': 'Reconnaissance / scan'})

    def test_subfolder_brute_force_and_successful_login(self):
        lines = [full(time_=f'11:00:{i:02d}', method='POST', path='/blog/wp-login.php', status=200, ip='203.0.113.9') for i in range(12)]
        lines.append(full(time_='11:00:59', method='POST', path='/blog/wp-login.php', status=302, ip='203.0.113.9'))
        _, res = self.flagged_paths(lines)
        brute = [x for x in res.alerts if x['threat'] == 'Brute force']
        self.assertEqual(len(brute), 1)
        self.assertIn('possible successful login', brute[0]['reason'])

    def test_user_enumeration_via_query_and_rest_route(self):
        _, res = self.flagged_paths([full(path='/blog/?author=1'), full(path='/?rest_route=/wp/v2/users', ip='198.51.100.9')])
        self.assertEqual(sorted(x['ip'] for x in res.alerts if x['threat'] == 'User enumeration'), ['198.51.100.1', '198.51.100.9'])

    def test_returning_visitors_and_bots_are_not_persistent_threats(self):
        lines = []
        for d in ('2026-01-01', '2026-01-02', '2026-01-03'):
            lines.append(full(day=d, ip='66.249.66.1', ua='Mozilla/5.0 (compatible; Googlebot/2.1)'))
            lines.append(full(day=d, ip='41.1.1.1'))
            lines.append(full(day=d, ip='203.0.113.50', path='/.env'))
        _, res = self.flagged_paths(lines)
        self.assertEqual([x['ip'] for x in res.alerts if x['threat'] == 'Persistent threat'], ['203.0.113.50'])


    def test_hosting_network_ips_are_still_checked_for_attacks(self):
        # 2a02:4780::/32 is Hostinger's range: kept out of volume stats, but probes are still flagged.
        lines = [full(ip='2a02:4780:1::5', path='/wp-content/uploads/shell.php')]
        lines += [full(time_=f'10:00:{i:02d}', ip='2a02:4780:1::6', path='/wp-cron.php') for i in range(50)]
        flagged, res = self.flagged_paths(lines)
        self.assertEqual(flagged, {'/wp-content/uploads/shell.php': 'Shell / backdoor probe'})
        self.assertNotIn('2a02:4780:1::6', res.ip_total)

    def test_status_field_is_optional(self):
        self.assertIsNone(a.parse_line(full())['status'])
        self.assertEqual(a.parse_line(full(status=404))['status'], 404)
        self.assertIsNone(a.parse_line(full(status='-'))['status'])

    @unittest.skipUnless(shutil.which('php'), 'PHP unavailable')
    def test_php_and_python_agree(self):
        lines = [full(path=p, ip=f'198.51.100.{i+2}') for i, p in enumerate(self.EVASIONS)]
        lines += [full(path='/configurator', ip='198.51.100.40'), full(path='/blog/?author=1', ip='198.51.100.41')]
        lines += [full(time_=f'11:00:{i:02d}', method='POST', path='/blog/wp-login.php', status=302 if i == 11 else 200, ip='203.0.113.9') for i in range(12)]
        for d in ('2026-01-01', '2026-01-02', '2026-01-03'):
            lines += [full(day=d, ip='41.1.1.1'), full(day=d, ip='203.0.113.50', path='/.env')]
        script = r'''require $argv[1] . '/PRIVATE/hostlog-config/config.php';
require $argv[1] . '/PRIVATE/hostlog-config/lib.php';
require $argv[1] . '/PRIVATE/hostlog-config/analyzer.php';
$c = hostlog_analyzer_config(); $c['whitelist'] = $whitelist;
$a = new HostLogAnalyzer($c); $lines = json_decode(stream_get_contents(STDIN), true);
$gen = (function() use($a, $lines) {foreach ($lines as $line) { $e=$a->parseLine($line); if ($e) yield $e; }})();
echo json_encode($a->analyze($gen, 'example.com'));'''
        out = json.loads(subprocess.run(['php', '-r', script, str(ROOT)], input=json.dumps(lines), text=True, capture_output=True, check=True).stdout)
        py = a.analyze([a.parse_line(l) for l in lines], 'example.com')
        self.assertEqual({f['path']: f['threat'] for f in out['flagged']}, {f['entry']['path']: f['threat'] for f in py.flagged_entries})
        key = lambda x: (x['ip'], x['threat'], x['severity'], x['reason'])
        self.assertEqual(sorted(map(key, out['alerts'])), sorted(map(key, py.alerts)))


if __name__ == '__main__': unittest.main()

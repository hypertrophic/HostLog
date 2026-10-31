/*
 * Destructive integration test: use a disposable WordPress install only.
 * Needs Playwright + Chromium and an already activated HostLog plugin.
 * Run with HOSTLOG_WP_TEST_URL, HOSTLOG_WP_ADMIN, HOSTLOG_WP_PASSWORD,
 * HOSTLOG_WP_CLI (e.g. 'php /path/wp-cli.phar'), and HOSTLOG_WP_PATH.
 */
const { chromium, request } = require('playwright');
const { execFileSync } = require('child_process');
const assert = require('assert').strict;
const base=process.env.HOSTLOG_WP_TEST_URL, user=process.env.HOSTLOG_WP_ADMIN, password=process.env.HOSTLOG_WP_PASSWORD, wpPath=process.env.HOSTLOG_WP_PATH, wpCli=process.env.HOSTLOG_WP_CLI;
if (!base || !user || !password || !wpPath || !wpCli || process.env.HOSTLOG_WP_DESTRUCTIVE_TEST !== '1') {
    throw new Error('Point test to a disposable WordPress install and set HOSTLOG_WP_DESTRUCTIVE_TEST=1. This test changes settings and deletes samples.');
}
function wp(...args) { return execFileSync('php',[wpCli,...args,`--path=${wpPath}`],{encoding:'utf8'}).trim(); }
(async()=>{
 const browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_PATH || '/usr/bin/chromium',args:['--no-sandbox']});
 const context=await browser.newContext(); const page=await context.newPage(); const errors=[];
 page.on('pageerror',e=>{ if (!e.message.includes('ViewTransition opt-in disabled')) errors.push(e.message); });
 try {
  wp('eval','update_option(HostLog::OPTION, HostLog::defaults(), false); global $wpdb; $wpdb->query("DELETE FROM ".HostLog::table());');
  wp('cache','flush');
  await page.goto(base+'/wp-login.php'); await page.fill('#user_login',user); await page.fill('#user_pass',password); await Promise.all([page.waitForURL('**/wp-admin/**'),page.click('#wp-submit')]);
  await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=settings');
  assert((await page.locator('h1').innerText()).includes('HostLog'));
  assert.equal(await page.locator('[name=logging]').isChecked(),false);
  await page.check('[name=logging]'); await page.fill('#sample','1'); await page.fill('#max_rows','100'); await page.fill('#retention','7');
  await page.selectOption('#mode','off'); await page.fill('#limit','2');
  await Promise.all([page.waitForURL('**/admin.php?page=hostlog**'),page.click('#submit')]);
  assert((await page.locator('.notice-success').innerText()).includes('Settings saved'));
  const anon=await request.newContext();
  let res=await anon.get(base+'/?secret=DO_NOT_LOG'); assert.equal(res.status(),200);
  await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=traffic');
  let rows=await page.locator('table.widefat tbody').innerText(); assert(rows.includes('127.0.0.1')); assert(!rows.includes('DO_NOT_LOG'));
  res=await anon.post(base+'/wp-login.php',{form:{log:'unknown-user',pwd:'not-a-password', 'wp-submit':'Log In'}}); assert.equal(res.status(),200);
  await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=threats');
  assert((await page.locator('table.widefat tbody').innerText()).includes('login_failed'));
  await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=traffic');
  const downloadPromise=page.waitForEvent('download'); await page.click('a:has-text("Export CSV")'); const download=await downloadPromise;
  const csv=await require('fs').promises.readFile(await download.path(),'utf8'); assert(csv.includes('127.0.0.1')); assert(!csv.includes('DO_NOT_LOG'));
  // Attackers may not save settings without the WordPress nonce.
  res=await context.request.post(base+'/wp-admin/admin-post.php',{form:{action:'hostlog_save',mode:'off'}}); assert.equal(res.status(),403);
  await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=settings');
  await page.selectOption('#mode','monitor'); await page.fill('#limit','2');
  await Promise.all([page.waitForURL('**/admin.php?page=hostlog**'),page.click('#submit')]);
  wp('cache','flush');
  for (let i=0;i<4;i++) {res=await anon.get(base+'/?v='+i);assert.equal(res.status(),200);}
  await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=traffic');
  assert((await page.locator('table.widefat tbody').innerText()).includes('rate_observed'));
  await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=settings'); await page.selectOption('#mode','enforce');
  await Promise.all([page.waitForURL('**/admin.php?page=hostlog**'),page.click('#submit')]);
  wp('cache','flush');
  assert.equal((await anon.get(base+'/?x=1')).status(),200);
  assert.equal((await anon.get(base+'/?x=2')).status(),200);
  res=await anon.get(base+'/?x=3'); assert.equal(res.status(),429); assert(res.headers()['retry-after']);
  // Logged-in administrators are exempt, so lockout protection remains reachable.
  res=await context.request.get(base+'/wp-admin/admin.php?page=hostlog'); assert.equal(res.status(),200);
  await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=traffic'); assert((await page.locator('table.widefat tbody').innerText()).includes('rate_limited'));
  await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=settings'); await page.selectOption('#mode','off');
  await Promise.all([page.waitForURL('**/admin.php?page=hostlog**'),page.click('#submit')]);
  page.on('dialog',d=>d.accept()); await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=traffic');
  await Promise.all([page.waitForURL('**/admin.php?page=hostlog**'),page.click('button:has-text("Delete all samples")')]);
  assert((await page.locator('table.widefat tbody').innerText()).includes('No samples stored'));
  // Shared cache enforces the log write budget, not merely the row budget.
  await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=settings'); await page.fill('#max_writes','3');
  await Promise.all([page.waitForURL('**/admin.php?page=hostlog**'),page.click('#submit')]);
  wp('cache','flush');
  for (let i=0;i<8;i++) assert.equal((await anon.get(base+'/?quota='+i)).status(),200);
  const count=Number(wp('db','query','SELECT COUNT(*) FROM wp_hostlog_events','--skip-column-names'));
  assert(count > 0 && count <= 3, 'per-minute log write quota must limit stored writes');
  // Without the persistent cache, saving monitor/enforce is rejected and the rate limiter fails open.
  wp('redis','disable');
  try {
   await page.goto(base+'/wp-admin/admin.php?page=hostlog&tab=settings');
   await page.selectOption('#mode','monitor');
   const responsePromise=page.waitForResponse(r=>r.url().includes('/wp-admin/admin-post.php') && r.request().method()==='POST');
   await page.click('#submit'); const rejected=await responsePromise;
   assert.equal(rejected.status(),400); assert((await page.locator('body').innerText()).includes('persistent object cache'));
   wp('eval','const HL_TEST_KEY = "hostlog_settings"; $s=get_option(HL_TEST_KEY); $s["mode"]="enforce"; $s["limit"]=1; update_option(HL_TEST_KEY,$s);');
   for (let i=0;i<3;i++) assert.equal((await anon.get(base+'/?no-cache='+i)).status(),200);
  } finally {
   wp('redis','enable'); wp('eval','$s=get_option("hostlog_settings"); $s["mode"]="off"; update_option("hostlog_settings",$s);');
  }
  // A subscriber cannot access the HostLog admin screen.
  const uname='hostlog_test_'+Date.now(); const upass='test-only-pass-7291';
  wp('user','create',uname,uname+'@example.test','--role=subscriber','--user_pass='+upass);
  try {
   const sub=await browser.newContext(); const sp=await sub.newPage();
   await sp.goto(base+'/wp-login.php'); await sp.fill('#user_login',uname); await sp.fill('#user_pass',upass); await Promise.all([sp.waitForURL('**/wp-admin/**'),sp.click('#wp-submit')]);
   const forbidden=await sub.request.get(base+'/wp-admin/admin.php?page=hostlog'); assert.equal(forbidden.status(),403);
   const post=await sub.request.post(base+'/wp-admin/admin-post.php',{form:{action:'hostlog_clear'}}); assert.equal(post.status(),403);
   await sub.close();
  } finally { wp('user','delete',uname,'--yes'); }
  assert.deepEqual(errors,[]);
  console.log('PASS: actual WordPress admin, opt-in, sampling, redaction, CSV, nonce, roles, failed-login signal, monitor, Redis-backed 429, admin bypass, deletion, log write quota and no-cache fail-open');
 } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1});

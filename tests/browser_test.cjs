// Optional browser regression test: npm install --no-save playwright; set CHROMIUM_PATH if needed.
const { chromium } = require('playwright');
const { execFileSync, spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const assert = require('assert').strict;
const root = path.resolve(__dirname, '..');

(async () => {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'hostlog-browser-'));
    const web = path.join(temp, 'dashboard'), priv = path.join(temp, 'private');
    fs.cpSync(path.join(root, 'PUBLIC/dashboard'), web, {recursive: true});
    fs.cpSync(path.join(root, 'PRIVATE/hostlog-config'), priv, {recursive: true});
    fs.mkdirSync(path.join(temp, 'logs/Main'), {recursive:true});
    const hash = execFileSync('php', ['-r', "echo password_hash('testpassword', PASSWORD_BCRYPT);"]).toString();
    let config = fs.readFileSync(path.join(priv,'config.php'), 'utf8');
    config = config.replace('$2y$12$REPLACE_THIS_WITH_YOUR_ACTUAL_HASH', hash)
        .replace('/home/your-username/logs', path.join(temp,'logs'))
        .replace("define('HTACCESS_PATH',      '');", `define('HTACCESS_PATH',      '${path.join(temp,'site.htaccess')}');`);
    fs.writeFileSync(path.join(priv, 'config.php'), config);
    const boot = path.join(web, 'bootstrap.php');
    fs.writeFileSync(boot, fs.readFileSync(boot, 'utf8').replace('/home/your-username/hostlog-config', priv));
    const sock = net.createServer();
    await new Promise(resolve => sock.listen(0, '127.0.0.1', resolve));
    const port = sock.address().port;
    await new Promise(resolve => sock.close(resolve));
    const server = spawn('php',['-S',`127.0.0.1:${port}`,'-t',web],{stdio:'ignore'});
    let browser;
    try {
        for (let i=0;i<100;i++) {
            try { await fetch(`http://127.0.0.1:${port}/`); break; }
            catch(e) { if(i===99) throw e; await new Promise(r=>setTimeout(r,50)); }
        }
        browser = await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_PATH || '/usr/bin/chromium',args:['--no-sandbox']});
        // Test helpers inject scripts, so this context bypasses CSP; a strict context checks CSP below.
        const page = await (await browser.newContext({bypassCSP:true})).newPage();
        const errors=[]; page.on('pageerror',e=>errors.push(e.message));
        let confirmations=[];
        page.on('dialog', async dialog => { confirmations.push(dialog.message()); await dialog.accept(); });
        await page.goto(`http://127.0.0.1:${port}/`);
        await page.fill('[name=password]', 'testpassword');
        await Promise.all([page.waitForURL('**/dashboard.php'),page.click('.login-form button[type=submit]')]);
        await page.click('[data-section=blocking]');
        await page.fill('#manualBlockIP','198.51.100.3');
        await page.selectOption('#blockDuration','86400');
        await page.click('button:has-text("Block IP")');
        await page.waitForSelector('[data-blocked-ip="198.51.100.3"]');
        assert.equal(await page.textContent('#blockedCount'),'1');
        await page.locator('[data-blocked-ip="198.51.100.3"] button').click();
        await page.waitForSelector('[data-blocked-ip="198.51.100.3"]', {state:'detached'});
        assert.equal(await page.textContent('#blockedCount'),'0');
        await page.click('[data-section=whitelist]');
        await page.selectOption('#wlType','paths');
        const value = `/'"><img src=x onerror=alert(1)>`;
        await page.fill('#wlValue',value);
        await page.click('button:has-text("Add")');
        await page.waitForFunction(v=>Array.from(document.querySelectorAll('.whitelist-remove')).some(x=>x.dataset.value===v),value);
        assert.equal(await page.locator('#whitelistDisplay img').count(),0);
        await page.locator('.whitelist-remove').evaluateAll((buttons,v)=>buttons.find(x=>x.dataset.value===v).click(),value);
        await page.waitForFunction(v=>!Array.from(document.querySelectorAll('.whitelist-remove')).some(x=>x.dataset.value===v),value);
        await page.click('[data-section=logs]');
        await page.selectOption('#delDomains',['example.com']);
        await page.click('button:has-text("Delete Selected Logs")');
        assert(confirmations.some(x=>x.includes('logs older than 30 days')));
        assert(confirmations.some(x=>x.includes('for 24 hours')));
        assert.deepEqual(errors,[]);
        const strict = await (await browser.newContext()).newPage();
        const csp=[];
        strict.on('console', m => { if (/Content Security Policy/i.test(m.text())) csp.push(m.text()); });
        strict.on('pageerror', e => csp.push(e.message));
        strict.on('dialog', d => d.accept());
        await strict.goto(`http://127.0.0.1:${port}/`);
        await strict.fill('[name=password]', 'testpassword');
        await Promise.all([strict.waitForURL('**/dashboard.php'), strict.click('.login-form button[type=submit]')]);
        await strict.click('[data-section=blocking]');
        await strict.fill('#manualBlockIP','198.51.100.9');
        await strict.click('button:has-text("Block IP")');
        await strict.waitForSelector('[data-blocked-ip="198.51.100.9"]');
        await strict.click('[data-section=overview]');
        await strict.selectOption('.range-select','30');
        await strict.waitForURL(/dashboard\.php\?days=30/);
        assert.deepEqual(csp,[], 'no CSP violations or errors under the real policy');
        await Promise.all([strict.waitForURL('**/index.php'), strict.click('.btn-logout')]);
        console.log('Browser checks passed: login, timed block/unblock, whitelist rendering/removal, deletion confirmation, no CSP violations, logout.');
    } finally {
        if(browser) await browser.close();
        server.kill();
        fs.rmSync(temp,{recursive:true,force:true});
    }
})().catch(err=>{console.error(err);process.exitCode=1});

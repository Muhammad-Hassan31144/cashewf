// Node 22 build-time test. Run with a clean installed venv and a local Chrome.
import { spawn, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';

const root = mkdtempSync(join(tmpdir(), 'cashewf-browser-'));
const bin = resolve(process.argv[2], 'bin');
const options = { cwd: root, env: { ...process.env, PATH: bin, XDG_DATA_HOME: root } };
delete options.env.PYTHONPATH;
const failures = [];
const chrome = spawn(process.env.CHROME || 'google-chrome', [
  '--headless', '--disable-background-networking', '--no-first-run', '--disable-sync',
  '--remote-debugging-pipe', '--user-data-dir=' + join(root, 'profile'), 'about:blank',
], { stdio: ['ignore', 'ignore', 'inherit', 'pipe', 'pipe'] });
const callbacks = new Map();
let sequence = 0;
let buffer = '';
chrome.stdio[4].setEncoding('utf8');
chrome.stdio[4].on('data', (chunk) => {
  const parts = (buffer + chunk).split('\0');
  buffer = parts.pop();
  for (const part of parts) {
    const { id, result, error, method, params } = JSON.parse(part);
    if (id) {
      callbacks.get(id)(result, error);
      callbacks.delete(id);
    } else if (method === 'Runtime.exceptionThrown') failures.push(params.exceptionDetails.text);
    else if (method === 'Network.requestWillBeSent' && /^https?:/.test(params.request.url)
        && !params.request.url.startsWith('http://127.0.0.1:')) failures.push('external request');
  }
});
function send(method, params = {}, sessionId) {
  return new Promise((accept, reject) => {
    const id = ++sequence;
    const timer = setTimeout(() => reject(new Error('Timeout ' + method)), 30000);
    callbacks.set(id, (result, error) => {
      clearTimeout(timer);
      if (error) reject(new Error(error.message));
      else accept(result);
    });
    chrome.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
  });
}
let server;
async function launch(workspace, smallBuffer = false) {
  // Suppress the desktop browser only. Exercise the real no-argument entry point.
  server = spawn('python', ['-c', 'from cashewf.api import server; ' +
    (smallBuffer ? 'server.MAX_RESPONSE = 7200; ' : '') + 'server._open = lambda url: None; from cashewf.cli.main import main; raise SystemExit(main())', ...(workspace ? ['--workspace', workspace] : [])], options);
  server.stderr.pipe(process.stderr);
  const [line] = await Promise.race([once(server.stdout, 'data'), once(server, 'exit')]);
  assert.match(String(line), /^http:\/\/127\.0\.0\.1:/);
  return String(line).trim();
}
async function stop() {
  if (server && server.exitCode === null && !server.killed) {
    server.kill();
    await once(server, 'exit');
  }
}
try {
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  const call = (method, params) => send(method, params, sessionId);
  const evaluate = async (expression) => {
    const reply = await call('Runtime.evaluate', { expression, returnByValue: true });
    assert.ok(!reply.exceptionDetails, expression);
    return reply.result.value;
  };
  const until = async (expression) => {
    for (let i = 0; i < 600; ++i) {
      if (await evaluate(expression)) return;
      await delay(50);
    }
    throw new Error('Missing ' + expression + '\n' + await evaluate('document.body.innerText'));
  };
  const text = (value) => until('document.body.innerText.includes(' + JSON.stringify(value) + ')');
  const click = (label, selector = 'button') => evaluate(
    '[...document.querySelectorAll(' + JSON.stringify(selector) + ')].find(b=>b.innerText===' + JSON.stringify(label) + ').click()');
  const size = (width) => call('Emulation.setDeviceMetricsOverride', { width, height: 970, deviceScaleFactor: 1, mobile: false });
  await call('Runtime.enable');
  await call('Network.enable');
  await size(1360);
  if (process.argv[3] === '--benchmark') {
    const script = fileURLToPath(new URL('../performance/synthetic.py', import.meta.url));
    for (const objects of [100, 1000, 5000, 10000]) {
      const cwd = mkdtempSync(join(root, 'case-'));
      execFileSync('python', [script, '--browser-fixture', String(objects)], { ...options, cwd });
      const url = await launch(join(cwd, 'benchmark.sqlite3'));
      const samples = [];
      for (let repeat = 0; repeat < 3; ++repeat) {
        // A fresh document includes the lazy Cytoscape chunk on every trial.
        await call('Page.navigate', { url });
        await text('1 flagged for review only');
        await text('Membership records supplied');
        const reply = await call('Runtime.evaluate', { awaitPromise: true, returnByValue: true, expression: `
          (async () => {
            const start = performance.now();
            [...document.querySelectorAll('nav button')].find(b => b.innerText === 'Relationships').click();
            const frame = () => new Promise(resolve => requestAnimationFrame(resolve));
            while (!document.querySelector('.graph canvas') ||
                   document.querySelectorAll('ul.relationships li').length !== 12) {
              await frame();
            }
            await frame();
            await frame();
            const shown = performance.now();
            const node = document.querySelector('.relationships .node');
            node.scrollIntoView();
            await frame();
            const selected = performance.now();
            node.click();
            while (!document.body.innerText.includes('Observed memberships')) await frame();
            await frame();
            await frame();
            return [Math.round(shown - start), Math.round(performance.now() - selected)];
          })()` });
        assert.ok(!reply.exceptionDetails, 'graph interaction failed');
        samples.push(reply.result.value);
        if (repeat === 2) {
          await text('Display limited to the first 12 edges');
          await click('Show more relationships');
          await text('Display limited to the first 32 edges');
          await until("document.querySelectorAll('ul.relationships li').length === 32");
          await click('Collapse to 12 edges');
          await until("document.querySelectorAll('ul.relationships li').length === 12");
        }
        await call('Page.navigate', { url: 'about:blank' });
        await delay(100);
      }
      await stop();
      console.log(JSON.stringify({ objects, samples }));
    }
    assert.deepEqual(failures, []);
  } else {
    const capture = async name => {
      await delay(120);
      assert.ok(await evaluate('document.documentElement.scrollWidth <= innerWidth'), name);
      const shot = await call('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
      writeFileSync(join(root, name + '.png'), Buffer.from(shot.data, 'base64'));
    };
    await call('Page.navigate', { url: await launch() });
    await text('No scans yet');
    await capture('Empty');
    await stop();
    execFileSync('cashewf', ['demo'], options);
    await call('Page.navigate', { url: await launch() });
    await text('1 flagged for review only');
    await call('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
    await until("getComputedStyle(document.querySelector('button')).transitionDuration === '0s'");
    for (const width of [1360, 390]) {
      await size(width);
      for (const [view, label] of Object.entries({
        Overview: 'Configuration review', Objects: 'Directory objects · 3', Relationships: 'Select a node',
        Findings: 'Review only', History: 'Scan history', Compare: 'Save another scan',
        'Data quality': 'Eligible reviews', Reports: 'Observation report',
      })) {
        await click(view, 'nav button');
        await text(label);
        if (view === 'History' && width === 390) {
          await until("getComputedStyle(document.querySelector('.mobile-label')).display === 'block'");
          await until("document.querySelector('.history-table td:last-child button').offsetWidth >= 80");
        }
        if (view === 'Objects') {
          await until("getComputedStyle(document.querySelector('.object-table td:nth-child(2)')).whiteSpace === 'nowrap'");
        }
        if (view === 'Relationships') {
          await until("document.querySelectorAll('.graph canvas').length>0");
          await until("document.querySelector('output').innerText.endsWith('%')");
          const initialZoom = await evaluate("document.querySelector('output').innerText");
          await click('Zoom out');
          await until("document.querySelector('output').innerText !== " + JSON.stringify(initialZoom));
          await evaluate("[...document.querySelectorAll('button')].find(b=>b.innerText==='Zoom in').focus()");
          await call('Input.dispatchKeyEvent', { type: 'keyDown', key: 'ArrowRight', code: 'ArrowRight' });
          await click('Fit graph');
          await click(width === 1360 ? 'Light theme' : 'Dark theme');
          await until("document.documentElement.dataset.theme==='" + (width === 1360 ? 'light' : 'dark') + "'");
        }
        if (view === 'Findings') {
          await click('Evidence · 2', 'summary');
          await until("document.querySelectorAll('article pre').length === 2");
          await text('Conflicting permission records');
          await click('Conflicting permission records');
          await text('Target object');
          await click('Target object');
          await text('Object details');
        }
        await delay(120);
        assert.ok(await evaluate('document.documentElement.scrollWidth <= innerWidth'), view + ' overflow');
        assert.equal(await evaluate("document.querySelectorAll('[role=alert]').length"), 0, view);
        const picture = await call('Page.captureScreenshot', { format: 'png' });
        writeFileSync(join(root, width + '-' + view + '.png'), Buffer.from(picture.data, 'base64'));
      }
    }
    await send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: root });
    for (const format of ['json', 'csv']) {
      await click('Export ' + format.toUpperCase());
      const path = join(root, 'cashewf-fixture.' + format);
      for (let i = 0; i < 200 && !existsSync(path); ++i) await delay(50);
      const content = readFileSync(path, 'utf8');
      assert.match(content, /permission-effect-consistency/);
      if (format === 'json') {
        const report = JSON.parse(content);
        assert.equal(report.context.effective_access, 'unknown');
        assert.equal(report.assessments.items[0].evidence_ids.length, 2);
        assert.ok(report.assessments.items[0].evidence_ids.every(ref => report.evidence.some(row =>
          row.id === ref && row.dir_id === report.context.revision)));
        assert.ok(report.context.catalogue_id);
      } else {
        assert.match(content, /evidence_ids/);
        assert.match(content, /assessment,/);
      }
    }
    await stop();
    await call('Page.navigate', { url: await launch(undefined, true) });
    await text('Discovery Board');
    await click('Reports', 'nav button');
    await click('Export JSON');
    await text('No partial result was sent');
    await capture('390-Download-limit');
    await stop();
    const fixture = join(root, 'synthetic.json');
    const label = '<img src=x onerror=alert(1)>';
    writeFileSync(fixture, JSON.stringify({ schema_version: 1, domain: 'demo.invalid',
      objects: [{ id: 'demo-1', type: 'user', name: label }] }));
    execFileSync('cashewf', ['import', fixture], options);
    await call('Page.navigate', { url: await launch() });
    await text('Authorization review unavailable');
    await click('Objects', 'nav button');
    await text(label);
    assert.equal(await evaluate("document.querySelectorAll('main img').length"), 0);
    await click('Compare', 'nav button');
    await text(label);
    await click('Findings', '.panel .actions button');
    await text('Cannot compare');
    await click('Data quality', 'nav button');
    await text('Insufficient evidence');
    await call('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 });
    await until('document.activeElement.matches(":focus-visible")');
    await stop();
    execFileSync('python', [fileURLToPath(new URL('./history_fixture.py', import.meta.url))], options);
    await call('Page.navigate', { url: await launch(join(root, 'history.sqlite3')) });
    await text('Some permission descriptors were unavailable');
    const choose = (field, index) => evaluate(`(() => {
      const menu = document.querySelectorAll('.selectors select')[${field}];
      menu.selectedIndex = ${index};
      menu.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
    await until("document.querySelector('.selectors select').options.length === 2");
    await click('History', 'nav button');
    await text('Rejected · Observation validation failed');
    await text('Multiple domain identities use this name');
    await text('Reviews skipped');
    await text('Reduce the workload');
    await text('Interrupted');
    await until("getComputedStyle(document.querySelector('.failure-table td')).display === 'block'");
    await capture('390-Failures');
    await text('Scan history · 2');
    await click('Compare', 'nav button');
    await text('Visibility comparison only');
    await click('Findings', '.panel .actions button');
    await text('Cannot compare permissions');
    await click('Data quality', 'nav button');
    await text('1 unavailable');
    await text('observed empty');
    await click('Field details', 'summary');
    await text('not returned');
    await capture('390-Decoding');
    await choose(2, 1);
    await until("document.querySelectorAll('.selectors select')[2].selectedOptions[0].text.includes('Robin')");
    await click('Overview', 'nav button');
    await text('Not applicable · no attributed groups to evaluate.');
    await click('Data quality', 'nav button');
    await choose(1, 1);
    await until("document.querySelectorAll('.selectors select')[2].options.length === 1");
    await text('1 unavailable');
    await choose(0, 1);
    await until("document.querySelectorAll('.selectors select')[2].selectedOptions[0].text.includes('Casey')");
    await text('not requested');
    await click('History', 'nav button');
    await text('Scan history · 1');
    assert.ok(!await evaluate("document.querySelector('.history-table').innerText.includes('Morgan')"));
    await stop();
    await call('Page.navigate', { url: await launch(join(root, 'policy.sqlite3')) });
    await text('1 flagged for review only');
    for (const width of [390, 1360]) {
      await size(width);
      if (width === 1360) await click('Light theme');
      await click('Findings', 'nav button');
      await text('identifier conflict');
      await text('unresolved reference');
      await click('Evidence · 4', 'summary');
      await until("document.querySelectorAll('article pre').length === 4");
      await capture(width + '-Policy');
      await click('Inspect evidence gaps');
      await text('No object in this scan matches');
      await text('CN=External group');
      await capture(width + '-Evidence');
      await evaluate("document.querySelector('.evidence-card button').focus()");
      await call('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', text: '\r', windowsVirtualKeyCode: 13 });
      await call('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
      await until("document.activeElement.matches('.detail')");
      await text('Observed memberships');
      await call('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
      await until("document.activeElement.matches('.evidence-card button')");
      await click('Compare', 'nav button');
      await click('Assessments', '.panel .actions button');
      await text('newly observed');
      await text('unevaluable');
      await capture(width + '-Assessment-compare');
      await click('Data quality', 'nav button');
      await text('Scope · complete within scope');
      await click('Inspect evidence gaps');
      await text('CN=External group');
    }
    await stop();
    const fixtureScript = fileURLToPath(new URL('../performance/synthetic.py', import.meta.url));
    execFileSync('python', [fixtureScript, '--browser-fixture', '1000'], options);
    await call('Page.navigate', { url: await launch(join(root, 'benchmark.sqlite3')) });
    await text('1 flagged for review only');
    for (const width of [1360, 390]) {
      await size(width);
      await click('Relationships', 'nav button');
      await text('Next edges');
      await click('Next edges');
      await text('Displaying edges 13');
      await evaluate("document.querySelector('.relationships .node').click()");
      await text('Observed memberships');
      await click('Next', '[aria-label="Membership pages"] button');
      await text('26–50 of 999');
      await click('Next', '[aria-label="Finding pages"] button');
      await text('26–50 of 1099');
      await click('Close');
      await evaluate("document.querySelectorAll('ul.relationships button.node')[1].click()");
      await text('Explore neighborhood');
      await click('Explore neighborhood');
      await text('Neighborhood · Group');
      await until("document.querySelectorAll('ul.relationships li').length === 1");
      await capture(width + '-Neighborhood');
      await click('Back to assessed relationships');
      await text('Next edges');
      await click('Overview', 'nav button');
      await text('1 flagged for review only');
    }
    await stop();
    const expired = new URL(await launch(join(root, 'policy.sqlite3')));
    expired.hash = 'session=expired';
    await call('Page.navigate', {url: expired.href});
    await text('Session expired');
    await until("document.querySelector('[role=alert]') !== null");
    assert.deepEqual(failures, []);
    console.log('Installed app, private workspace, offline reopen, all views and theme checks passed', root);
  }
} finally {
  await stop();
  chrome.kill();
}

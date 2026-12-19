// Node 22 build-time test. Run with a clean installed venv and a local Chrome.
import { spawn, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';

const root = mkdtempSync(join(tmpdir(), 'cashewf-browser-'));
const bin = resolve(process.argv[2], 'bin');
const options = { cwd: root, env: { ...process.env, PATH: bin, XDG_DATA_HOME: root } };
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
    const timer = setTimeout(() => reject(new Error('Timeout ' + method)), 8000);
    callbacks.set(id, (result, error) => {
      clearTimeout(timer);
      if (error) reject(new Error(error.message));
      else accept(result);
    });
    chrome.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
  });
}
let server;
async function launch() {
  // Suppress the desktop browser only. Exercise the real no-argument entry point.
  server = spawn('python', ['-c', 'from cashewf.api import server; server._open = lambda url: None; from cashewf.cli.main import main; raise SystemExit(main([]))'], options);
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
    for (let i = 0; i < 100; ++i) {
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
  await call('Page.navigate', { url: await launch() });
  await text('No scans yet');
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
      if (view === 'Relationships') {
        await until("document.querySelectorAll('.graph canvas').length>0");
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
  assert.deepEqual(failures, []);
  console.log('Installed app, private workspace, offline reopen, all views and theme checks passed', root);
} finally {
  await stop();
  chrome.kill();
}

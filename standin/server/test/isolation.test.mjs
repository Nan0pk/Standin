// Regressions for secrets reaching the model, and for sessions sharing a vault.
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'standin-isolation-'));
process.env.STANDIN_HOME = path.join(tmp, 'home');
process.env.STANDIN_PASSPHRASE = 'test';
delete process.env.STANDIN_ALLOW_EVALUATE;
const cwd = process.cwd();
process.chdir(tmp);

const { call, shutdown } = await import('../src/mcp.mjs');
const { openBridge } = await import('../src/browserbridge.mjs');
const { runTask } = await import('../src/runner.mjs');
const vaultUrl = new URL('../src/vault.mjs', import.meta.url).href;

after(async () => {
  await shutdown();
  process.chdir(cwd);
  fs.rmSync(tmp, { recursive: true, force: true });
});

const bridge = () => openBridge({ contextGetter: async () => { throw new Error('no browser needed'); } });

test('tools that can read a filled secret back are withheld, and refused if called anyway', async () => {
  const b = await bridge();
  try {
    for (const name of ['browser_evaluate', 'browser_network_request', 'browser_run_code_unsafe']) {
      assert.ok(!b.names.has(name), `${name} must not be exposed`);
    }
    assert.ok(b.names.has('browser_network_requests'), 'the request list stays available');
  } finally { await b.close(); }
  await assert.rejects(call('browser_evaluate', { function: '() => 1' }), /unknown tool/);
});

test('browser_evaluate can be turned on by the person running standin', async () => {
  process.env.STANDIN_ALLOW_EVALUATE = '1';
  const b = await bridge();
  try {
    assert.ok(b.names.has('browser_evaluate'));
    assert.ok(!b.names.has('browser_network_request'));
  } finally { delete process.env.STANDIN_ALLOW_EVALUATE; await b.close(); }
});

test('a secret used by a saved task is redacted from its result', async () => {
  const { vaultSet } = await import(vaultUrl);
  vaultSet('acme.token', 'TASK-SECRET-99'); // stored earlier, so this session has not seen it
  await call('save_task', { name: 'leaky', yaml: 'profile: leaky\nsteps:\n  - goto: "http://127.0.0.1:9/?k={{vault.acme.token}}"\n' });
  const text = (await call('run_task', { name: 'leaky' })).content[0].text;
  assert.match(text, /"ok": false/);
  assert.doesNotMatch(text, /TASK-SECRET-99/);
  assert.match(text, /\[REDACTED\]/);
});

test('sessions sharing a vault see and keep each other\'s secrets', async () => {
  process.env.STANDIN_VAULT_FILE = path.join(tmp, 'shared', 'vault.enc');
  const [a, b] = await Promise.all([import(`${vaultUrl}?a`), import(`${vaultUrl}?b`)]);
  delete process.env.STANDIN_VAULT_FILE;
  a.vaultSet('one.password', '1');
  assert.equal(b.getSecret('one.password'), '1'); // b now holds a cached copy
  a.vaultSet('two.password', '2');
  b.vaultSet('three.password', '3');
  a.vaultForget('one');
  assert.deepEqual(b.vaultList(), ['two: password', 'three: password']);
});

test('processes writing at the same moment do not lose secrets', async () => {
  const file = path.join(tmp, 'race', 'vault.enc');
  const code = `const v = await import(${JSON.stringify(vaultUrl)}); for (let i = 0; i < 4; i++) v.vaultSet(process.argv[1] + '.k' + i, 'x');`;
  const names = ['p0', 'p1', 'p2', 'p3'];
  const exits = await Promise.all(names.map(async name => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', code, name], {
      env: { ...process.env, STANDIN_VAULT_FILE: file }, stdio: ['ignore', 'inherit', 'inherit'] });
    return (await once(child, 'exit'))[0];
  }));
  assert.deepEqual(exits, [0, 0, 0, 0]);
  process.env.STANDIN_VAULT_FILE = file;
  const v = await import(`${vaultUrl}?race`);
  delete process.env.STANDIN_VAULT_FILE;
  assert.deepEqual(v.vaultList().sort(), names.map(n => `${n}: k0, k1, k2, k3`));
  assert.equal(fs.existsSync(`${file}.lock`), false);
});

test('an "if" step acts on the open page, honours dry runs and reports failures', async () => {
  const srv = http.createServer((_req, res) => {
    res.setHeader('content-type', 'text/html');
    res.end('<button id="go" onclick="document.body.insertAdjacentHTML(\'beforeend\', \'<p id=done>clicked</p>\')">go</button>');
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${srv.address().port}/`;
  const run = (steps, opts) => runTask({ profile: 'if', url, steps }, { outDir: path.join(tmp, 'run'), ...opts });
  try {
    const ok = await run([{ if: { selector: '#go', then: [{ click: '#go' }] } }, { extract: { said: '#done' } }]);
    assert.equal(ok.ok, true, ok.error);
    assert.equal(ok.extracted.said, 'clicked');
    const dry = await run([{ if: { selector: '#go', then: [{ submit: '#missing' }] } }], { dry: true });
    assert.equal(dry.ok, true, dry.error);
    const bad = await run([{ if: { selector: '#go', then: [{ nonsense: 1 }] } }]);
    assert.equal(bad.ok, false);
    assert.match(bad.error, /unknown step/);
  } finally { srv.closeAllConnections(); await new Promise(r => srv.close(r)); }
});

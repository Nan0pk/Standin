import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { isPublicAddress, publicHttpRequest, resolvePublic } from '../src/public-http.mjs';

const publicV4 = { address: '8.8.8.8', family: 4 };
const publicV6 = { address: '2606:4700:4700::1111', family: 6 };
const resolver = answers => async () => answers;
const response = (status = 200, headers = {}, body = 'ok') => ({ status, statusText: 'OK', headers, body });

test('blocks local, reserved, mapped and translation addresses', () => {
  for (const address of [
    '0.0.0.0', '10.1.2.3', '127.0.0.1', '169.254.169.254', '172.16.0.1',
    '192.168.0.1', '100.64.0.1', '192.0.2.1', '198.18.0.1', '224.0.0.1', '240.0.0.1',
    '::', '::1', 'fe80::1', 'fc00::1', 'ff02::1', '::ffff:127.0.0.1',
    '::ffff:8.8.8.8', '64:ff9b::a00:1', '64:ff9b:1::1', '2002:7f00:1::1',
    '2001:db8::1', '2001::1', '3fff::1', 'not-an-address',
  ]) assert.equal(isPublicAddress(address), false, address);
  for (const address of [publicV4.address, publicV6.address]) assert.equal(isPublicAddress(address), true, address);
});

test('canonical URL variants and every DNS answer are checked', async () => {
  for (const value of ['http://127.1/', 'http://2130706433/', 'http://0x7f000001/',
    'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'file:///etc/passwd']) {
    await assert.rejects(resolvePublic(new URL(value)), /non-public|Invalid protocol/, value);
  }
  await assert.rejects(resolvePublic(new URL('http://name.example/'), resolver([publicV4, { address: '127.0.0.1', family: 4 }])), /non-public/);
  await assert.rejects(resolvePublic(new URL('https://name.example/'), resolver([])), /non-public/);
  await assert.rejects(resolvePublic(new URL('https://name.example/'), resolver([{ address: '8.8.8.8', family: 6 }])), /non-public/);
  await assert.rejects(resolvePublic(new URL('https://u:p@name.example/'), resolver([publicV4])), /Credentials/);
  assert.deepEqual(await resolvePublic(new URL('https://name.example/'), resolver([publicV4, publicV6])), publicV4);
});

test('transport config pins checked DNS answer and retains the URL host (mocked HTTP)', async t => {
  let lookups = 0;
  t.mock.method(http, 'request', (url, options, onResponse) => {
    assert.equal(url.hostname, 'api.example.com');
    assert.equal(options.agent, false);
    assert.equal(options.family, 4);
    assert.equal(options.autoSelectFamily, false);
    options.lookup('api.example.com', {}, (err, address, family) => {
      assert.ifError(err); assert.equal(address, '8.8.8.8'); assert.equal(family, 4);
    });
    options.lookup('api.example.com', { all: true }, (err, addresses) => {
      assert.ifError(err); assert.deepEqual(addresses, [publicV4]);
    });
    const req = new EventEmitter();
    req.write = () => {};
    req.end = () => {
      const res = new PassThrough();
      res.statusCode = 200; res.statusMessage = 'OK'; res.headers = {};
      onResponse(res);
      res.end('response');
    };
    return req;
  });
  const result = await publicHttpRequest('http://api.example.com/', {}, { lookup: async () => {
    // A second lookup would simulate DNS rebinding to loopback.
    return ++lookups === 1 ? [publicV4] : [{ address: '127.0.0.1', family: 4 }];
  } });
  assert.equal(lookups, 1);
  assert.equal(result.body, 'response');
});

test('redirects re-resolve, block private destinations and do not leak headers', async () => {
  const visited = [];
  const lookup = async name => name === 'internal.example' ? [{ address: '10.2.3.4', family: 4 }] : [publicV4];
  await assert.rejects(publicHttpRequest('https://public.example/', {}, {
    lookup, requestOnce: async url => { visited.push(url.hostname); return response(302, { location: 'http://internal.example/' }); },
  }), /HTTPS to HTTP/);
  visited.length = 0;
  await assert.rejects(publicHttpRequest('https://public.example/', {}, {
    lookup, requestOnce: async url => { visited.push(url.hostname); return response(302, { location: 'https://internal.example/' }); },
  }), /non-public/);
  assert.deepEqual(visited, ['public.example']);

  const calls = [];
  const result = await publicHttpRequest('https://one.example/start', {
    method: 'POST', headers: { Authorization: 'secret', 'X-Api-Key': 'secret2', 'Content-Type': 'text/plain' }, body: 'secret3',
  }, { lookup, requestOnce: async (url, options) => {
    calls.push({ host: url.hostname, ...options });
    return calls.length === 1 ? response(302, { location: 'https://two.example/end' }) : response();
  } });
  assert.equal(result.body, 'ok');
  assert.equal(calls[1].method, 'GET');
  assert.equal(calls[1].body, undefined);
  assert.deepEqual(calls[1].headers, { 'accept-encoding': 'identity' });
  await assert.rejects(publicHttpRequest('https://one.example/', { method: 'POST', body: 'secret' }, {
    lookup, requestOnce: async () => response(307, { location: 'https://two.example/' }),
  }), /Cross-origin/);
});

test('limits redirects, request bodies and dangerous headers', async () => {
  const deps = { lookup: resolver([publicV4]), requestOnce: async () => response(301, { location: '/again' }) };
  await assert.rejects(publicHttpRequest('https://example.com/', {}, deps), /Too many/);
  await assert.rejects(publicHttpRequest('https://example.com/', { body: 'a'.repeat(1024 * 1024 + 1) }, deps), /size limit/);
  await assert.rejects(publicHttpRequest('https://example.com/', { headers: { Host: '127.0.0.1' } }, deps), /cannot be overridden/);
  await assert.rejects(publicHttpRequest('https://example.com/', { headers: { 'Proxy-Authorization': 'secret' } }, deps), /cannot be overridden/);
  await assert.rejects(publicHttpRequest('https://example.com/', {}, {
    lookup: resolver([publicV4]), requestOnce: async () => response(200, { 'content-encoding': 'gzip' }),
  }), /Compressed/);
});

test('rejects responses over 1 MiB while streaming', async t => {
  t.mock.method(http, 'request', (_url, _options, onResponse) => {
    const req = new EventEmitter();
    req.write = () => {};
    req.end = () => {
      const res = new PassThrough();
      res.statusCode = 200; res.statusMessage = 'OK'; res.headers = {};
      onResponse(res);
      res.end(Buffer.alloc(1024 * 1024 + 1));
    };
    return req;
  });
  await assert.rejects(publicHttpRequest('http://example.com/', {}, { lookup: resolver([publicV4]) }), /size limit/);
});

test('the timeout includes DNS and prevents a late connection', async () => {
  let resolveLookup;
  let connected = false;
  const pending = new Promise(resolve => { resolveLookup = resolve; });
  await assert.rejects(publicHttpRequest('https://example.com/', {}, {
    timeoutMs: 15,
    lookup: () => pending,
    requestOnce: async () => { connected = true; return response(); },
  }), /timed out/);
  resolveLookup([publicV4]);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(connected, false);
});

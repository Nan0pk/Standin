// HTTP transport for the MCP http_request tool. This is not used by the browser.
import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns/promises';
import net from 'node:net';
import ipaddr from 'ipaddr.js';

const MAX_REDIRECTS = 5;
const MAX_BYTES = 1024 * 1024;
const TIMEOUT_MS = 15000;
const GLOBAL_V6 = ipaddr.parseCIDR('2000::/3');
const DOCUMENTATION_V6 = ipaddr.parseCIDR('3fff::/20');

// Be conservative: only ordinary globally routed unicast. In particular, do not
// use IPv4-mapped IPv6 or transition/translation prefixes as address-policy
// shortcuts. WHATWG URL parsing canonicalizes abbreviated and integer IPv4.
export function isPublicAddress(address) {
  if (typeof address !== 'string' || address.includes('%') || !net.isIP(address)) return false;
  const ip = ipaddr.parse(address);
  if (ip.range() !== 'unicast') return false;
  if (ip.kind() === 'ipv6') {
    return ip.match(GLOBAL_V6) && !ip.match(DOCUMENTATION_V6);
  }
  return true;
}

export async function resolvePublic(url, lookup = dns.lookup) {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(`Invalid protocol ${url.protocol}. Only http and https are allowed.`);
  }
  if (url.username || url.password) throw new Error('Credentials in request URLs are not allowed.');
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  const ipFamily = net.isIP(hostname);
  const answers = ipFamily ? [{ address: hostname, family: ipFamily }] : await lookup(hostname, { all: true, verbatim: true });
  if (!Array.isArray(answers) || answers.length === 0 || answers.some(answer =>
    !answer || net.isIP(answer.address) !== answer.family || !isPublicAddress(answer.address))) {
    throw new Error('Destination resolves to a non-public or invalid address.');
  }
  return answers[0];
}

function requestOnce(url, options, address, signal) {
  return new Promise((resolve, reject) => {
    const transport = url.protocol === 'https:' ? https : http;
    // Never use a process-global proxy or socket pool. For a DNS name, this
    // lookup returns only the previously checked address; it performs no DNS.
    const pinnedLookup = (_name, opts, cb) => {
      if (opts?.all) cb(null, [{ address: address.address, family: address.family }]);
      else cb(null, address.address, address.family);
    };
    const request = transport.request(url, {
      method: options.method,
      headers: options.headers,
      agent: false,
      family: address.family,
      autoSelectFamily: false,
      lookup: pinnedLookup,
      signal,
    }, response => {
      const chunks = [];
      let size = 0;
      response.on('data', chunk => {
        size += chunk.length;
        if (size > MAX_BYTES) {
          response.destroy(new Error('HTTP response exceeds the size limit.'));
          return;
        }
        chunks.push(chunk);
      });
      response.on('error', reject);
      response.on('aborted', () => reject(new Error('HTTP response was aborted.')));
      response.on('end', () => resolve({
        status: response.statusCode,
        statusText: response.statusMessage || '',
        headers: response.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    request.on('error', reject);
    if (options.body !== undefined) request.write(options.body);
    request.end();
  });
}

// The optional dependencies are for deterministic tests, never supplied by MCP
// input or environment. Production callers use the defaults.
export async function publicHttpRequest(inputUrl, { method = 'GET', headers = {}, body } = {}, deps = {}) {
  let url = new URL(inputUrl);
  let currentMethod = method.toUpperCase();
  let currentBody = body;
  let currentHeaders = Object.fromEntries(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value]));
  if ('host' in currentHeaders || 'proxy-authorization' in currentHeaders) {
    throw new Error('Host and Proxy-Authorization headers cannot be overridden.');
  }
  // Core HTTP does not transparently decompress response bodies like fetch.
  // Request identity and reject unexpected compressed responses instead.
  currentHeaders['accept-encoding'] = 'identity';
  if (currentBody !== undefined && Buffer.byteLength(currentBody) > MAX_BYTES) {
    throw new Error('HTTP request body exceeds the size limit.');
  }
  const controller = new AbortController();
  let timeout;
  const deadline = new Promise((_, reject) => {
    timeout = setTimeout(() => {
      controller.abort();
      reject(new Error('HTTP request timed out.'));
    }, deps.timeoutMs ?? TIMEOUT_MS);
  });
  const run = async () => {
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const address = await resolvePublic(url, deps.lookup || dns.lookup);
      if (controller.signal.aborted) throw new Error('HTTP request timed out.');
      const response = await (deps.requestOnce || requestOnce)(url, {
        method: currentMethod, headers: currentHeaders, body: currentBody,
      }, address, controller.signal);
      if ([301, 302, 303, 307, 308].includes(response.status) && response.headers.location) {
        if (hop === MAX_REDIRECTS) throw new Error('Too many HTTP redirects.');
        const next = new URL(response.headers.location, url);
        const switchesToGet = (response.status === 303 && currentMethod !== 'HEAD') ||
          ((response.status === 301 || response.status === 302) && currentMethod === 'POST');
        if (url.protocol === 'https:' && next.protocol === 'http:') {
          throw new Error('HTTPS to HTTP redirects are not allowed.');
        }
        if (next.origin !== url.origin) {
          // Any custom header can carry a secret, not just Authorization.
          if (!switchesToGet && currentBody !== undefined) {
            throw new Error('Cross-origin redirects with a request body are not allowed.');
          }
          currentHeaders = { 'accept-encoding': 'identity' };
        }
        if (switchesToGet) {
          currentMethod = 'GET';
          currentBody = undefined;
          for (const name of ['content-length', 'content-type', 'content-encoding', 'transfer-encoding']) delete currentHeaders[name];
        }
        url = next;
        continue;
      }
      const encoding = response.headers['content-encoding'];
      if (encoding && encoding.toLowerCase() !== 'identity') throw new Error('Compressed HTTP responses are not supported.');
      return response;
    }
    throw new Error('Too many HTTP redirects.');
  };
  try { return await Promise.race([run(), deadline]); }
  finally { clearTimeout(timeout); }
}

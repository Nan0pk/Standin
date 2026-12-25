// Test-only preload: keep the MCP subprocess and a real loopback HTTP server in
// the test while the production policy sees an example public DNS answer. This
// deliberately substitutes transport routing and is not an SSRF-policy test.
import dns from 'node:dns/promises';
import http from 'node:http';

dns.lookup = async () => [{ address: '8.8.8.8', family: 4 }];
const request = http.request;
http.request = (url, options, callback) => {
  const local = new URL(`http://127.0.0.1:${process.env.STANDIN_TEST_HTTP_PORT}${url.pathname}${url.search}`);
  return request.call(http, local, options, callback);
};

# Standin

Standin is an experimental browser automation and credential-handling MCP server,
packaged as a Claude plugin marketplace. See the [plugin README](standin/README.md)
for its tools, configuration, and security limitations. Review those limitations
before using real accounts or credentials.

## Test the server

The Node.js server and its lockfile are in `standin/server`. With Node.js 22 and npm
installed, run from the repository root:

```bash
cd standin/server
npm ci
npm test
```

Installation attempts to install Playwright's Chromium browser. Browser tests also
need a working browser and its operating-system dependencies. A successful
installation alone does not establish that those tests can run.

## Distribution and license

This repository was recovered from a marketplace backup. The older standalone
distribution, including its `go` launcher, remains in a separate archive and is
not part of this version. The backup did not include a license; the current
repository includes an [MIT license](LICENSE).

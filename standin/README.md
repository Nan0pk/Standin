# standin

Standin is an experimental MCP server and Claude plugin for browser tasks, credential storage, and repeatable workflows. It needs further security review before use with real accounts.

```
"log into DigitalOcean, create an API token, and set it in Vercel as DO_TOKEN"
"here are my credentials — credentials.md — set everything up"
"I'm already logged into the tax portal in Chrome, grab last month's invoices"
"configure the APIs for Stripe, Twilio and Postmark and plug them into my app"
```

## Configuration

None. First use installs its own browser driver and creates an encrypted vault at `~/.standin`.
No API keys, no passphrase, no config file. It borrows Chrome if you already have it.

## How it gets your credentials

Three ways, in the order it will try them:

1. **From the browser you already use.** If you're logged into a site in Chrome, Edge or Brave,
   it attempts to copy that session. Browser encryption, profile layout, and site policies can prevent the copy from working.
2. **From one document.** Hand it a file — notes, markdown, `.env`, JSON, or a password-manager
   CSV export (Chrome, 1Password, Bitwarden, LastPass). It files everything into the vault by
   itself and can delete the file afterwards. Deletion is not secure erasure.
3. **By asking**, once, for the single thing it's missing — naming exactly what it needs.

For 2FA, give it the base32 seed behind the QR code once; it generates the codes itself after that.

## Where secrets live

`~/.standin/vault.enc` uses AES-256-GCM. By default a random key is stored alongside it at
`~/.standin/key` with mode 600; anyone who can read both files can decrypt the vault. Set
`STANDIN_PASSPHRASE` for a user-provided passphrase instead. Back up the vault and its key.

Secret-fill and capture tools avoid returning the actual value directly, and text outputs redact
exact values used during the current server session. This does not guarantee secrecy: a page
may display a new secret before it is captured; screenshots, task results, server responses,
encoded values, logs, and tool arguments can expose sensitive data. Websites receive submitted
data, and the AI provider may receive tool outputs. Review these limits before using real credentials.

## What it will stop and ask about

The included skill instructs the agent to ask about CAPTCHAs, hardware security keys, SMS codes,
payments, plan upgrades, and deletions. These are instructions to the agent, not enforced controls.

## Repeating a job

Ask it to remember a job and it saves the steps, so the same thing can run again unattended —
once per row of a spreadsheet if you want, or on a schedule.

## Tools it adds

Standin does not implement browser plumbing. Navigation, clicking, typing, snapshots,
screenshots, tabs, forms, file uploads and network inspection come from Microsoft's
[Playwright MCP](https://github.com/microsoft/playwright-mcp) (Apache-2.0), bridged in process so
that the credential tools operate on the same browser the agent is driving.

Standin's own tools are the credential layer:

`standin_session`, `standin_ask_user`, `vault_add`, `browser_fill_secret`, `browser_fill_totp`,
`browser_capture_secret`, `browser_read`, `browser_import_login`, `vault_set`, `vault_list`,
`vault_import_document`, `vault_forget`, `http_request`, `save_task`, `run_task`.

Use one `standin_session` per site so its login persists. Elements are addressed the same way in
both tool sets: either a reference from `browser_snapshot` (like `e12`) or a unique CSS selector.

Tools that would let the model read a secret back — arbitrary code execution, full request
headers and bodies, and cookie / localStorage / sessionStorage readers — are deliberately not
advertised. If a job really needs page scripts, set `STANDIN_ALLOW_EVALUATE=1` to expose
`browser_evaluate`; the model can then read any password filled into a page.

### API request destination limits

`http_request` accepts HTTP and HTTPS URLs only and permits ordinary public unicast IP
addresses. It rejects loopback, private and link-local networks (including cloud metadata),
reserved and translation addresses, and hostnames whose DNS answers include a prohibited
address. It connects to a checked address rather than resolving the hostname a second time.
This means the tool cannot call localhost or LAN APIs, and there is no private-network opt-in.

Every redirect is checked again; redirects from HTTPS to HTTP are rejected. A cross-origin
redirect drops all supplied headers, and a cross-origin redirect that would preserve a request
body is rejected. Host and Proxy-Authorization headers cannot be supplied. Requests bypass
proxy settings, time out after 15 seconds, and limit request and response bodies to 1 MiB;
compressed responses are not supported. These restrictions can break APIs that previously worked.

These checks apply only to `http_request`, not browser navigation or other browser tools.
A public IP address is not a guarantee that a service or the network routing to it is safe.

## Talking to you

Two tools go straight to you rather than through the model. `standin_ask_user` stops and asks
when it hits a CAPTCHA, an SMS or email code, a payment, or a deletion — and waits for your
answer. `vault_add` opens a prompt for you to type a password or key, and the value goes from
you into the vault without the assistant ever seeing it. Both use MCP elicitation, so there is
nothing to install or configure; if your client does not support it, standin says so and asks in
the conversation instead.

## Checking it yourself

```bash
cd server && npm install && npm test
```

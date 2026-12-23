# Home Vault

Save any password, website login, Wi-Fi password, or API token once—directly on your Mac (or via iPhone link when away)—and let your approved assistants (**Codex, Claude Code, Google Antigravity**) use it going forward without pasting secrets in chat or repeating permission prompts.

## Everyday workflow

1. **Save once when an agent asks:**
   - **MCP (Antigravity & Claude Code):** `home_vault_save(name, kind?, host?, auth?, header_name?, reason?, mode?)`
   - **CLI (Codex):** `home-vault private save NAME [--kind login|token|password] [--host HOST] [--phone]`
   - Opens a clean local Mac form (`127.0.0.1`) by default with **Codex (all chats), Claude Code, and Google Antigravity** pre-checked (pass `mode="phone"` or `--phone` when away from the Mac).
2. **Use going forward (zero plaintext in chat):**
   - **Website login forms in Chrome:** `home_vault_browser_login(name, url?, submit?)` / `private browser-login NAME [--url URL]` — connects directly to your open Chrome via DevTools (`DevToolsActivePort`), verifies the tab matches the owner-pinned allowed host(s), fills username & password (including Shadow DOM apps like Home Assistant & Music Assistant), and submits. Stops cleanly if a CAPTCHA/anti-bot check appears.
   - **Config / `.env` / USB file injection:** `home_vault_inject(name, path, placeholder, username_placeholder?, encoding?)` / `private inject NAME FILE PLACEHOLDER` — substitutes the saved secret directly into a local file on disk (e.g., Ubuntu USB Wi-Fi `user-data` or `.env`) without ever showing it to the LLM.
   - **CLI tools with env vars:** `home_vault_exec(name, env_var, command, username_env_var?, cwd?, timeout?)` / `private exec NAME ENV_VAR -- CMD [ARGS...]` — injects the saved secret as an environment variable for tools like `wrangler`, `gh`, or local scripts and scrubs any echoed secret from stdout/stderr.
   - **HTTP / REST API calls:** `home_vault_http(name, url, method?, headers?, body?)` / `private http NAME METHOD URL` — injects `Bearer`, `Basic`, or custom header locally, enforces allowed hosts (LAN `http://` when pinned, `https://` for public hosts), blocks redirects, and returns `{status, content_type, body}` with secrets scrubbed.
3. **List, update, or remove:**
   - `home_vault_list()` / `private status` / `private shared` show saved labels and access status.
   - Re-running `home_vault_save(name)` / `private save NAME` updates hosts/access, rotates the secret, or deletes it.
   - `private unshare NAME` removes assistant access while keeping the secret; `private delete NAME` deletes a local secret; `private lock` clears all assistant shares.

## Security guarantees

- Secrets are encrypted on disk (`AES-256-GCM`, per-entry `0o600` keys under your Mac user, no Apple Keychain prompts) and **never returned to chat or tool outputs**.
- Browser logins and HTTP requests enforce owner-pinned hostnames; CAPTCHAs are never bypassed.
- File injection blocks protected system/vault directories (`~/.ssh`, `HomeVault`, `~/.codex`, `~/.gemini`, etc.) and symlinks.
- CLI execution runs with `shell=False`, blocks direct shell/env dump commands and inline `-c`/`-e` flags, and scrubs raw/URL-encoded/base64/hex secret values from stdout and stderr.
- Existing iPhone passkey entries (`xfinity`, `github`) continue working untouched via `home_vault_check` / `home_vault_run` / `home_vault_share`.

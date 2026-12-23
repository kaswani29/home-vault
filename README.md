# Home Vault — Local Cross-Agent Secret Broker for macOS

Save a password, website login, API token, or Wi-Fi secret **once**—via an inline chat card, local Mac form, or remote iPhone Tailscale link—and let **Google Antigravity**, **Claude Code**, and **OpenAI Codex** reuse it going forward without pasting secrets into chat or fighting Apple Keychain popups.

## Quick Start (macOS)

```bash
git clone https://github.com/kaswani29/home-vault.git
cd home-vault
pip3 install cryptography
python3 install.py
```

`install.py` installs the shared local MCP server (`~/.local/bin/home-vault-mcp`) and wires up all three agents automatically:
- **Google Antigravity:** Installs `~/.gemini/config/plugins/home-vault/` (inline MCP App card + side-pane/sidebar Vault Manager + skill + rules).
- **Claude Code:** Installs `~/.claude/plugins/home-vault/` and registers the `home-vault` user-scope MCP server (`claude mcp add -s user home-vault ~/.local/bin/home-vault-mcp`).
- **OpenAI Codex:** Installs `~/.codex/skills/home-vault/SKILL.md` and adds `[mcp_servers.home_vault]` to `~/.codex/config.toml`.

## How It Works

1. **Discover first (`home_vault_find`):** Before asking you for a credential, agents check if an authorized entry already exists for that host/action.
2. **Enter once (`home_vault_save`):**
   - **In Antigravity:** Renders an isolated inline card directly in chat (`ui://home-vault/app.html`) backed by an app-only save tool (`visibility: ["app"]`) hidden from the model—plus a **Home Vault** side-pane / sidebar manager (`home_vault_manage`).
   - **In Claude Code / Codex:** Opens a one-time loopback Mac form (`http://127.0.0.1:<port>/vault/<token>`).
   - **Away from your Mac:** Click **Enter on iPhone** (or pass `mode="phone"`) to enter the secret over your private Tailscale HTTPS link with passkey verification.
3. **Reuse across all 3 agents:**
   - **Website login in Chrome (`home_vault_browser_login`):** Connects to Chrome DevTools (`DevToolsActivePort`), verifies the tab matches your owner-pinned hosts, fills `input[type="password"]` & username (including Shadow DOM apps like Home Assistant), and stops cleanly on any CAPTCHA/2FA challenge.
   - **Authenticated API calls (`home_vault_http`):** Injects `Bearer`, `Basic`, or custom headers locally on pinned hosts, blocks redirects, scrubs echoed secrets (`[REDACTED]`), and pauses after 2 consecutive `401` rejections.
   - **Config / `.env` / USB files (`home_vault_inject`):** Atomically replaces an exact placeholder in a local file (`raw`, `json`, `env`, `url` encodings).
   - **Scoped CLI tools (`home_vault_exec`):** Runs a local CLI (`wrangler`, `gh`, scripts) with a minimal sanitized environment and scrubbed stdout/stderr.

## Security Model & Honest Tradeoffs

- **Encrypted at rest, no Apple Keychain popups:** Local secrets use per-entry AES-256-GCM keys (`0o600`) under `~/Library/Application Support/HomeVault/private/`.
- **Signed client verification:** `home-vault-mcp` verifies the parent process's Apple code signature (`codesign`) for Google Antigravity (`EQHXZ8M8AV`), Claude Code (`Q6L2SF6YDW`), and OpenAI Codex (`2DC432GLL2`).
- **Per-entry actions & default-deny hosts:** Every credential explicitly restricts which operations (`browser`, `http`, `cli`, `file`) and hostnames are allowed. Empty host lists deny HTTP and browser login by default. Inline metadata edits cannot widen hosts, actions, or recipients without re-entering the secret.
- **Same-user boundary:** Both ciphertext and per-entry keys live under your macOS user account, so software or backups with read access to both can recover them. Prefer scoped API tokens and keep high-sensitivity accounts (banking, primary email) outside automated vaults.
- **`file` and `cli` actions:** File injection writes plaintext to the target file, and CLI execution exposes the secret to the child process. Only enable them on entries where that behavior is intended.
- **Chrome DevTools:** Remote debugging exposes open Chrome tabs to local processes running as your user. Prefer a separate Chrome profile for agent-assisted logins.

## Running Tests

```bash
python3 -B -m unittest test_private.py test_agents.py test_sharing.py test_reuse.py test_assistant_bridge.py test_local_vault.py test_vault.py test_v3.py
```

## Rebuilding the MCP App UI (Optional)

A pre-built single-file `mcp_app.html` is included. To modify and rebuild it:

```bash
cd mcp-app
npm install
node build.mjs
```

## License

MIT

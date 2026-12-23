# Home Vault — Local Cross-Agent Secret Broker for macOS

Save a password, website login, API token, or Wi-Fi secret **once**—via an inline chat card, local Mac form, or remote iPhone Tailscale link—and let **Google Antigravity**, **Claude Code**, and **OpenAI Codex** reuse it going forward without pasting secrets into chat or fighting Apple Keychain popups.

All three agents share one encrypted local vault under `~/Library/Application Support/HomeVault/private/`.

## Prerequisites (macOS)

Home Vault requires Python 3.10+ with `cryptography`:

```bash
pip3 install cryptography
```

## 1-Click Marketplace Installs

### Claude Code

In Claude Code (2.1.275+), install in one command:

```text
/plugin install home-vault --marketplace kaswani29/home-vault
```

Or via the CLI:

```bash
claude plugin marketplace add kaswani29/home-vault
claude plugin install home-vault@home-vault
```

### OpenAI Codex

```bash
codex plugin marketplace add kaswani29/home-vault
codex plugin add home-vault@home-vault
```

### Google Antigravity

Install directly from this repository (Antigravity loads `plugin.json`, `mcp_config.json`, `skills/`, `rules/`, and `assets/` from the repo root), or copy/clone it into `~/.gemini/config/plugins/home-vault/`.

### All-in-One Local Installer (Optional)

If you also want the standalone `home-vault` CLI in `~/.local/bin/` and want to wire up all three installed agents at once:

```bash
git clone https://github.com/kaswani29/home-vault.git
cd home-vault
pip3 install cryptography
python3 install.py
```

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

- **Encrypted at rest, no Apple Keychain popups:** Local secrets use per-entry AES-256-GCM keys (`0o600`) under `~/Library/Application Support/HomeVault/private/` (overrideable via `HOME_VAULT_DATA_DIR`).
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

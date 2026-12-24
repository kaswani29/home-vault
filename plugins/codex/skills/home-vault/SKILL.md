---
name: home-vault
description: Save passwords, website logins, Wi-Fi passwords, and API tokens once via inline Home Vault UI or remote iPhone link, then reuse them across HTTP/API calls, Chrome browser logins, local config files, and scoped CLI commands without pasting secrets into chat.
---

# Home Vault Workflow

Never ask the user to type or paste a password, API key, or secret directly into chat.

1. **Discover first (`home_vault_find` / `home_vault_list`):**
   - Before asking the user for any credential, call `home_vault_find(host=..., action=...)` to see if an authorized entry already exists.
   - If exactly one matching entry is ready, use it immediately without prompting the user again.
2. **Ask once via Home Vault (`home_vault_save`):**
   - If no matching entry exists, call `home_vault_save(name, kind, host, actions, reason)` with sensible defaults (e.g. `kind="login"`, `actions=["browser"]` for websites; `kind="token"`, `actions=["http"]` for APIs; `kind="password"`, `actions=["file"]` for Wi-Fi/config files).
   - This renders an inline entry card right in the conversation (with a 1-click **Enter on iPhone** option when away from the Mac). Pass `mode="phone"` directly if the user says they are on their phone.
   - Never open private iPhone links yourself; deliver them to the user.
3. **Reuse going forward:**
   - **Website login in Chrome:** `home_vault_browser_login(name, url?)` — fills and submits on owner-pinned hosts (including Shadow DOM apps like Home Assistant). If a CAPTCHA or 2FA challenge appears, stop immediately and let the user complete it in Chrome.
   - **HTTP/REST API calls:** `home_vault_http(name, url, method?, headers?, body?)` — injects auth locally on allowed hosts and returns status + scrubbed response.
   - **Local config / `.env` / USB files:** `home_vault_inject(name, path, placeholder, username_placeholder?, encoding?)` — writes directly to the file without exposing the secret in chat.
   - **Scoped CLI tools (`wrangler`, `gh`, scripts):** `home_vault_exec(name, env_var, command, cwd?)` — runs with a sanitized environment and scrubs stdout/stderr.
   - **Manage / Lock / Unlock:** `home_vault_manage()` opens the Home Vault side-pane / sidebar manager. If the vault is locked in RAM-only mode (e.g., after a Mac reboot), call `home_vault_unlock(mode="local"|"phone")` so the user can unlock once with Touch ID, iPhone Face ID passkey, or passphrase — never ask for their passphrase in chat.
4. **Failure discipline:** Never retry a rejected login automatically. Stop and report the status clearly.

---
name: home-vault
description: Save passwords, website logins, Wi-Fi passwords, and API tokens once via Home Vault (Mac or remote iPhone link), then reuse them across HTTP/API calls, Chrome browser logins, config files, and scoped CLI commands without exposing secrets in chat.
---

Never ask the user to type or paste passwords, API keys, or tokens into chat. Never open private iPhone links yourself, never bypass CAPTCHAs, and never retry rejected logins automatically.

## Preferred workflow (Home Vault MCP tools)

1. **Check existing secrets first:** Call `home_vault_find(host?, action?)` (or `home_vault_list()`). If an authorized entry is ready, use it immediately without asking again.
2. **Save once when missing:** Call `home_vault_save(name, kind?, host?, actions?, reason?, mode?)`.
   - `mode="local"` (default) opens a secure local entry form on the Mac.
   - `mode="phone"` opens a private iPhone Tailscale link when away from the Mac.
3. **Reuse going forward:**
   - **Website login in Chrome:** `home_vault_browser_login(name, url?)`
   - **HTTP/REST APIs:** `home_vault_http(name, url, method?, headers?, body?)`
   - **Config / `.env` / USB files:** `home_vault_inject(name, path, placeholder, username_placeholder?, encoding?)`
   - **Scoped CLI tools (`wrangler`, `gh`, scripts):** `home_vault_exec(name, env_var, command, cwd?)`
   - **Legacy passkey-vault checks (`xfinity`, `github`):** `home_vault_check(service)` / `home_vault_run(name)` / `home_vault_share(name)`

## CLI fallback (if MCP is unavailable)

Use `~/.local/bin/home-vault private save|browser-login|http|inject|exec|status|shared|unshare|delete|lock ...; exit $?` from `/private/tmp` with a non-login shell.

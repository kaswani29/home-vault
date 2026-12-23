---
name: home-vault
description: Save passwords, website logins, Wi-Fi passwords, and API tokens once via Home Vault (Mac form or remote iPhone link), then reuse them across HTTP/API calls, Chrome browser logins, local config files, and scoped CLI commands without exposing secrets in chat.
---

Never ask the user to paste passwords or tokens into chat.

1. Check `home_vault_find(host?, action?)` first. If an authorized credential already exists, reuse it directly.
2. If missing, call `home_vault_save(name, kind?, host?, actions?, reason?, mode?)` (`mode="local"` on Mac or `mode="phone"` for an iPhone Tailscale link).
3. Use `home_vault_browser_login`, `home_vault_http`, `home_vault_inject`, or `home_vault_exec` as needed. Never bypass CAPTCHAs or retry rejected logins automatically.

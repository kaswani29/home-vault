#!/usr/bin/env python3
"""Install Home Vault v3.2 for Google Antigravity, Claude Code, and OpenAI Codex on macOS."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def replace(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        os.fchmod(f.fileno(), mode)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def with_shebang(data: bytes, python_path: str) -> bytes:
    if data.startswith(b"#!"):
        _, _, rest = data.partition(b"\n")
        return f"#!{python_path} -IB\n".encode() + rest
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description="Install Home Vault for Antigravity, Claude Code, and Codex.")
    parser.add_argument("--no-codex-mcp", action="store_true", help="Skip adding [mcp_servers.home_vault] to ~/.codex/config.toml")
    parser.add_argument("--no-claude-mcp", action="store_true", help="Skip registering home-vault in Claude Code CLI")
    args = parser.parse_args()

    if sys.platform != "darwin":
        print("Home Vault currently targets macOS (uses Apple codesign & Chrome DevToolsActivePort).")
        return 1
    if sys.version_info < (3, 10):
        print("Python 3.10+ is required.")
        return 1
    try:
        import cryptography  # noqa: F401
    except ImportError:
        print("Missing dependency: cryptography. Install it first:\n  pip3 install cryptography")
        return 1

    python_path = str(Path(sys.executable).resolve())
    here = Path(__file__).resolve().parent
    root = Path.home() / "Library/Application Support/HomeVault"
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)

    db = root / "private/vault.json"
    before = hashlib.sha256(db.read_bytes()).digest() if db.exists() else None

    shebang_files = {"assistant_bridge.py", "private_vault.py", "home-vault.py", "ram_session.py"}
    exec_files = {"assistant_bridge.py", "home-vault.py", "ram_session.py"}
    core_files = (
        "local_vault.py",
        "local_save.html",
        "ram_session.py",
        "unlock.html",
        "mcp_app.html",
        "assistant_bridge.py",
        "private_vault.py",
        "private_v2.html",
        "sharing.py",
        "capabilities.py",
        "chat_gate.py",
        "home-vault.py",
        "SessionCLI.c",
        "SHARING.md",
        "README.md",
    )
    for name in core_files:
        src = here / name
        if not src.exists():
            continue
        raw = src.read_bytes()
        if name in shebang_files:
            raw = with_shebang(raw, python_path)
        replace(root / name, raw, 0o700 if name in exec_files else 0o600)

    # Optionally compile SessionCLI native fast-path launcher if a C compiler is available.
    cli_target = root / "home-vault.py"
    cc = shutil.which("cc") or shutil.which("clang")
    if cc and (root / "SessionCLI.c").exists():
        built = root / "SessionCLI"
        res = subprocess.run([cc, "-O2", "-Wall", str(root / "SessionCLI.c"), "-o", str(built)],
                             capture_output=True)
        if res.returncode == 0 and built.exists():
            os.chmod(built, 0o700)
            cli_target = built

    # Create ~/.local/bin symlinks
    local_bin = Path.home() / ".local/bin"
    local_bin.mkdir(parents=True, exist_ok=True)
    for link_name, target in (("home-vault", cli_target), ("home-vault-mcp", root / "assistant_bridge.py")):
        link = local_bin / link_name
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(target)

    # 1. Google Antigravity plugin (~/.gemini/config/plugins/home-vault/)
    agy_src = here / "plugins/antigravity"
    agy_dst = Path.home() / ".gemini/config/plugins/home-vault"
    if agy_src.is_dir():
        for src in agy_src.rglob("*"):
            if src.is_file():
                rel = src.relative_to(agy_src)
                replace(agy_dst / rel, src.read_bytes(), 0o755 if rel.parts[0] == "bin" else 0o644)
        print("Installed Antigravity plugin:", agy_dst)

    # 2. Claude Code plugin (~/.claude/plugins/home-vault/) + MCP registration
    claude_src = here / "plugins/claude-code"
    claude_dst = Path.home() / ".claude/plugins/home-vault"
    if claude_src.is_dir():
        for src in claude_src.rglob("*"):
            if src.is_file():
                rel = src.relative_to(claude_src)
                replace(claude_dst / rel, src.read_bytes(), 0o644)
        print("Installed Claude Code plugin:", claude_dst)
    claude_bin = shutil.which("claude")
    if claude_bin and not args.no_claude_mcp:
        subprocess.run([claude_bin, "mcp", "add", "-s", "user", "home-vault", str(local_bin / "home-vault-mcp")],
                       capture_output=True)
        print("Registered home-vault MCP server in Claude Code.")

    # 3. OpenAI Codex skill + ~/.codex/config.toml MCP server
    codex_skill_src = here / "plugins/codex/skills/home-vault/SKILL.md"
    codex_skill_dst = Path.home() / ".codex/skills/home-vault/SKILL.md"
    if codex_skill_src.exists():
        replace(codex_skill_dst, codex_skill_src.read_bytes(), 0o600)
        print("Installed Codex skill:", codex_skill_dst)
    codex_cfg = Path.home() / ".codex/config.toml"
    if not args.no_codex_mcp and codex_cfg.parent.exists():
        existing = codex_cfg.read_text() if codex_cfg.exists() else ""
        if "[mcp_servers.home_vault]" not in existing:
            block = (
                f'\n[mcp_servers.home_vault]\n'
                f'command = "{local_bin / "home-vault-mcp"}"\n'
                f'args = []\n'
                f'startup_timeout_sec = 15\n'
                f'tool_timeout_sec = 120\n'
            )
            codex_cfg.write_text((existing.rstrip() + "\n" + block).lstrip("\n"))
            print("Registered [mcp_servers.home_vault] in", codex_cfg)

    if before is not None:
        assert hashlib.sha256(db.read_bytes()).digest() == before, "Existing vault.json changed unexpectedly!"
        print("Existing vault.json preserved unchanged.")
    print("Home Vault v3.2 installed cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

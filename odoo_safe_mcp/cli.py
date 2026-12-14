"""
Command line entry point.

  odoo-safe-mcp            run the MCP server over stdio (what Claude Desktop / Cursor launch)
  odoo-safe-mcp doctor     check configuration, connectivity, permissions and Pro Guard status
  odoo-safe-mcp init       interactive setup that writes the Claude Desktop / Cursor config
  odoo-safe-mcp --version
"""

from __future__ import annotations

import asyncio
import getpass
import json
import os
import re
import shutil
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse, urlunparse

from dotenv import load_dotenv

from odoo_safe_mcp import __version__
from odoo_safe_mcp.config import Config, bool_flag_was_coerced, get_config, localhost_warning, pii_mode_was_coerced, sanitize_error
from odoo_safe_mcp.guard import GuardClient
from odoo_safe_mcp.odoo import OdooClient, open_client
from odoo_safe_mcp.trust import trusted_keys

OK, WARN, FAIL = "✅", "⚠️ ", "❌"
SERVER_NAME = "odoo"

USAGE = f"""odoo-safe-mcp v{__version__} — AI firewall & MCP server for Odoo ERP

Usage:
  odoo-safe-mcp           Run the MCP server (stdio)
  odoo-safe-mcp doctor    Diagnose configuration, Odoo access and Pro Guard
  odoo-safe-mcp status    Show active profile, pending approvals and Guard status
  odoo-safe-mcp init      Guided setup for Claude Desktop / Cursor (--name <alias>)
  odoo-safe-mcp --version

Environment:
  ODOO_URL, ODOO_DB, ODOO_USERNAME, ODOO_API_KEY   Odoo access (use a least-privilege bot user)
  ODOO_DRY_RUN=true                                Simulate writes, never touch Odoo
  ODOO_SAFE_GUARD_KEY                              Pro Guard licence (approvals, audit, kill-switch)
  ODOO_PII_MODE                                    GDPR PII shield on reads: off | mask | strict
  ODOO_ALLOWED_COMPANY_IDS                         Comma-separated company IDs to enforce in context
  ODOO_DRAFT_MAX_AMOUNT                            Max draft total before requiring human approval
  ODOO_APPROVAL_WAIT_SECONDS                       Wait inline for an approval (default 25)
  ODOO_GUARD_URL, ODOO_GUARD_PUBLIC_KEYS           Self-hosted Guard only
"""


def _print(line: str = "") -> None:
    try:
        print(line)
    except UnicodeEncodeError:  # legacy Windows consoles
        print(line.encode("ascii", "replace").decode("ascii"))


# --- doctor -----------------------------------------------------------------------------------------

async def run_doctor(cfg: Config) -> int:
    failures = 0

    def report(status: str, text: str) -> None:
        nonlocal failures
        if status == FAIL:
            failures += 1
        _print(f"{status} {text}")

    _print(f"odoo-safe-mcp v{__version__} — doctor\n")
    missing = [name for name, value in (("ODOO_URL", cfg.url), ("ODOO_DB", cfg.db), ("ODOO_USERNAME", cfg.username), ("ODOO_API_KEY", cfg.api_key)) if not value]
    if missing:
        report(FAIL, f"Missing configuration: {', '.join(missing)}")
        return 1
    report(OK, f"Config: {cfg.url} · db '{cfg.db}' · user '{cfg.username}'")
    warning = localhost_warning(cfg.url)
    if warning:
        report(WARN, warning)

    async with open_client(cfg) as client:
        odoo = OdooClient(cfg, client)
        try:
            start = time.perf_counter()
            info = await odoo.version()
            report(OK, f"Odoo {info.get('server_version')} reachable ({(time.perf_counter() - start) * 1000:.0f} ms)")
        except Exception as exc:
            report(FAIL, f"Cannot reach Odoo at {cfg.url}: {sanitize_error(str(exc), cfg)}")
            return failures
        try:
            uid = await odoo.uid()
            report(OK, f"Authenticated as uid {uid}")
        except Exception as exc:
            report(FAIL, f"Authentication failed: {sanitize_error(str(exc), cfg)}")
            major = (info.get("server_version_info") or [0])[0]
            if isinstance(major, int) and major >= 20:
                report(WARN, "Odoo 20+ only accepts API keys with the RPC scope over RPC: create the key with scope 'RPC' (an MCP-scoped key will not work).")
            return failures
        try:
            me = await odoo.execute("res.users", "read", [[uid]], {"fields": ["email"]})
            if me and me[0].get("email"):
                report(OK, "AI user has an email (needed for Chatter audit notes)")
            else:
                report(WARN, "AI user has no email: Odoo will refuse the Chatter audit notes. Set one in Settings → Users.")
        except Exception:
            pass
        try:
            await odoo.execute("ir.config_parameter", "search_count", [[]], {})
            report(WARN, "This user can read system parameters (administrator rights). Create a dedicated bot user with only the business rights the agent needs.")
        except Exception:
            report(OK, "Least privilege: the user cannot read system parameters")

        # Check Odoo 18/19+ API key expiration proactively (non-admin keys expire every 90 days by default)
        try:
            from datetime import datetime, timezone

            ak_rows = await odoo.execute(
                "res.users.apikeys",
                "search_read",
                [[["user_id", "=", uid]]],
                {"fields": ["name", "expiration_date"], "limit": 10},
            )
            soonest_days = None
            for row in ak_rows or []:
                exp = row.get("expiration_date")
                if isinstance(exp, str) and exp.strip():
                    try:
                        exp_dt = datetime.fromisoformat(exp.strip().replace("Z", "+00:00"))
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                        delta_days = (exp_dt - datetime.now(timezone.utc)).total_seconds() / 86400.0
                        if soonest_days is None or delta_days < soonest_days:
                            soonest_days = delta_days
                    except ValueError:
                        continue
            if soonest_days is not None and soonest_days <= 0:
                report(WARN, "An Odoo API key for this user is expired: regenerate it before production fails.")
            elif soonest_days is not None and soonest_days <= 14:
                report(WARN, f"Odoo API key expires in {soonest_days:.0f} day(s): schedule key rotation.")
        except Exception:
            major = (info.get("server_version_info") or [0])[0]
            if isinstance(major, int) and major >= 18:
                report(OK, "Tip (Odoo 18+): non-admin API keys expire after 90 days by default; rotate periodically.")

        if cfg.dry_run:
            report(OK, "Dry-run active: writes are simulated, Odoo is never modified")
        if pii_mode_was_coerced(os.getenv("ODOO_PII_MODE", "")):
            report(
                WARN,
                f"ODOO_PII_MODE={os.getenv('ODOO_PII_MODE', '')!r} is not off|mask|strict: the shield runs in "
                f"'{cfg.pii_mode}' (fail-closed). Fix the value to silence this warning.",
            )
        elif cfg.pii_mode != "off":
            report(OK, f"GDPR PII shield: {cfg.pii_mode}")
        if bool_flag_was_coerced(os.getenv("ODOO_DRY_RUN", "")):
            report(WARN, f"ODOO_DRY_RUN={os.getenv('ODOO_DRY_RUN', '')!r} is not true/false: dry-run stays ON (fail-closed).")
        if cfg.allowed_company_ids == (-1,):
            report(
                FAIL,
                f"ODOO_ALLOWED_COMPANY_IDS={os.getenv('ODOO_ALLOWED_COMPANY_IDS', '')!r} has no valid company id: every call "
                "will be refused (fail-closed). Use numeric ids, e.g. ODOO_ALLOWED_COMPANY_IDS=1,3",
            )
        elif cfg.allowed_company_ids:
            report(OK, f"Multi-company lock: allowed_company_ids={list(cfg.allowed_company_ids)}")
        if cfg.draft_max_amount is not None:
            report(OK, f"Draft threshold: drafts > {cfg.draft_max_amount:.2f} escalate for approval")
        if not cfg.has_pro:
            report(OK, "Community tier: read-only (set ODOO_SAFE_GUARD_KEY for approvals and audit)")
        else:
            guard = GuardClient(cfg, client)
            try:
                lic = await guard.license()
                report(OK, f"Pro Guard: plan {lic.get('plan')} · {len(lic.get('databases') or [])}/{lic.get('max_databases')} databases")
                channels = [name for name, on in (lic.get("approval_channels") or {}).items() if on]
                report(OK if channels else FAIL, f"Approval channels: {', '.join(channels) or 'none — connect Slack, Teams or Telegram in the portal'}")
                if lic.get("writes_paused"):
                    report(WARN, "Kill-switch is ON: all AI writes are paused")
            except Exception as exc:
                report(FAIL, f"Pro Guard: {sanitize_error(str(exc), cfg)}")
            pinned = trusted_keys()
            try:
                published = {k["kid"]: k["public_key"] for k in (await guard.keys()).get("keys", [])}
                matching = [kid for kid, key in published.items() if pinned.get(kid) == key]
                report(OK if matching else FAIL, "Guard signing key verified" if matching else "Guard signing key does not match the keys pinned in this client: approvals will be refused")
            except Exception as exc:
                report(FAIL, f"Could not fetch Guard signing keys: {sanitize_error(str(exc), cfg)}")

    try:
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
        probe = cfg.state_dir / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        report(OK, f"State directory writable: {cfg.state_dir}")
    except OSError as exc:
        report(FAIL, f"State directory not writable ({cfg.state_dir}): {exc}")

    _print("\nAll checks passed." if not failures else f"\n{failures} check(s) failed.")
    return 1 if failures else 0


# --- init -------------------------------------------------------------------------------------------

def normalize_url(url: str) -> str:
    """Strip trailing slashes and replace localhost by 127.0.0.1 (20x faster on Windows)."""
    parsed = urlparse(url.strip().rstrip("/"))
    if (parsed.hostname or "").lower() == "localhost":
        netloc = "127.0.0.1" + (f":{parsed.port}" if parsed.port else "")
        parsed = parsed._replace(netloc=netloc)
    return urlunparse(parsed)


def client_config_paths() -> Dict[str, Path]:
    home = Path.home()
    if sys.platform == "win32":
        claude = Path(os.getenv("APPDATA", home / "AppData" / "Roaming")) / "Claude" / "claude_desktop_config.json"
    elif sys.platform == "darwin":
        claude = home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    else:
        claude = home / ".config" / "Claude" / "claude_desktop_config.json"
    return {"Claude Desktop": claude, "Cursor": home / ".cursor" / "mcp.json"}


def server_entry(env: Dict[str, str]) -> Dict[str, Any]:
    clean_env = {k: v for k, v in env.items() if v}
    uvx_bin = shutil.which("uvx")
    if uvx_bin:
        return {"command": uvx_bin, "args": [f"odoo-safe-mcp@{__version__}"], "env": clean_env}
    cli_bin = shutil.which("odoo-safe-mcp")
    if cli_bin:
        return {"command": cli_bin, "args": [], "env": clean_env}
    return {"command": sys.executable, "args": ["-m", "odoo_safe_mcp.cli"], "env": clean_env}


def merge_mcp_config(existing: Dict[str, Any], name: str, entry: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(existing or {})
    servers = dict(merged.get("mcpServers") or {})
    previous = servers.get(name)
    if isinstance(previous, dict) and isinstance(previous.get("env"), dict) and isinstance(entry.get("env"), dict):
        # Re-running init (e.g. to rotate the API key) must not silently drop extra settings such as
        # ODOO_PII_MODE=strict or ODOO_DRAFT_MAX_AMOUNT: keep them, the new answers win.
        entry = {**entry, "env": {**previous["env"], **{k: v for k, v in entry["env"].items() if v != "" or k not in previous["env"]}}}
    servers[name] = entry
    merged["mcpServers"] = servers
    return merged


class ClientConfigError(ValueError):
    pass


def _load_client_json(path: Path) -> Dict[str, Any]:
    """Read an MCP client config written by Notepad / PowerShell (UTF-8 BOM) or with // comments and trailing commas."""
    text = path.read_text(encoding="utf-8-sig")
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        stripped = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*[\s\S]*?\*/', lambda m: m.group(1) or "", text)
        stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ClientConfigError(f"{path} is not valid JSON (line {exc.lineno}): fix or rename it, then run init again.") from exc
    if not isinstance(data, dict):
        raise ClientConfigError(f"{path} does not contain a JSON object.")
    return data


def write_client_config(path: Path, name: str, entry: Dict[str, Any]) -> Optional[Path]:
    """Merge our server into an MCP client config, keeping a timestamped backup. Returns the backup path."""
    existing: Dict[str, Any] = {}
    backup = None
    if path.exists():
        existing = _load_client_json(path)
        backup = path.with_name(f"{path.name}.bak-{time.strftime('%Y%m%d-%H%M%S')}")
        shutil.copy2(path, backup)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(merge_mcp_config(existing, name, entry), indent=2, ensure_ascii=False), encoding="utf-8")
    return backup


async def run_status(cfg: Config) -> int:
    from odoo_safe_mcp.pending import PendingStore
    from odoo_safe_mcp.server import _tenant_scope

    _print(f"odoo-safe-mcp v{__version__} — status\n")
    _print(f"Target:      {cfg.url or '(unset)'} · db={cfg.db or '(unset)'} · user={cfg.username or '(unset)'}")
    _print(f"Policy:      pii_mode={cfg.pii_mode} · dry_run={cfg.dry_run} · draft_max_amount={cfg.draft_max_amount} · companies={list(cfg.allowed_company_ids)}")
    pending_items = PendingStore(cfg.state_dir).list_pending(expected_scope=_tenant_scope(cfg))
    _print(f"Local queue: {len(pending_items)} pending approval(s) in {cfg.state_dir}")
    if not cfg.has_pro:
        _print("Guard plan:  Community (no ODOO_SAFE_GUARD_KEY set)")
        return 0
    async with open_client(cfg) as client:
        guard = GuardClient(cfg, client)
        try:
            lic = await guard.license()
            dbs = lic.get("databases") or []
            channels = [name for name, on in (lic.get("approval_channels") or {}).items() if on]
            _print(
                f"Guard plan:  {lic.get('plan')} ({lic.get('status')}) · {len(dbs)}/{lic.get('max_databases')} DBs {dbs} · "
                f"channels={channels} · writes_paused={bool(lic.get('writes_paused'))}"
            )
            return 0
        except Exception as exc:
            _print(f"{FAIL} Guard status error: {sanitize_error(str(exc), cfg)}")
            return 1


def run_init(
    ask: Callable[[str], str] = input,
    ask_secret: Callable[[str], str] = getpass.getpass,
    server_name: Optional[str] = None,
) -> int:
    _print(f"odoo-safe-mcp v{__version__} — setup\n")
    _print("Tip: create a dedicated Odoo user for the AI (e.g. 'ai-bot') with only the rights it needs,")
    _print("then generate an API key for it in Preferences → Account Security.\n")
    env = {
        "ODOO_URL": normalize_url(ask("Odoo URL (e.g. https://mycompany.odoo.com): ")),
        "ODOO_DB": ask("Database name: ").strip(),
        "ODOO_USERNAME": ask("Login of the AI user: ").strip(),
        "ODOO_API_KEY": ask_secret("API key (hidden): ").strip(),
        "ODOO_SAFE_GUARD_KEY": ask_secret("Pro Guard licence (optional, Enter to skip): ").strip(),
    }
    chosen_name = (server_name or "").strip() or SERVER_NAME
    if chosen_name != SERVER_NAME:
        env["ODOO_SAFE_STATE_DIR"] = str(Path.home() / ".odoo-safe-mcp" / chosen_name)

    cfg = replace(get_config(), url=env["ODOO_URL"], db=env["ODOO_DB"], username=env["ODOO_USERNAME"], api_key=env["ODOO_API_KEY"], guard_key=env["ODOO_SAFE_GUARD_KEY"])
    _print("")
    if asyncio.run(run_doctor(cfg)) and ask("\nSome checks failed. Save the configuration anyway? [y/N] ").strip().lower() != "y":
        return 1

    entry = server_entry(env)
    if entry["command"] == sys.executable:
        _print(f"{WARN} 'uvx' was not found on PATH; configured Python executable ({sys.executable}) instead.")
    _print("")
    for client, path in client_config_paths().items():
        if ask(f"Add '{chosen_name}' to {client} ({path})? [Y/n] ").strip().lower() in ("", "y", "yes", "s", "si", "sí"):
            try:
                backup = write_client_config(path, chosen_name, entry)
            except (ClientConfigError, OSError) as exc:
                _print(f"{FAIL} {client} not configured: {exc}")
                continue
            _print(f"{OK} {client} configured ({chosen_name})" + (f" (backup: {backup.name})" if backup else ""))
    _print("\nRestart your AI client and ask: \"How many customers do we have in Odoo?\"")
    return 0


# --- main -------------------------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> None:
    load_dotenv()
    argv = sys.argv[1:] if argv is None else argv
    command = argv[0].lower() if argv else ""
    if command in ("--version", "-v", "version"):
        _print(f"odoo-safe-mcp v{__version__}")
        return
    if command in ("--help", "-h", "help"):
        _print(USAGE)
        return
    if command == "doctor":
        sys.exit(asyncio.run(run_doctor(get_config())))
    if command == "status":
        sys.exit(asyncio.run(run_status(get_config())))
    if command == "init":
        alias = None
        if len(argv) >= 3 and argv[1] in ("--name", "-n"):
            alias = argv[2]
        elif len(argv) >= 2 and argv[1].startswith("--name="):
            alias = argv[1].split("=", 1)[1]
        sys.exit(run_init(server_name=alias))
    if command:
        _print(USAGE)
        sys.exit(2)

    from odoo_safe_mcp.server import mcp_server

    mcp_server.run(transport="stdio")


if __name__ == "__main__":  # pragma: no cover
    main()

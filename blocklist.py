# blocklist.py
"""
Local IP blocklist management.
  - JSON-backed persistent blocklist
  - Auto-export as Windows Firewall / iptables rule recommendations
"""
import json
import os
from datetime import datetime

_BLOCKLIST_FILE = "blocklist.json"
_blocklist: dict = {}


def _load():
    global _blocklist
    if os.path.exists(_BLOCKLIST_FILE):
        try:
            with open(_BLOCKLIST_FILE, "r") as f:
                _blocklist = json.load(f)
        except Exception:
            _blocklist = {}


def _save():
    try:
        with open(_BLOCKLIST_FILE, "w") as f:
            json.dump(_blocklist, f, indent=2)
    except Exception:
        pass


def add_to_blocklist(ip: str, reason: str = ""):
    """Add an IP to the persistent blocklist."""
    _load()
    if ip not in _blocklist:
        _blocklist[ip] = {
            "added_at": datetime.now().isoformat(),
            "reason":   reason,
        }
        _save()
        print(f"[BLOCKLIST] Added {ip}: {reason}")


def is_blocked(ip: str) -> bool:
    """Check if an IP is in the blocklist."""
    _load()
    return ip in _blocklist


def get_blocklist() -> dict:
    """Return the full blocklist dict."""
    _load()
    return dict(_blocklist)


def remove_from_blocklist(ip: str):
    """Remove an IP from the blocklist."""
    _load()
    if ip in _blocklist:
        del _blocklist[ip]
        _save()


def export_firewall_rules(output_path: str = "firewall_rules.txt"):
    """
    Export the blocklist as copy-paste-ready firewall rules.
    Generates both Windows netsh and Linux iptables commands.
    """
    _load()
    lines = [
        "# ─── Log Analyser — Firewall Block Rules ───────────────────────────────────",
        f"# Generated: {datetime.now().isoformat()}",
        f"# Total blocked IPs: {len(_blocklist)}",
        "",
        "# ── Windows Firewall (run as Administrator) ───────────────────────────────",
    ]
    for ip, info in _blocklist.items():
        lines.append(
            f'netsh advfirewall firewall add rule name="Block {ip}" '
            f'dir=in action=block remoteip={ip}  '
            f'# {info.get("reason","")}'
        )

    lines += ["", "# ── Linux iptables ───────────────────────────────────────────────────────"]
    for ip in _blocklist:
        lines.append(f"iptables -A INPUT -s {ip} -j DROP")

    with open(output_path, "w") as f:
        f.write("\n".join(lines))
    print(f"[BLOCKLIST] Firewall rules exported → {output_path}")
    return output_path

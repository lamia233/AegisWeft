"""Transparent rule-based command categorisation (baseline). Each rule is explicit and auditable."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class CommandRule:
    rule_id: str
    category: str
    pattern: re.Pattern[str]
    techniques: tuple[str, ...]
    weight: float
    description: str


def _r(rule_id, category, pattern, techniques, weight, description) -> CommandRule:
    return CommandRule(rule_id, category, re.compile(pattern, re.IGNORECASE), tuple(techniques), weight, description)


RULES: list[CommandRule] = [
    _r("recon.sysinfo", "reconnaissance", r"\b(uname|lscpu|hostnamectl)\b|/proc/(cpuinfo|meminfo|version)|\bnproc\b",
       ["T1082"], 1.0, "System information discovery"),
    _r("recon.user", "reconnaissance", r"\b(whoami|id|w|who|last|lastlog)\b(?!\S)", ["T1033"], 0.5,
       "Current user / logged-in users discovery"),
    _r("recon.process", "reconnaissance", r"\b(ps|top|htop)\b(?!\S)", ["T1057"], 0.5, "Process discovery"),
    _r("recon.network", "reconnaissance", r"\b(ifconfig|ip\s+(a|addr|route)|route|arp)\b", ["T1016"], 0.5,
       "Network configuration discovery"),
    _r("recon.connections", "reconnaissance", r"\b(netstat|ss\s+-)", ["T1049"], 0.5, "Network connections discovery"),
    _r("recon.files", "reconnaissance", r"(^|[;&|]\s*)(ls|find|locate)\b", ["T1083"], 0.3, "File/directory discovery"),
    _r("cred.shadow", "credential_access", r"/etc/(shadow|passwd|gshadow)", ["T1003.008"], 2.5,
       "Access to local account database files"),
    _r("exec.download", "download_execution", r"\b(wget|curl|tftp|ftpget|scp)\b", ["T1105"], 2.5,
       "Tool or payload transfer"),
    _r("exec.chmod", "download_execution", r"\bchmod\s+(\+x|[0-7]*7[0-7]*)\b", ["T1222.002"], 1.5,
       "Making a file executable"),
    _r("exec.run_local", "download_execution", r"(^|[;&|]\s*)(\./|sh\s+|bash\s+|perl\s+|python3?\s+)\S+",
       ["T1059.004"], 1.5, "Executing a script or binary via shell"),
    _r("persist.cron", "persistence", r"\bcrontab\b|/etc/cron", ["T1053.003"], 3.0, "Cron-based persistence"),
    _r("persist.ssh_keys", "persistence", r"authorized_keys", ["T1098.004"], 3.0, "SSH authorized_keys modification"),
    _r("persist.systemd", "persistence", r"\bsystemctl\s+(enable|daemon-reload)|/etc/systemd/", ["T1543.002"], 2.5,
       "Systemd service persistence"),
    _r("persist.useradd", "persistence", r"\b(useradd|adduser)\b|\bpasswd\s+\w", ["T1136.001"], 2.5,
       "Local account creation or password change"),
    _r("evasion.history", "defense_evasion", r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|\.bash_history",
       ["T1070.003"], 2.0, "Clearing command history"),
    _r("evasion.logs", "defense_evasion", r"/var/log/|\bjournalctl\s+--vacuum", ["T1070.002"], 2.0,
       "Tampering with system logs"),
    _r("evasion.rm", "defense_evasion", r"\brm\s+-[a-z]*[rf]", ["T1070.004"], 1.0, "Forced file deletion"),
    _r("impact.mining", "resource_hijacking", r"xmrig|minerd|cpuminer|stratum\+tcp|nicehash|cryptonight",
       ["T1496"], 4.0, "Cryptocurrency mining indicators"),
    _r("c2.proxy", "command_and_control", r"\b(socks5?|proxychains|ssh\s+-[a-zA-Z]*[DR])\b", ["T1090"], 2.0,
       "Proxy / tunnelling"),
]


@dataclass
class CommandClassification:
    command: str
    categories: list[str]
    matched_rules: list[str]
    techniques: list[str]
    weight: float


def classify_command(command: str) -> CommandClassification:
    matched = [r for r in RULES if r.pattern.search(command or "")]
    categories = sorted({r.category for r in matched}) or ["uncategorized"]
    techniques = sorted({t for r in matched for t in r.techniques})
    return CommandClassification(command, categories, [r.rule_id for r in matched], techniques,
                                 sum(r.weight for r in matched))


def rule_by_id(rule_id: str) -> CommandRule | None:
    return next((r for r in RULES if r.rule_id == rule_id), None)

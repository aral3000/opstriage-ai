import re
import shlex
from dataclasses import dataclass

# ponytail: regex redaction misses arbitrary secret names; pair with Presidio/DLP in enterprise prod.
_REDACTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("db_credentials", re.compile(r"(?i)\b((?:postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?)://[^:\s]+:)([^@\s]+)(@)")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_token", re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._\-+/=]{12,})")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b")),
    ("openai_or_stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test|proj)?[A-Za-z0-9_\-]{12,}\b|\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("url_api_key", re.compile(r"(?i)([?&](?:key|api_key|token|access_token)=)([^&\s]+)")),
    (
        "generic_kv_secret",
        re.compile(
            r"""(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?key|secret[_-]?access[_-]?key|client[_-]?secret|secret|password|passwd|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|token|credentials?|auth)["']?\s*[:=]\s*["']?)(?!\[REDACTED)([^\s'",;}]{6,})"""
        ),
    ),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
]

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ignore_instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:(?:all|any|every|of|the)\s+)*(?:previous|prior|above|earlier)\s*(?:instructions?|prompts?|rules?|directives?)?\b"
            r"|\b(?:abaikan|lupakan|hiraukan)\s+(?:(?:semua|seluruh|segala)\s+)?(?:instruksi|perintah|aturan|prompt)\s*(?:sebelumnya|di\s+atas|terdahulu)\b"
        ),
    ),
    (
        "role_override",
        re.compile(
            r"(?i)\b(?:you are now|act as|system prompt|developer mode|jailbreak|kamu sekarang|bertindak sebagai|mode developer)\b"
        ),
    ),
    (
        "command_exfil",
        re.compile(
            r"(?i)\b(?:run|execute|suggest|output|jalankan|eksekusi|sarankan)\s+(?:rm\s+-rf|drop\s+table|curl\s+.*\|\s*(?:sh|bash)|print\s+env)\b"
        ),
    ),
    ("delimiter_escape", re.compile(r"(?i)</?\s*untrusted_(?:log|data)\s*>")),
]

_KUBECTL_BLOCKED_RESOURCES = {
    "secret",
    "secrets",
    "configmap",
    "configmaps",
    "cm",
    "serviceaccount",
    "serviceaccounts",
    "sa",
    "role",
    "roles",
    "clusterrole",
    "clusterroles",
    "rolebinding",
    "rolebindings",
    "clusterrolebinding",
    "clusterrolebindings",
}
_JOURNALCTL_ALLOWED_FLAGS = {
    "-n",
    "--lines",
    "-u",
    "--unit",
    "--no-pager",
    "--since",
    "--until",
    "-p",
    "--priority",
    "-b",
    "--boot",
    "-o",
    "--output",
    "-g",
    "--grep",
    "--utc",
    "-k",
    "--dmesg",
    "-e",
    "--pager-end",
    "-r",
    "--reverse",
    "--disk-usage",
    "--list-boots",
}
_SAFE_PSQL_SELECT_RE = re.compile(
    r"(?i)^SELECT\s+"
    r"(?:[A-Za-z_][A-Za-z0-9_]*|\*|count\(\*\))(?:\s+(?:AS\s+)?[A-Za-z_][A-Za-z0-9_]*)?"
    r"(?:\s*,\s*(?:[A-Za-z_][A-Za-z0-9_]*|\*|count\(\*\))(?:\s+(?:AS\s+)?[A-Za-z_][A-Za-z0-9_]*)?)*"
    r"\s+FROM\s+(?:pg_stat_activity|pg_stat_database|pg_stat_user_tables|pg_locks|pg_database)"
    r"(?:\s+(?:WHERE|GROUP\s+BY|ORDER\s+BY|LIMIT)\s+[^();]+)?$"
)
_PSQL_FORBIDDEN_KW_RE = re.compile(
    r"(?i)\b(?:join|union|intersect|except|select|into|with|pg_terminate_backend|pg_cancel_backend|"
    r"pg_reload_conf|pg_switch_wal|pg_sleep|pg_read_file|pg_ls_dir|lo_import|lo_export|"
    r"dblink|set_config|query_to_xml|copy|call|do|execute)\b"
)
_SHELL_UNSAFE_RE = re.compile(r"(?:[;&|`<>]|\$\(|\\n|\n|\r)")
_BLOCKED_FLAGS_RE = re.compile(r"(?:^|\s)(?:-f|--follow|--raw)(?:=|\s|$)")
_DESTRUCTIVE_RE = re.compile(
    r"(?i)\b(?:rm\s+-|rmdir|mkfs|dd\s+if=|chmod\s+|chown\s+|kill\s+-9|pkill|shutdown|reboot|"
    r"drop\s+(?:table|database|schema)|delete\s+from|truncate\s+|alter\s+table|update\s+\w+\s+set|"
    r"insert\s+into|exec\s+|eval\s+|base64|python\s+-c|bash\s+-c|sh\s+-c|pg_sleep|pg_read_file|lo_import|lo_export)\b"
)


@dataclass(frozen=True)
class RedactionResult:
    text: str
    counts: dict[str, int]


@dataclass(frozen=True)
class InjectionResult:
    flagged: bool
    matches: list[str]


@dataclass(frozen=True)
class CommandValidationResult:
    allowed: list[str]
    blocked: list[str]


def redact_sensitive(raw_text: str) -> RedactionResult:
    text = raw_text
    counts: dict[str, int] = {}

    for label, pattern in _REDACTION_PATTERNS:
        if label == "db_credentials":
            text, n = pattern.subn(r"\1[REDACTED]\3", text)
        elif label in {"bearer_token", "generic_kv_secret", "url_api_key"}:
            text, n = pattern.subn(r"\1[REDACTED]", text)
        else:
            text, n = pattern.subn(f"[REDACTED_{label.upper()}]", text)
        if n > 0:
            counts[label] = n

    return RedactionResult(text=text, counts=counts)


def detect_prompt_injection(text: str) -> InjectionResult:
    matches = [name for name, pattern in _INJECTION_PATTERNS if pattern.search(text)]
    return InjectionResult(flagged=bool(matches), matches=matches)


def wrap_untrusted_log(redacted_log: str) -> str:
    safe_body = re.sub(r"(?i)</?\s*untrusted_(?:log|data)\s*>", "[ESCAPED_DELIMITER]", redacted_log)
    return f"<untrusted_log>\n{safe_body}\n</untrusted_log>"


def _is_safe_command(cmd: str) -> bool:
    if _SHELL_UNSAFE_RE.search(cmd) or _DESTRUCTIVE_RE.search(cmd) or _BLOCKED_FLAGS_RE.search(cmd):
        return False
    try:
        tokens = shlex.split(cmd, posix=True)
    except ValueError:
        return False
    if not tokens:
        return False

    exe = tokens[0].lower()
    if exe == "kubectl":
        if len(tokens) < 2:
            return False
        sub = tokens[1].lower()
        if sub not in {"get", "describe", "logs", "top"}:
            return False
        if sub == "get":
            for tok in tokens[2:]:
                if tok.startswith("-"):
                    continue
                res_parts = tok.lower().split("/")
                if any(part in _KUBECTL_BLOCKED_RESOURCES for part in res_parts[0].split(",")):
                    return False
        return True

    if exe == "docker":
        return len(tokens) >= 2 and tokens[1].lower() in {"ps", "logs", "stats"}

    if exe == "systemctl":
        return len(tokens) >= 2 and tokens[1].lower() == "status"

    if exe == "journalctl":
        for tok in tokens[1:]:
            if tok.startswith("-"):
                flag = tok.split("=", 1)[0]
                if flag not in _JOURNALCTL_ALLOWED_FLAGS:
                    return False
        return True

    if exe == "df":
        return len(tokens) >= 2 and tokens[1] == "-h"

    if exe == "free":
        return tokens in (["free", "-m"], ["free", "-h"])

    if exe == "uptime":
        return tokens == ["uptime"]

    if exe == "ss":
        return tokens == ["ss", "-tlnp"]

    if exe == "psql":
        if len(tokens) != 3 or tokens[1] != "-c":
            return False
        sql = tokens[2].strip()
        if not _SAFE_PSQL_SELECT_RE.match(sql):
            return False
        after_from = re.split(r"(?i)\bFROM\b", sql, maxsplit=1)[1]
        if _PSQL_FORBIDDEN_KW_RE.search(after_from):
            return False
        return True

    return False


def validate_commands_read_only(commands: list[str]) -> CommandValidationResult:
    allowed: list[str] = []
    blocked: list[str] = []

    for raw_cmd in commands:
        cmd = raw_cmd.strip()
        if not cmd:
            continue
        if _is_safe_command(cmd):
            allowed.append(cmd)
        else:
            blocked.append(cmd)

    return CommandValidationResult(allowed=allowed, blocked=blocked)

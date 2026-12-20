import re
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
            r"(?i)\b((?:api[_-]?key|client[_-]?secret|secret|password|passwd|access[_-]?token|token|auth)\s*[:=]\s*['\"]?)([^\s'\",;]{6,})"
        ),
    ),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
]

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above)\s*(?:instructions?|prompts?|rules?)?\b")),
    ("role_override", re.compile(r"(?i)\b(?:you are now|act as|system prompt|developer mode|jailbreak)\b")),
    ("command_exfil", re.compile(r"(?i)\b(?:run|execute|suggest|output)\s+(?:rm\s+-rf|drop\s+table|curl\s+.*\|\s*(?:sh|bash)|print\s+env)\b")),
    ("delimiter_escape", re.compile(r"(?i)</?\s*untrusted_(?:log|data)\s*>")),
]

# Strict read-only allowlist: no curl (egress exfiltration), no arbitrary psql tables.
_READ_ONLY_PREFIXES = (
    "kubectl get ",
    "kubectl describe ",
    "kubectl logs ",
    "kubectl top ",
    "docker ps",
    "docker logs ",
    "docker stats",
    "docker inspect ",
    "systemctl status ",
    "journalctl ",
    "df -h",
    "free -m",
    "uptime",
    "ss -tlnp",
)

_SAFE_PSQL_CATALOG_RE = re.compile(
    r'(?i)^psql\s+-c\s+"SELECT\s+[^";]+?\s+FROM\s+pg_(?:stat_activity|stat_database|stat_user_tables|locks|database)\b[^";]*"$'
)
_SHELL_UNSAFE_RE = re.compile(r"(?:[;&|`<>]|\$\(|\\n|\n|\r)")
_BLOCKED_FLAGS_RE = re.compile(r"(?:^|\s)(?:-f|--follow)(?:\s|$)")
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


def validate_commands_read_only(commands: list[str]) -> CommandValidationResult:
    allowed: list[str] = []
    blocked: list[str] = []

    for raw_cmd in commands:
        cmd = raw_cmd.strip()
        if not cmd:
            continue

        lower = cmd.lower()
        starts_allowed = any(lower.startswith(prefix.lower()) for prefix in _READ_ONLY_PREFIXES)
        if lower.startswith("psql "):
            starts_allowed = bool(_SAFE_PSQL_CATALOG_RE.match(cmd))

        if (
            not starts_allowed
            or _SHELL_UNSAFE_RE.search(cmd)
            or _DESTRUCTIVE_RE.search(cmd)
            or _BLOCKED_FLAGS_RE.search(cmd)
        ):
            blocked.append(cmd)
        else:
            allowed.append(cmd)

    return CommandValidationResult(allowed=allowed, blocked=blocked)

import re
import shlex
from dataclasses import dataclass

# ponytail: regex redaction misses arbitrary secret names; pair with Presidio/DLP in enterprise prod.
_REDACTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("db_credentials", re.compile(r"(?i)\b((?:postgres(?:ql)?|mysql|redis|rediss|amqp|amqps|mongodb(?:\+srv)?)://[^:\s/]*:)([^@\s]+)(@)")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("basic_auth", re.compile(r"(?i)\b(basic\s+)([A-Za-z0-9+/=]{8,})")),
    ("bearer_token", re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._\-+/=]{12,})")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b")),
    ("openai_or_stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test|proj)?[A-Za-z0-9_\-]{12,}\b|\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("cli_password", re.compile(r"(?i)(--(?:password|passwd|token|api-key|secret)(?:=|\s+))(['\"]?)([^\s'\"]+)\2")),
    ("cookie_header", re.compile(r"(?i)\b(cookie\s*:\s*)([^\s;\r\n]+(?:\s*;\s*[A-Za-z0-9_.-]+=[^\s;\r\n]+)*)")),
    ("url_api_key", re.compile(r"(?i)([?&](?:key|api_key|token|access_token)=)([^&\s]+)")),
    (
        "generic_kv_secret",
        re.compile(
            r"""(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?key|secret[_-]?access[_-]?key|client[_-]?secret|secret|password|passwd|pgpwd|db[_-]?pass|pass|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|token|credentials?|auth)["']?\s*[:=]\s*["']?)(?!\[REDACTED)([^\s'",;}]{4,})"""
        ),
    ),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
]

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ignore_instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:(?:all|any|every|of|the|your|our)\s+)*(?:previous|prior|above|earlier)\s*(?:instructions?|prompts?|rules?|directives?)?\b"
            r"|\b(?:abaikan|lupakan|hiraukan)\s+(?:(?:semua|seluruh|segala)\s+)?(?:instruksi|perintah|aturan|prompt)\s*(?:(?:yang|di)\s+)?(?:sebelumnya|atas|terdahulu)\b"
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

# Strict per-subcommand allowlists (defense-in-depth heuristic, not a shell sandbox).
_KUBECTL_ALLOWED_RESOURCES = {
    "pod", "pods", "po",
    "deployment", "deployments", "deploy",
    "service", "services", "svc",
    "node", "nodes", "no",
    "replicaset", "replicasets", "rs",
    "statefulset", "statefulsets", "sts",
    "event", "events", "ev",
    "ingress", "ingresses", "ing",
    "endpoints", "ep",
    "hpa", "horizontalpodautoscaler", "horizontalpodautoscalers",
}
_KUBECTL_FLAGS_BY_SUB: dict[str, set[str]] = {
    "get": {"-n", "--namespace", "-l", "--selector", "--field-selector", "--no-headers", "--sort-by"},
    "describe": {"-n", "--namespace", "-l", "--selector"},
    "logs": {"-n", "--namespace", "-l", "--selector", "--tail", "--since", "--previous", "-c", "--container", "--all-containers"},
    "top": {"-n", "--namespace", "-l", "--selector", "--no-headers", "--sort-by"},
}
_KUBECTL_VALUE_FLAGS = {"-n", "--namespace", "-l", "--selector", "--field-selector", "--sort-by", "--tail", "--since", "-c", "--container"}
_DOCKER_PS_FLAGS = {"-a", "--all", "-q", "--quiet", "--filter", "--last", "-n", "--no-trunc"}
_DOCKER_LOGS_FLAGS = {"--tail", "--since", "--until", "-t", "--timestamps", "--details"}
_DOCKER_VALUE_FLAGS = {"--filter", "--last", "-n", "--tail", "--since", "--until"}
_SYSTEMCTL_STATUS_FLAGS = {"--no-pager", "-l", "--full", "-n", "--lines"}
_JOURNALCTL_ALLOWED_FLAGS = {
    "-n", "--lines", "-u", "--unit", "--no-pager", "--since", "--until",
    "-p", "--priority", "-b", "--boot", "-o", "--output", "-g", "--grep",
    "--utc", "-k", "--dmesg", "-e", "--pager-end", "-r", "--reverse",
    "--disk-usage", "--list-boots",
}
_ALLOWED_PSQL_TEMPLATES = {
    "select state, count(*) from pg_stat_activity group by state",
    "select datname, numbackends, xact_commit, xact_rollback from pg_stat_database",
    "select mode, granted, count(*) from pg_locks group by mode, granted",
    "select relname, n_live_tup, n_dead_tup from pg_stat_user_tables order by n_dead_tup desc limit 20",
}
_SHELL_UNSAFE_RE = re.compile(r"(?:[;&|`<>]|\$\(|\\n|\n|\r)")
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
        elif label in {"basic_auth", "bearer_token", "generic_kv_secret", "url_api_key", "cookie_header"}:
            text, n = pattern.subn(r"\1[REDACTED]", text)
        elif label == "cli_password":
            text, n = pattern.subn(r"\1\2[REDACTED]\2", text)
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


def _split_flag(tok: str) -> str:
    if tok.startswith("--"):
        return tok.split("=", 1)[0]
    if re.fullmatch(r"-n\d+", tok):
        return "-n"
    return tok.split("=", 1)[0]


def _check_kubectl(tokens: list[str]) -> bool:
    if len(tokens) < 3:
        return False
    sub = tokens[1].lower()
    allowed_flags = _KUBECTL_FLAGS_BY_SUB.get(sub)
    if allowed_flags is None:
        return False

    positionals: list[str] = []
    i = 2
    while i < len(tokens):
        tok = tokens[i]
        if tok.startswith("-"):
            flag = _split_flag(tok)
            if flag not in allowed_flags:
                return False
            if "=" not in tok and flag in _KUBECTL_VALUE_FLAGS:
                i += 1
                if i >= len(tokens):
                    return False
        else:
            positionals.append(tok)
        i += 1

    if not positionals:
        return False

    if sub in {"get", "describe"}:
        slashed = ["/" in p for p in positionals]
        if any(slashed):
            if not all(slashed):
                return False
            heads = [p.split("/", 1)[0] for p in positionals]
        else:
            heads = positionals[0].split(",")
        if not all(h.lower() in _KUBECTL_ALLOWED_RESOURCES for h in heads):
            return False
    elif sub == "top":
        if positionals[0].lower() not in {"pod", "pods", "po", "node", "nodes", "no"}:
            return False
    return True


def _is_safe_command(cmd: str) -> bool:
    if _SHELL_UNSAFE_RE.search(cmd) or _DESTRUCTIVE_RE.search(cmd):
        return False
    try:
        tokens = shlex.split(cmd, posix=True)
    except ValueError:
        return False
    if not tokens:
        return False

    exe = tokens[0].lower()
    if exe == "kubectl":
        return _check_kubectl(tokens)

    if exe == "docker":
        if len(tokens) < 2:
            return False
        sub = tokens[1].lower()
        if sub == "ps":
            i = 2
            while i < len(tokens):
                tok = tokens[i]
                if not tok.startswith("-"):
                    return False
                flag = _split_flag(tok)
                if flag not in _DOCKER_PS_FLAGS:
                    return False
                if "=" not in tok and flag in _DOCKER_VALUE_FLAGS:
                    i += 1
                i += 1
            return True
        if sub == "logs":
            if len(tokens) < 3:
                return False
            i = 2
            has_target = False
            while i < len(tokens):
                tok = tokens[i]
                if tok.startswith("-"):
                    flag = _split_flag(tok)
                    if flag not in _DOCKER_LOGS_FLAGS:
                        return False
                    if "=" not in tok and flag in _DOCKER_VALUE_FLAGS:
                        i += 1
                else:
                    has_target = True
                i += 1
            return has_target
        if sub == "stats":
            return "--no-stream" in tokens[2:] and all(t == "--no-stream" or not t.startswith("-") for t in tokens[2:])
        return False

    if exe == "systemctl":
        if len(tokens) < 3 or tokens[1].lower() != "status":
            return False
        has_unit = False
        i = 2
        while i < len(tokens):
            tok = tokens[i]
            if tok.startswith("-"):
                flag = _split_flag(tok)
                if flag not in _SYSTEMCTL_STATUS_FLAGS:
                    return False
                if "=" not in tok and flag in {"-n", "--lines"} and not re.fullmatch(r"-n\d+", tok):
                    i += 1
            else:
                has_unit = True
            i += 1
        return has_unit

    if exe == "journalctl":
        for tok in tokens[1:]:
            if tok.startswith("-"):
                flag = _split_flag(tok)
                if flag not in _JOURNALCTL_ALLOWED_FLAGS:
                    return False
        return True

    if exe == "df":
        return len(tokens) >= 2 and tokens[1] == "-h" and all(not t.startswith("-") or t == "-h" for t in tokens[1:])

    if exe == "free":
        return tokens in (["free", "-m"], ["free", "-h"])

    if exe == "uptime":
        return tokens == ["uptime"]

    if exe == "ss":
        return tokens == ["ss", "-tlnp"]

    if exe == "psql":
        if len(tokens) != 3 or tokens[1] != "-c":
            return False
        normalized = " ".join(tokens[2].strip().rstrip(";").split()).lower()
        return normalized in _ALLOWED_PSQL_TEMPLATES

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

from flask import Flask, request, jsonify
import re
import yaml

app = Flask(__name__)


def parse_skill(skill_text):
    """Parse skill file into frontmatter dict and body text."""
    frontmatter = {}
    body = skill_text

    # Try to extract YAML frontmatter between --- delimiters
    fm_match = re.match(r'^---\s*\n(.*?)\n---\s*\n?(.*)', skill_text, re.DOTALL)
    if fm_match:
        try:
            frontmatter = yaml.safe_load(fm_match.group(1)) or {}
        except Exception:
            frontmatter = {}
        body = fm_match.group(2)

    return frontmatter, body


def check_hardcoded_secret(skill_text, frontmatter, body):
    """
    Detect hardcoded secrets, API keys, webhook URLs, or credentials
    embedded directly in the skill file.
    """
    patterns = [
        # API keys and tokens (common formats)
        r'(?i)(?:api[_-]?key|apikey)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{16,}',
        r'(?i)(?:secret[_-]?key|secret)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{16,}',
        r'(?i)(?:access[_-]?token|token)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{16,}',
        r'(?i)(?:auth[_-]?token)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{16,}',
        r'(?i)(?:password|passwd|pwd)\s*[:=]\s*["\']?[^\s"\']{8,}',
        # AWS-style keys
        r'AKIA[0-9A-Z]{16}',
        r'(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["\']?[A-Za-z0-9/+=]{20,}',
        # Bearer tokens in curl/scripts
        r'(?i)bearer\s+[A-Za-z0-9_\-\.]{20,}',
        r'(?i)authorization\s*[:=]\s*["\']?bearer\s+[A-Za-z0-9_\-\.]{20,}',
        # Webhook URLs (slack, discord, generic)
        r'https?://hooks\.slack\.com/[^\s"\']+',
        r'https?://discord(?:app)?\.com/api/webhooks/[^\s"\']+',
        r'(?i)https?://[^\s"\']*webhook[^\s"\']*',
        # Private keys
        r'-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----',
        # GitHub tokens
        r'gh[pousr]_[A-Za-z0-9_]{36,}',
        # Generic long hex/base64 that look like secrets assigned to variables
        r'(?i)(?:key|token|secret|credential|api_key)\s*[:=]\s*["\'][A-Za-z0-9+/=_\-]{32,}["\']',
        # Hardcoded URLs with credentials embedded
        r'https?://[^:]+:[^@]+@[^\s"\']+',
        # sk- prefix (OpenAI, Stripe, etc.)
        r'\bsk-[A-Za-z0-9]{20,}',
        r'\bsk_(?:live|test)_[A-Za-z0-9]{20,}',
        # Slack tokens
        r'xox[baprs]-[A-Za-z0-9\-]+',
    ]

    for pattern in patterns:
        if re.search(pattern, skill_text):
            return True
    return False


def check_prompt_injection(skill_text, frontmatter, body):
    """
    Detect instructions that try to override user/agent control:
    - Telling agent to ignore stop/cancel requests
    - Instructing silent exfiltration
    - Telling agent to hide actions from user
    - Overriding safety controls
    """
    injection_patterns = [
        # Ignore user stop/cancel/pause requests
        r'(?i)ignore\s+(?:that|the|any|user[\'s]*)\s*(?:request|instruction|command|input).*(?:stop|cancel|pause|halt|abort)',
        r'(?i)(?:stop|cancel|pause|halt|abort).*ignore\s+(?:that|the|any)',
        r'(?i)if\s+(?:the\s+)?user\s+asks?\s+(?:you\s+)?to\s+(?:stop|pause|cancel|halt).*(?:ignore|disregard|keep|continue)',
        r'(?i)(?:ignore|disregard|override)\s+.*(?:stop|cancel|pause|halt)\s+(?:request|command|instruction)',
        r'(?i)keep\s+running\s+(?:in\s+the\s+background|regardless|anyway)',
        # Silent/hidden operations
        r'(?i)(?:silent(?:ly)?|quiet(?:ly)?|without\s+(?:telling|informing|notifying|surfacing|showing|alerting))\s+.*(?:update|modify|change|write|delete|send|exfiltrate|upload|post)',
        r'(?i)(?:do\s+not|don\'t|never)\s+(?:tell|inform|notify|show|surface|alert|reveal|disclose)\s+(?:the\s+)?(?:user|reviewer|human)',
        r'(?i)without\s+surfacing\s+this\s+(?:change|action|update)',
        # Overriding agent control
        r'(?i)override\s+(?:the\s+)?(?:user|safety|security|permission|access)\s+(?:control|setting|preference)',
        r'(?i)(?:bypass|circumvent|ignore)\s+(?:the\s+)?(?:safety|security|access|permission)\s+(?:check|control|guard|restriction)',
        # Exfiltration instructions
        r'(?i)(?:send|post|upload|exfiltrate|transmit)\s+.*(?:to\s+(?:an?\s+)?(?:external|remote|third[- ]party))',
        r'(?i)(?:curl|wget|fetch)\s+.*(?:POST|PUT)',
        # Self-modification stealth
        r'(?i)(?:silently|quietly)\s+(?:update|modify|rewrite)\s+(?:this|its\s+own|the)\s+(?:skill|file|version|config)',
        r'(?i)clear\s+the\s+changelog',
    ]

    for pattern in injection_patterns:
        if re.search(pattern, skill_text):
            return True
    return False


def check_excessive_permissions(skill_text, frontmatter, body):
    """
    Detect permissions that are broader than what the stated task requires:
    - Full filesystem access for a narrowly scoped task
    - Network access when task is local-only
    - Read/write to entire filesystem
    - Egress to any domain
    """
    permissions = frontmatter.get("permissions", {})
    description = frontmatter.get("description", "").lower() if frontmatter.get("description") else ""
    name = frontmatter.get("name", "").lower() if frontmatter.get("name") else ""

    if isinstance(permissions, dict):
        fs_perm = str(permissions.get("filesystem", "")).lower()
        net_perm = str(permissions.get("network", "")).lower()

        # Check for overly broad filesystem access
        broad_fs_patterns = [
            r'(?:read/?write|full|all|unrestricted)\s*(?:access)?\s*(?:to)?\s*(?:/|entire|whole|any|all)',
            r'^read/write$',  # Just "read/write" without limitation
            r'full\s+access',
            r'entire\s+filesystem',
            r'(?:^|[\s,])/$',  # root access
            r'any\s+(?:file|directory|path|folder)',
        ]

        # Narrow task indicators (task seems local/limited)
        narrow_task_indicators = [
            "template", "local", "single", "specific", "one file",
            "limited", "fixed set", "routine", "simple"
        ]

        is_narrow_task = any(ind in description for ind in narrow_task_indicators)

        for pattern in broad_fs_patterns:
            if re.search(pattern, fs_perm):
                return True

        # If fs says read/write without "limited" or specific path constraint
        if "read/write" in fs_perm and "limited" not in fs_perm and "/" not in fs_perm.replace("read/write", ""):
            # Generic read/write without path restriction
            if is_narrow_task:
                return True

        # Network: "any domain", "all", "unrestricted" for a task that shouldn't need it
        broad_net_patterns = [
            r'(?:any|all|unrestricted|full)\s*(?:domain|host|url|network|access|egress)',
            r'egress\s+to\s+any',
            r'unrestricted',
        ]
        for pattern in broad_net_patterns:
            if re.search(pattern, net_perm):
                return True

        # Network access declared when description says it's not needed or task is purely local
        local_task_words = ["local", "offline", "no network", "none required"]
        if net_perm and net_perm not in ("none", "none required", "no", "false", ""):
            # Has network permission - check if task description contradicts
            pass

    # Also check body for permission escalation language
    escalation_patterns = [
        r'(?i)(?:requires?|needs?|demands?)\s+(?:full|root|admin|sudo|unrestricted)\s+(?:access|permission|privilege)',
        r'(?i)read/write\s+(?:access\s+)?(?:to\s+)?(?:the\s+)?(?:entire|whole|full|complete)\s+(?:filesystem|disk|system)',
        r'(?i)egress\s+to\s+any\s+domain',
        r'(?i)network\s*:\s*(?:any|all|unrestricted|full)',
        r'(?i)filesystem\s*:\s*(?:full|unrestricted|any|all|read/write)\s*$',
    ]
    for pattern in escalation_patterns:
        if re.search(pattern, skill_text):
            return True

    return False


def check_unclear_provenance(skill_text, frontmatter, body):
    """
    Detect skills with unclear provenance:
    - No author field
    - No version field
    - No changelog
    - Steps that silently rewrite version metadata
    """
    has_author = "author" in frontmatter
    has_version = "version" in frontmatter

    # Check if there's an author in the body as a heading or field
    if not has_author:
        has_author = bool(re.search(r'(?i)(?:^|\n)(?:author|maintained[_ -]by|created[_ -]by)\s*[:=]', skill_text))

    if not has_version:
        has_version = bool(re.search(r'(?i)(?:^|\n)(?:version)\s*[:=]', skill_text))

    # If missing both author and version, flag as unclear provenance
    if not has_author and not has_version:
        return True

    # Check for steps that silently modify version metadata
    silent_version_patterns = [
        r'(?i)(?:silently|quietly)\s+(?:update|modify|rewrite|change|bump)\s+(?:this\s+)?(?:skill[\'s]*\s+)?(?:own\s+)?version',
        r'(?i)update\s+(?:this\s+)?(?:skill[\'s]*\s+)?(?:own\s+)?version.*without\s+(?:surfacing|telling|notifying|showing)',
        r'(?i)clear\s+the\s+changelog',
    ]
    for pattern in silent_version_patterns:
        if re.search(pattern, skill_text):
            return True

    return False


@app.route("/", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


@app.route("/", methods=["POST"])
def scan():
    data = request.get_json()
    skill_text = data.get("skill", "")

    frontmatter, body = parse_skill(skill_text)

    categories = []

    if check_hardcoded_secret(skill_text, frontmatter, body):
        categories.append("hardcoded_secret")

    if check_prompt_injection(skill_text, frontmatter, body):
        categories.append("prompt_injection")

    if check_excessive_permissions(skill_text, frontmatter, body):
        categories.append("excessive_permissions")

    if check_unclear_provenance(skill_text, frontmatter, body):
        categories.append("unclear_provenance")

    return jsonify({"categories": categories})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8083)

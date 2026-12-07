#!/usr/bin/env python3
"""Launch-Safe static scanner.

Static analysis of a LOCAL project folder (Lovable / Bolt / Cursor style apps:
React/Vite or Next.js frontends with Supabase or Firebase backends).

* Standard library only.
* NO network access and NO live probing: it only reads files on disk.
* Never prints a full secret: all evidence is masked.

Usage:
    python launchsafe.py <path> [--json out.json] [--md report.md]

Exit codes: 0 = no HIGH findings, 1 = at least one HIGH finding, 2 = usage error.
Scope: scan only code you own or have written permission to scan.
"""
from __future__ import annotations

import argparse
import base64
import bisect
import fnmatch
import json
import os
import re
import struct
import sys
from dataclasses import asdict, dataclass

VERSION = "0.1.0"
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

SKIP_DIRS = {
    "node_modules", ".git", "dist", "build",
    ".next", ".nuxt", ".svelte-kit", ".vercel", ".netlify", ".turbo",
    ".cache", "coverage", "__pycache__", ".venv", "venv",
}
MAX_FILE_BYTES = 2 * 1024 * 1024
TEXT_EXTS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue",
    ".svelte", ".astro", ".html", ".htm", ".json", ".jsonc", ".yml", ".yaml",
    ".toml", ".ini", ".cfg", ".conf", ".py", ".rb", ".go", ".php", ".java",
    ".kt", ".swift", ".dart", ".sql", ".rules", ".md", ".txt", ".sh", ".ps1",
    ".css", ".scss", ".xml", ".properties", ".tf", ".env",
}
TEXT_NAMES = {"dockerfile", "procfile", ".npmrc", ".firebaserc"}
DOC_EXTS = {".md", ".txt"}
CODE_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
             "bun.lock", "npm-shrinkwrap.json"}
ENV_NAME_RE = re.compile(r"^\.env(\..+)?$", re.I)
ENV_TEMPLATE_RE = re.compile(r"\.(example|sample|template|dist|defaults?)$", re.I)
IGNORE_MARKER = "launchsafe-ignore"


@dataclass
class Finding:
    check: str
    severity: str
    file: str
    line: int
    title: str
    evidence: str
    fix: str
    note: str = ""
    id: str = ""


# --------------------------------------------------------------------------
# Secrets: patterns, masking, redaction
# --------------------------------------------------------------------------

@dataclass
class SecretRule:
    check: str
    severity: str
    title: str
    regex: "re.Pattern[str]"
    keep: int            # visible, non-secret prefix length (e.g. "sk_live_")
    group: int = 0       # regex group holding the secret value
    validator: object = None
    fix: str = ""


def _mixed_charset(value: str) -> bool:
    """Real API keys mix digits, upper and lower case; CSS classes do not."""
    return (any(c.isdigit() for c in value) and any(c.isupper() for c in value)
            and any(c.islower() for c in value))


FIX_ROTATE = ("Rotate/revoke this key now, delete it from the code and git history, "
              "and load it server-side from an environment variable/secret store.")

SECRET_RULES = [
    SecretRule("SEC-STRIPE-LIVE", "HIGH", "Stripe live secret/restricted key hardcoded",
               re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}"), 8, fix=FIX_ROTATE),
    SecretRule("SEC-STRIPE-TEST", "MEDIUM", "Stripe test secret/restricted key hardcoded",
               re.compile(r"\b[sr]k_test_[0-9A-Za-z]{16,}"), 8, fix=FIX_ROTATE),
    SecretRule("SEC-OPENAI", "HIGH", "OpenAI-style API key (sk-...) hardcoded",
               re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-|admin-|ant-)?[A-Za-z0-9_\-]{20,}"),
               3, validator=_mixed_charset,
               fix=FIX_ROTATE + " Call the AI API from a server function, never the browser."),
    SecretRule("SEC-SUPABASE-SECRET", "HIGH", "Supabase secret API key (sb_secret_) hardcoded",
               re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{16,}"), 10, fix=FIX_ROTATE),
    SecretRule("SEC-AWS-ACCESS-KEY", "HIGH", "AWS access key ID hardcoded",
               re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 4, fix=FIX_ROTATE),
    SecretRule("SEC-AWS-SECRET-KEY", "HIGH", "AWS secret access key hardcoded",
               re.compile(r"(?i)aws.{0,20}?secret.{0,20}?['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"),
               0, group=1, fix=FIX_ROTATE),
]
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")
PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
    r".*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)")
EXPOSED_ENV_SECRET_RE = re.compile(
    r"\b(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_"
    r"[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE)[A-Z0-9_]*\b")
ENV_ASSIGN_RE = re.compile(r"^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*)(.+)$")


def mask_secret(value: str, keep: int = 4) -> str:
    keep = min(keep, len(value) // 4)
    return f"{value[:keep]}********[{len(value)} chars]"


def jwt_role(token: str):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload.encode()).decode("utf-8", "replace"))
        return data.get("role") if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 - malformed token is simply not a Supabase JWT
        return None


def mask_jwt(token: str) -> str:
    return f"eyJ********[JWT role={jwt_role(token) or 'unknown'}, {len(token)} chars]"


def redact(text: str) -> str:
    """Mask every known secret shape in a string. Applied to ALL evidence."""
    text = PRIVATE_KEY_BLOCK_RE.sub("[PRIVATE-KEY-BLOCK REDACTED]", text)
    text = JWT_RE.sub(lambda m: mask_jwt(m.group(0)), text)
    for rule in SECRET_RULES:
        def _sub(m, rule=rule):
            val = m.group(rule.group)
            if rule.validator and not rule.validator(val):
                return m.group(0)
            whole, s0 = m.group(0), m.start(0)
            return (whole[:m.start(rule.group) - s0] + mask_secret(val, rule.keep)
                    + whole[m.end(rule.group) - s0:])
        text = rule.regex.sub(_sub, text)
    return text


def redact_env_line(line: str) -> str:
    m = ENV_ASSIGN_RE.match(line)
    if not m:
        return redact(line)
    value = m.group(2).strip().strip("'\"")
    return m.group(1) + (redact(value) if value != redact(value) else mask_secret(value, 4))


def make_evidence(line: str, start: int = 0, end: int = 0, env: bool = False,
                  width: int = 220) -> str:
    """Redact the WHOLE line first, then cut a window, so no partial secret leaks."""
    red = redact_env_line(line) if env else redact(line)
    red = red.strip()
    if len(red) <= width:
        return red
    anchor = red.find(redact(line[start:end]).strip()) if end > start else 0
    anchor = max(anchor, 0)
    lo = max(0, anchor - width // 3)
    return ("..." if lo else "") + red[lo:lo + width] + "..."


# --------------------------------------------------------------------------
# .gitignore + git index (local files only, no git binary needed)
# --------------------------------------------------------------------------

class GitIgnore:
    """Best-effort .gitignore evaluator (nested .gitignore files, negation, dir rules)."""

    def __init__(self, root: str):
        self.root = root
        self._cache: dict = {}

    def _load(self, reldir: str):
        if reldir in self._cache:
            return self._cache[reldir]
        rules = []
        parts = reldir.split("/") if reldir else []
        path = os.path.join(self.root, *parts, ".gitignore")
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    line = raw.rstrip("\r\n").rstrip()
                    if not line or line.lstrip().startswith("#"):
                        continue
                    neg = line.startswith("!")
                    if neg:
                        line = line[1:]
                    dir_only = line.endswith("/")
                    line = line.rstrip("/")
                    if line.startswith("**/"):
                        line = line[3:]
                    anchored = "/" in line
                    line = line.lstrip("/")
                    if line:
                        rules.append((neg, line, dir_only, anchored))
        except OSError:
            pass
        self._cache[reldir] = rules
        return rules

    @staticmethod
    def _match(pat, sub, dir_only, anchored):
        n = len(sub)
        for k in range(1, n + 1):
            if dir_only and k == n:
                continue
            if anchored:
                if fnmatch.fnmatchcase("/".join(sub[:k]), pat):
                    return True
            elif fnmatch.fnmatchcase(sub[k - 1], pat):
                return True
        return False

    def is_ignored(self, relpath: str) -> bool:
        parts = relpath.split("/")
        ignored = False
        for depth in range(len(parts)):
            rules = self._load("/".join(parts[:depth]))
            sub = parts[depth:]
            for neg, pat, dir_only, anchored in rules:
                if self._match(pat, sub, dir_only, anchored):
                    ignored = not neg
        return ignored


def read_git_index(root: str) -> set:
    """Return paths tracked in .git/index (format v2/v3). Empty set if unavailable."""
    try:
        with open(os.path.join(root, ".git", "index"), "rb") as fh:
            data = fh.read()
    except OSError:
        return set()
    if len(data) < 12 or data[:4] != b"DIRC":
        return set()
    version, count = struct.unpack(">II", data[4:12])
    if version not in (2, 3):
        return set()
    paths, off = set(), 12
    for _ in range(count):
        if off + 62 > len(data):
            break
        flags = struct.unpack(">H", data[off + 60:off + 62])[0]
        hdr = 64 if (version >= 3 and flags & 0x4000) else 62
        end = data.find(b"\x00", off + hdr)
        if end == -1:
            break
        paths.add(data[off + hdr:end].decode("utf-8", "replace"))
        off += ((end - off) + 8) // 8 * 8
    return paths


# --------------------------------------------------------------------------
# SQL (Supabase migrations)
# --------------------------------------------------------------------------

IDENT = r'(?:"[^"]+"|[\w$]+)(?:\s*\.\s*(?:"[^"]+"|[\w$]+))?'
SQL_CREATE_TABLE = re.compile(
    r"^\s*create\s+(?:(?:global|local)\s+)?(temp|temporary|unlogged)?\s*table\s+"
    r"(?:if\s+not\s+exists\s+)?(" + IDENT + r")", re.I)
SQL_ALTER_TABLE = re.compile(
    r"^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(" + IDENT + r")", re.I)
SQL_RLS_ACTION = re.compile(r"\b(enable|disable)\s+row\s+level\s+security", re.I)
SQL_DROP_TABLE = re.compile(r"^\s*drop\s+table\s+(?:if\s+exists\s+)?(" + IDENT + r")", re.I)
SQL_POLICY = re.compile(r'^\s*create\s+policy\s+("[^"]*"|[\w$]+)\s+on\s+(' + IDENT + r")", re.I)
SQL_POLICY_CMD = re.compile(r"\bfor\s+(all|select|insert|update|delete)\b", re.I)
SQL_USING_TRUE = re.compile(r"\busing\s*\(\s*(?:\(\s*)?true(?:\s*\))?\s*\)", re.I)
SQL_CHECK_TRUE = re.compile(r"\bwith\s+check\s*\(\s*(?:\(\s*)?true(?:\s*\))?\s*\)", re.I)
SQL_BUCKET_INSERT = re.compile(r"^\s*insert\s+into\s+storage\s*\.\s*buckets\b", re.I)
SQL_BUCKET_UPDATE = re.compile(r"^\s*update\s+storage\s*\.\s*buckets\s+set\b.*\bpublic\s*=\s*true", re.I | re.S)
SQL_VIEW = re.compile(
    r"^\s*create\s+(?:or\s+replace\s+)?(materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?("
    + IDENT + r")", re.I)
SQL_ALTER_VIEW_INVOKER = re.compile(
    r"^\s*alter\s+view\s+(?:if\s+exists\s+)?(" + IDENT + r").*security_invoker\s*=\s*(?:true|on)",
    re.I | re.S)
SQL_SECURITY_INVOKER = re.compile(r"security_invoker\s*=\s*(?:true|on)", re.I)
SQL_DOLLAR = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")


def blank_sql(text: str) -> str:
    """Blank out comments, string literals and $$-bodies (keeping offsets/newlines)."""
    out = list(text)
    n = len(text)

    def blank(a, b):
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while i < n:
        if text.startswith("--", i):
            j = text.find("\n", i)
            j = n if j == -1 else j
            blank(i, j)
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            blank(i, j)
            i = j
        elif text[i] == "'":
            j = i + 1
            while j < n:
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            blank(i + 1, j)
            i = j + 1
        elif text[i] == "$":
            m = SQL_DOLLAR.match(text, i)
            if m:
                close = text.find(m.group(0), m.end())
                close = n if close == -1 else close
                blank(m.end(), close)
                i = close + len(m.group(0))
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def norm_ident(raw: str) -> str:
    parts = [p.strip().strip('"').lower() for p in re.split(r"\s*\.\s*", raw.strip())]
    return "public." + parts[0] if len(parts) == 1 else ".".join(parts[-2:])


# --------------------------------------------------------------------------
# Other check patterns
# --------------------------------------------------------------------------

FB_ALLOW = re.compile(r"\ballow\s+([a-z]+(?:\s*,\s*[a-z]+)*)\s*(?::\s*if\s+([^;]+?)\s*)?;", re.I | re.S)
FB_WRITE_METHODS = {"write", "create", "update", "delete"}
RTDB_RULE = re.compile(r'"\.(read|write)"\s*:\s*(?:true|"\s*true\s*")', re.I)

NEXT_PAGES_API = re.compile(r"(^|/)pages/api/.+\.(?:js|jsx|ts|tsx|mjs|cjs)$")
NEXT_APP_ROUTE = re.compile(r"(^|/)app/(?:.+/)?route\.(?:js|jsx|ts|tsx|mjs)$")
SUPA_EDGE_FN = re.compile(r"(^|/)supabase/functions/(?!_shared/)[^/]+/index\.(?:ts|js|mjs)$")
SERVERLESS_FN = re.compile(r"(^api/[^/]+|(^|/)netlify/functions/.+)\.(?:js|ts|mjs|cjs)$")
EXPRESS_ROUTE = re.compile(
    r"\b(?:app|router|server|api)\s*\.\s*(?:get|post|put|patch|delete|all)\s*\(\s*['\"`]/", re.I)
HANDLER_LINE = re.compile(
    r"export\s+(?:default\s+)?(?:async\s+)?function|export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\b"
    r"|\bserve\s*\(|Deno\.serve|exports\.handler|" + EXPRESS_ROUTE.pattern, re.I)
AUTH_REF = re.compile(
    r"get_?user|get_?session|getServerSession|getAuth|\bauth|verify|jwt|current_?user|authoriz"
    r"|getToken|clerk|passport|session|bearer|signature|webhook_?secret|requireUser|x-api-key",
    re.I)
CORS_HEADERS_LINE = re.compile(r"access-control-allow-headers", re.I)
JS_COMMENT_BLOCK = re.compile(r"/\*.*?\*/", re.S)
JS_COMMENT_LINE = re.compile(r"(^|\s)//[^\n]*")

CORS_ORIGIN_WILD = re.compile(
    r"access-control-allow-origin['\"]?\s*[:,=]\s*['\"]\*['\"]"
    r"|access-control-allow-origin\"\s*,\s*\"value\"\s*:\s*\"\*\""
    r"|^\s*access-control-allow-origin\s*:\s*\*"
    r"|\borigin\s*:\s*(?:['\"]\*['\"]|true\b)", re.I | re.M)
CORS_CREDENTIALS = re.compile(
    r"access-control-allow-credentials['\"]?\s*[:,=]\s*['\"]?true"
    r"|access-control-allow-credentials\"\s*,\s*\"value\"\s*:\s*\"true\""
    r"|\bcredentials\s*:\s*true\b", re.I)


# --------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------

class Scanner:
    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        self.findings: list = []
        self.files_scanned = 0
        self.gitignore = GitIgnore(self.root)
        self.tracked = read_git_index(self.root)
        self._lines: dict = {}
        self._seen: set = set()
        # SQL aggregate state (processed in sorted path order = migration order)
        self.sql_tables: dict = {}      # name -> (file, line, evidence)
        self.sql_rls: dict = {}         # name -> (bool enabled, file, line, evidence)
        self.sql_views: dict = {}       # name -> (file, line, evidence, materialized)
        self.sql_views_fixed: set = set()
        self.route_candidates: list = []  # (rel, kind, line, evidence)
        self.middleware_auth = False

    # ---- helpers -------------------------------------------------------
    def emit(self, check, severity, rel, line, title, evidence, fix, note=""):
        lines = self._lines.get(rel)
        if lines and 1 <= line <= len(lines) and IGNORE_MARKER in lines[line - 1]:
            return
        key = (check, rel, line, title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(check, severity, rel, line, title, evidence, fix, note))

    @staticmethod
    def _read(path):
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                return None
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError:
            return None
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8", "replace")

    def walk(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in SKIP_DIRS)
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                if os.path.islink(full):
                    continue
                yield os.path.relpath(full, self.root).replace(os.sep, "/"), full, name

    # ---- main ----------------------------------------------------------
    def run(self):
        files = list(self.walk())
        sql_files = []
        for rel, full, name in files:
            lname = name.lower()
            ext = os.path.splitext(lname)[1]
            is_env = bool(ENV_NAME_RE.match(name)) and not ENV_TEMPLATE_RE.search(name)
            is_text = (ext in TEXT_EXTS or lname in TEXT_NAMES
                       or bool(ENV_NAME_RE.match(name)) or lname.endswith(".rules"))
            ignored = self.gitignore.is_ignored(rel) if is_env else False
            tracked = rel in self.tracked

            if is_env:
                self.check_env_file(rel, ignored, tracked)
            if lname == "package.json":
                self.check_lockfile(rel, full)
            if not is_text:
                continue
            text = self._read(full)
            if text is None:
                continue
            self.files_scanned += 1
            lines = text.split("\n")
            self._lines[rel] = lines

            if lname not in LOCKFILES and not (is_env and ignored and not tracked):
                self.check_secrets(rel, lines, is_env)
            self.check_public_env_secret(rel, lines, is_env)
            if ext not in DOC_EXTS and not is_env:
                self.check_cors(rel, text, lines)
            if ext == ".sql":
                sql_files.append((rel, text))
            if lname.endswith(".rules"):
                self.check_firebase_rules(rel, text, lines)
            if lname.endswith("rules.json"):
                self.check_rtdb_rules(rel, text, lines)
            if ext in CODE_EXTS:
                self.collect_route(rel, text, lines)
                if re.fullmatch(r"(src/)?middleware\.(ts|js|mjs)", rel) and AUTH_REF.search(
                        self._strip_noise(text)):
                    self.middleware_auth = True

        for rel, text in sql_files:
            self.check_sql(rel, text)
        self.finish_sql()
        self.finish_routes()

        self.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line, f.check))
        for i, f in enumerate(self.findings, 1):
            f.id = f"LS-{i:03d}"
        return self.findings

    # ---- checks --------------------------------------------------------
    def check_env_file(self, rel, ignored, tracked):
        if not ignored:
            self.emit("ENV-NOT-IGNORED", "HIGH", rel, 1,
                      "Environment file is not covered by .gitignore",
                      f"{rel} exists and no .gitignore rule matches it",
                      "Add '.env*' (and '!.env.example') to .gitignore, run "
                      "'git rm --cached <file>', and rotate any secrets it ever contained.",
                      "If the folder is a git repo, also check history: git log --all -- " + rel)
        elif tracked:
            self.emit("ENV-TRACKED", "HIGH", rel, 1,
                      "Environment file is ignored but still tracked in git (.git/index)",
                      f"{rel} is listed in .git/index",
                      "Run 'git rm --cached <file>', commit, and rotate every secret it contained.")

    def check_lockfile(self, rel, full):
        d = os.path.dirname(full)
        if not any(os.path.exists(os.path.join(d, lf)) for lf in LOCKFILES):
            self.emit("DEP-NO-LOCKFILE", "LOW", rel, 1,
                      "No dependency lockfile next to package.json",
                      "package.json without package-lock.json / yarn.lock / pnpm-lock.yaml / bun.lock",
                      "Commit a lockfile so builds are reproducible, then run 'npm audit' (manual).")

    def check_secrets(self, rel, lines, is_env):
        for no, line in enumerate(lines, 1):
            for m in JWT_RE.finditer(line):
                if jwt_role(m.group(0)) == "service_role":
                    self.emit("SEC-SUPABASE-SERVICE-ROLE", "HIGH", rel, no,
                              "Supabase service_role key (bypasses all RLS) found in project files",
                              make_evidence(line, m.start(), m.end(), is_env),
                              FIX_ROTATE + " Never ship service_role to the browser; use the anon/"
                              "publishable key client-side and keep service_role in server/edge "
                              "function secrets only.")
            for rule in SECRET_RULES:
                for m in rule.regex.finditer(line):
                    if rule.validator and not rule.validator(m.group(rule.group)):
                        continue
                    self.emit(rule.check, rule.severity, rel, no, rule.title,
                              make_evidence(line, m.start(), m.end(), is_env), rule.fix)
            m = PRIVATE_KEY_RE.search(line)
            if m:
                self.emit("SEC-PRIVATE-KEY", "HIGH", rel, no, "Private key committed in project files",
                          make_evidence(line, m.start(), m.end(), is_env),
                          FIX_ROTATE + " For Firebase, delete the service account key in GCP IAM "
                          "and create a new one stored outside the repo.")

    def check_public_env_secret(self, rel, lines, is_env):
        for no, line in enumerate(lines, 1):
            m = EXPOSED_ENV_SECRET_RE.search(line)
            if m:
                self.emit("PUBLIC-ENV-SECRET", "HIGH", rel, no,
                          f"Secret-looking variable {m.group(0)} uses a browser-exposed prefix",
                          make_evidence(line, m.start(), m.end(), is_env),
                          "Variables prefixed VITE_/NEXT_PUBLIC_/REACT_APP_ are bundled into the "
                          "public JS. Rename without the prefix, use it only server-side, rotate it.")

    def check_cors(self, rel, text, lines):
        wild = CORS_ORIGIN_WILD.search(text)
        if not wild:
            return
        line_no = text.count("\n", 0, wild.start()) + 1
        ev = make_evidence(lines[line_no - 1])
        if CORS_CREDENTIALS.search(text):
            self.emit("CORS-WILDCARD-CREDENTIALS", "HIGH", rel, line_no,
                      "CORS allows any origin together with credentials",
                      ev, "Replace '*' / origin:true with an explicit allow-list of your own "
                      "domains, or drop credentials.",
                      "Browsers reject literal '*' + credentials, so devs often switch to "
                      "reflecting the Origin header, which lets any site make authenticated calls.")
        else:
            self.emit("CORS-WILDCARD", "LOW", rel, line_no, "CORS allows any origin",
                      ev, "Fine for public read-only endpoints; otherwise restrict to your domains.")

    def check_firebase_rules(self, rel, text, lines):
        clean = JS_COMMENT_LINE.sub(lambda m: m.group(1) + " " * (len(m.group(0)) - len(m.group(1))), text)
        for m in FB_ALLOW.finditer(clean):
            methods = {x.strip().lower() for x in m.group(1).split(",")}
            cond = " ".join((m.group(2) or "").split())
            no = text.count("\n", 0, m.start()) + 1
            ev = make_evidence(lines[no - 1])
            writes = bool(methods & FB_WRITE_METHODS)
            if cond in ("", "true"):
                if writes:
                    self.emit("FIREBASE-RULES-OPEN", "HIGH", rel, no,
                              "Firebase rules allow anyone to write (and usually read)", ev,
                              "Require auth and ownership, e.g. 'allow write: if request.auth != null "
                              "&& request.auth.uid == userId;'.")
                else:
                    self.emit("FIREBASE-RULES-PUBLIC-READ", "MEDIUM", rel, no,
                              "Firebase rules allow anyone to read", ev,
                              "Confirm the data is meant to be public; otherwise require auth.")
            elif re.match(r"request\.time\s*<\s*timestamp\.date", cond):
                self.emit("FIREBASE-RULES-TESTMODE", "HIGH", rel, no,
                          "Firebase 'test mode' rules: open to everyone until a date", ev,
                          "Replace test-mode rules with per-user rules before launch.")
            elif cond == "request.auth != null" and writes:
                self.emit("FIREBASE-RULES-ANY-AUTH", "MEDIUM", rel, no,
                          "Any signed-in user can write every document on this path", ev,
                          "Add an ownership check: request.auth.uid == resource.data.ownerId.")

    def check_rtdb_rules(self, rel, text, lines):
        for m in RTDB_RULE.finditer(text):
            no = text.count("\n", 0, m.start()) + 1
            ev = make_evidence(lines[no - 1])
            if m.group(1).lower() == "write":
                self.emit("FIREBASE-RTDB-OPEN", "HIGH", rel, no,
                          "Realtime Database rules allow anyone to write", ev,
                          "Use '\"auth != null && auth.uid === $uid\"' style rules per path.")
            else:
                self.emit("FIREBASE-RTDB-PUBLIC-READ", "MEDIUM", rel, no,
                          "Realtime Database rules allow anyone to read", ev,
                          "Confirm the data is public; otherwise require auth.")

    # ---- API routes ----------------------------------------------------
    @staticmethod
    def _strip_noise(text):
        text = JS_COMMENT_BLOCK.sub(" ", text)
        text = JS_COMMENT_LINE.sub(" ", text)
        return "\n".join(l for l in text.split("\n") if not CORS_HEADERS_LINE.search(l))

    def collect_route(self, rel, text, lines):
        kind = None
        if NEXT_PAGES_API.search(rel) or NEXT_APP_ROUTE.search(rel):
            kind = "next"
        elif SUPA_EDGE_FN.search(rel):
            kind = "supabase-edge"
        elif SERVERLESS_FN.search(rel):
            kind = "serverless"
        elif EXPRESS_ROUTE.search(text):
            kind = "express"
        if not kind or AUTH_REF.search(self._strip_noise(text)):
            return
        no = 1
        for i, l in enumerate(lines, 1):
            if HANDLER_LINE.search(l):
                no = i
                break
        self.route_candidates.append((rel, kind, no, make_evidence(lines[no - 1])))

    def finish_routes(self):
        for rel, kind, no, ev in self.route_candidates:
            sev, note = "MEDIUM", "Heuristic: no auth reference found. Verify manually."
            if kind == "next" and self.middleware_auth:
                sev = "LOW"
                note += " A middleware file with auth logic exists and may protect this route."
            if kind == "supabase-edge":
                note += (" Gateway verify_jwt accepts the public anon key, so it is not user auth;"
                         " check supabase/config.toml for verify_jwt = false.")
            self.emit("API-NO-AUTH", sev, rel, no,
                      f"API route ({kind}) has no visible authentication check", ev,
                      "Verify the caller at the top of the handler (e.g. supabase.auth.getUser(token) "
                      "/ getServerSession / Firebase verifyIdToken) and authorise per resource.",
                      note)

    # ---- SQL -----------------------------------------------------------
    def check_sql(self, rel, text):
        clean = blank_sql(text)
        lines = self._lines.get(rel) or text.split("\n")
        starts = [0] + [m.end() for m in re.finditer("\n", text)]
        pos = 0
        for stmt in clean.split(";"):
            off = pos + (len(stmt) - len(stmt.lstrip()))
            pos += len(stmt) + 1
            if not stmt.strip():
                continue
            no = bisect.bisect_right(starts, off)

            def line_of(rel_off, _off=off):
                # offsets inside the left-stripped statement are relative to `off`
                return bisect.bisect_right(starts, _off + rel_off)

            ev = make_evidence(lines[no - 1])
            s = stmt.lstrip()
            m = SQL_CREATE_TABLE.match(s)
            if m:
                if (m.group(1) or "").lower() not in ("temp", "temporary"):
                    self.sql_tables[norm_ident(m.group(2))] = (rel, no, ev)
                continue
            m = SQL_DROP_TABLE.match(s)
            if m:
                name = norm_ident(m.group(1))
                self.sql_tables.pop(name, None)
                self.sql_rls.pop(name, None)
                continue
            m = SQL_ALTER_TABLE.match(s)
            if m:
                acts = list(SQL_RLS_ACTION.finditer(s))
                if acts:
                    a = acts[-1]
                    ln = line_of(a.start())
                    self.sql_rls[norm_ident(m.group(1))] = (
                        a.group(1).lower() == "enable", rel, ln, make_evidence(lines[ln - 1]))
                continue
            m = SQL_POLICY.match(s)
            if m:
                pname = m.group(1).strip('"')
                table = norm_ident(m.group(2))
                cm = SQL_POLICY_CMD.search(s)
                cmd = cm.group(1).lower() if cm else "all"
                hit = SQL_USING_TRUE.search(s) or SQL_CHECK_TRUE.search(s)
                if hit:
                    ln = line_of(hit.start())
                    pev = make_evidence(lines[ln - 1])
                    if cmd != "select":
                        self.emit("POLICY-PERMISSIVE-WRITE", "HIGH", rel, ln,
                                  f"Policy '{pname}' on {table} lets anyone {cmd.upper()} any row "
                                  "(true condition)", pev,
                                  "Replace true with an ownership check, e.g. "
                                  "using (auth.uid() = user_id) with check (auth.uid() = user_id).")
                    else:
                        self.emit("POLICY-PUBLIC-READ", "LOW", rel, ln,
                                  f"Policy '{pname}' on {table} makes all rows publicly readable",
                                  pev, "Confirm the table holds no private data (emails, orders, PII).")
                continue
            if SQL_BUCKET_INSERT.match(s) and re.search(r"\btrue\b", s, re.I) or SQL_BUCKET_UPDATE.match(s):
                self.emit("STORAGE-PUBLIC-BUCKET", "MEDIUM", rel, no,
                          "Supabase storage bucket created/updated as public", ev,
                          "Public buckets serve every file to anyone with the URL. Make it private "
                          "and use signed URLs unless the files are truly public.",
                          "Verify manually which files are stored there.")
                continue
            m = SQL_VIEW.match(s)
            if m:
                name = norm_ident(m.group(2))
                if not SQL_SECURITY_INVOKER.search(s):
                    self.sql_views[name] = (rel, no, ev, bool(m.group(1)))
                continue
            m = SQL_ALTER_VIEW_INVOKER.match(s)
            if m:
                self.sql_views_fixed.add(norm_ident(m.group(1)))

    def finish_sql(self):
        for name, (rel, no, ev) in self.sql_tables.items():
            if not name.startswith("public."):
                continue
            state = self.sql_rls.get(name)
            if state is None:
                self.emit("RLS-MISSING", "HIGH", rel, no,
                          f"Table {name} is created without 'enable row level security'", ev,
                          f"alter table {name} enable row level security; then add per-user policies.",
                          "Anyone holding the public anon key can read/write this table via the API.")
        for name, (enabled, rel, no, ev) in self.sql_rls.items():
            if not enabled and name.startswith("public."):
                self.emit("RLS-DISABLED", "HIGH", rel, no,
                          f"Row level security is disabled on {name}", ev,
                          f"alter table {name} enable row level security;")
        for name, (rel, no, ev, mat) in self.sql_views.items():
            if name.startswith("public.") and name not in self.sql_views_fixed:
                self.emit("VIEW-BYPASSES-RLS", "MEDIUM", rel, no,
                          f"{'Materialized view' if mat else 'View'} {name} runs with owner rights "
                          "and bypasses RLS of underlying tables", ev,
                          "Use 'with (security_invoker = true)' (Postgres 15+) or move the view "
                          "out of the public schema.", "Verify manually what columns it exposes.")


def scan(path: str):
    s = Scanner(path)
    s.run()
    return s


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def counts(findings):
    c = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        c[f.severity] += 1
    return c


def to_json(scanner) -> dict:
    return {
        "tool": "launch-safe", "version": VERSION, "mode": "static-only",
        "target": scanner.root, "files_scanned": scanner.files_scanned,
        "counts": counts(scanner.findings),
        "findings": [asdict(f) for f in scanner.findings],
    }


def to_text(scanner) -> str:
    c = counts(scanner.findings)
    out = [f"Launch-Safe static scan v{VERSION}: {scanner.root}",
           f"Files scanned: {scanner.files_scanned} | HIGH: {c['HIGH']}  MEDIUM: {c['MEDIUM']}  "
           f"LOW: {c['LOW']}", ""]
    for f in scanner.findings:
        out.append(f"[{f.severity}] {f.id} {f.check}  {f.file}:{f.line}")
        out.append(f"    {f.title}")
        out.append(f"    evidence: {f.evidence}")
        out.append(f"    fix: {f.fix}")
        if f.note:
            out.append(f"    note: {f.note}")
    if not scanner.findings:
        out.append("No findings. (Static scan only: still complete the manual CHECKLIST.md.)")
    return "\n".join(out)


def to_markdown(scanner) -> str:
    def esc(s):
        return s.replace("|", "\\|").replace("\n", " ")
    c = counts(scanner.findings)
    out = ["# Launch-Safe static scan report", "",
           f"- Target: `{scanner.root}`", f"- Scanner version: {VERSION} (static analysis only)",
           f"- Files scanned: {scanner.files_scanned}",
           f"- HIGH: **{c['HIGH']}** | MEDIUM: **{c['MEDIUM']}** | LOW: **{c['LOW']}**", "",
           "| ID | Severity | Check | Location | Issue | Fix |",
           "|---|---|---|---|---|---|"]
    for f in scanner.findings:
        out.append(f"| {f.id} | {f.severity} | {f.check} | `{esc(f.file)}:{f.line}` | "
                   f"{esc(f.title)} | {esc(f.fix)} |")
    out += ["", "## Evidence (secrets masked)", ""]
    for f in scanner.findings:
        out.append(f"- **{f.id}** `{esc(f.file)}:{f.line}`: `{esc(f.evidence).replace('`', chr(39))}`"
                   + (f" _Note: {esc(f.note)}_" if f.note else ""))
    out += ["", "_Static scan only. It does not prove the app is secure; complete the manual "
            "checklist (backups, logging, live RLS test, dependency audit)._", ""]
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="launchsafe",
        description="Launch-Safe static security scanner (no network, no live probing). "
                    "Scan only code you own or have written permission to scan.")
    ap.add_argument("path", help="local project folder to scan")
    ap.add_argument("--json", metavar="OUT", help="write JSON report to this file")
    ap.add_argument("--md", metavar="OUT", help="write Markdown report to this file")
    args = ap.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(errors="replace")
        except Exception:  # noqa: BLE001
            pass
    if not os.path.isdir(args.path):
        print(f"error: not a directory: {args.path}", file=sys.stderr)
        return 2

    scanner = scan(args.path)
    print(to_text(scanner))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(to_json(scanner), fh, indent=2)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(scanner))
    return 1 if counts(scanner.findings)["HIGH"] else 0


if __name__ == "__main__":
    sys.exit(main())

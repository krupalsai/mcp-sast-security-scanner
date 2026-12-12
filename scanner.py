"""MCP SAST security scanner — AccuKnox Step 2 assignment.

What it does, in plain words:
  1. Takes a GitHub repo (through the GitHub API) or a local folder.
  2. Reads each code file and checks it for four vulnerability classes:
     SQL injection, XSS, hard-coded secrets, and SSRF.
  3. Checks declared dependencies against the OSV.dev vulnerability
     database (second external API).
  4. Returns a structured report: type, file, line, severity, fix.

Design choices (kept simple on purpose, so every line can be explained):
  - Python files are checked with the `ast` module (real code structure,
    not just text matching), so a parameterized query is NOT flagged
    while an f-string query IS.
  - JavaScript/TypeScript and other text files are checked with
    focused regular expressions.
  - Only the Python standard library is used. No installs needed.
  - The scanner only READS code. It never executes the code it scans.
"""

import ast
import http.client
import json
import re
import urllib.request
import urllib.error
from pathlib import Path

# ---------------------------------------------------------------- findings

SEVERITY = {
    "sql_injection": "High",
    "xss": "High",
    "hardcoded_secret": "Critical",
    "ssrf": "Medium",
    "vulnerable_dependency": "High",
}

FIX = {
    "sql_injection": "Use parameterized queries (placeholders like ? or %s) "
                     "instead of building SQL with string formatting.",
    "xss": "Escape user data before putting it into HTML, or use "
           "textContent / framework auto-escaping instead of innerHTML.",
    "hardcoded_secret": "Move the secret to an environment variable or a "
                        "secret manager, and rotate the exposed value.",
    "ssrf": "Validate the URL against an allowlist of hosts before "
            "fetching it; never fetch a raw user-supplied URL.",
    "vulnerable_dependency": "Upgrade the package to a fixed version "
                             "named in the advisory.",
}


def finding(kind, file, line, evidence):
    return {
        "type": kind,
        "file": file,
        "line": line,
        "severity": SEVERITY[kind],
        "evidence": evidence.strip()[:160],
        "fix": FIX[kind],
    }


# ---------------------------------------------------------------- secrets

SECRET_NAME = re.compile(
    r"(password|passwd|api[_-]?key|secret|access[_-]?token|auth[_-]?token|private[_-]?key)",
    re.IGNORECASE,
)
SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "private key block"),
    (re.compile(r"ghp_[A-Za-z0-9]{36}"), "GitHub personal access token"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "API secret key"),
]
PLACEHOLDERS = {"", "changeme", "example", "placeholder", "your-key-here", "xxx", "test"}


def scan_secrets_text(text, filename):
    """Regex secret scan that works for any text file."""
    out = []
    for i, line in enumerate(text.splitlines(), start=1):
        for pattern, label in SECRET_PATTERNS:
            if pattern.search(line):
                out.append(finding("hardcoded_secret", filename, i,
                                   f"{label} found in code (value redacted)"))
        m = re.search(r"""(?i)(password|api[_-]?key|secret|token)\s*[:=]\s*['"]([^'"]{8,})['"]""", line)
        if m and m.group(2).lower() not in PLACEHOLDERS and "environ" not in line and "getenv" not in line:
            out.append(finding("hardcoded_secret", filename, i,
                               f"hard-coded {m.group(1)} assignment (value redacted)"))
    return out


# ---------------------------------------------------------------- python AST

SQL_CALLS = {"execute", "executemany", "executescript", "raw", "query"}
HTTP_CALLS = {"get", "post", "put", "delete", "request", "urlopen", "fetch"}


def _is_dynamic_string(node):
    """True if a string is built from variables (f-string, %, +, .format)."""
    if isinstance(node, ast.JoinedStr):  # f-string
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr == "format":
        return True
    return False


def _is_constant_string(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


class PythonVisitor(ast.NodeVisitor):
    def __init__(self, filename, source_lines):
        self.filename = filename
        self.lines = source_lines
        self.out = []

    def _evidence(self, node):
        line = self.lines[node.lineno - 1] if 0 < node.lineno <= len(self.lines) else ""
        return line

    def visit_Call(self, node):
        func = node.func
        name = ""
        if isinstance(func, ast.Attribute):
            name = func.attr
        elif isinstance(func, ast.Name):
            name = func.id

        # --- SQL injection: execute(f"...") / execute("..." % x) / execute("..." + x)
        if name in SQL_CALLS and node.args and _is_dynamic_string(node.args[0]):
            self.out.append(finding("sql_injection", self.filename, node.lineno,
                                    self._evidence(node)))

        # --- SSRF: requests.get(url_variable) / urlopen(user_input)
        if name in HTTP_CALLS and node.args and not _is_constant_string(node.args[0]):
            # ignore calls on local objects like session.get("key") style dict access:
            # only flag when the receiver looks like an HTTP client or bare urlopen
            receiver = ""
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                receiver = func.value.id
            # Only known HTTP-client receivers count. A generic `client.get`
            # (e.g. Flask's test client) is NOT an outbound HTTP request —
            # flagging it would be a false positive, found by scanning
            # pallets/flask live (12 false SSRF hits, all test-client calls).
            if name == "urlopen" or receiver in {"requests", "httpx", "urllib"}:
                self.out.append(finding("ssrf", self.filename, node.lineno,
                                        self._evidence(node)))

        # --- XSS: mark_safe(variable) / HttpResponse(f"<p>{x}</p>")
        if name == "mark_safe" and node.args and not _is_constant_string(node.args[0]):
            self.out.append(finding("xss", self.filename, node.lineno,
                                    self._evidence(node)))
        if name in {"HttpResponse", "Response"} and node.args and _is_dynamic_string(node.args[0]):
            self.out.append(finding("xss", self.filename, node.lineno,
                                    self._evidence(node)))
        self.generic_visit(node)

    def visit_Assign(self, node):
        # --- hard-coded secret: api_key = "...."
        for target in node.targets:
            tname = ""
            if isinstance(target, ast.Name):
                tname = target.id
            elif isinstance(target, ast.Attribute):
                tname = target.attr
            if tname and SECRET_NAME.search(tname) and _is_constant_string(node.value):
                if node.value.value.lower() not in PLACEHOLDERS and len(node.value.value) >= 8:
                    self.out.append(finding("hardcoded_secret", self.filename, node.lineno,
                                            f"hard-coded {tname} assignment (value redacted)"))
        self.generic_visit(node)


def scan_python(text, filename):
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return scan_secrets_text(text, filename)
    visitor = PythonVisitor(filename, text.splitlines())
    visitor.visit(tree)
    return visitor.out


# ---------------------------------------------------------------- JS / text

JS_RULES = [
    ("xss", re.compile(r"\.innerHTML\s*=\s*[^'\"]"), "innerHTML assigned a variable"),
    ("xss", re.compile(r"document\.write\s*\("), "document.write call"),
    ("xss", re.compile(r"dangerouslySetInnerHTML"), "dangerouslySetInnerHTML usage"),
    ("sql_injection", re.compile(r"\.(query|execute)\s*\(\s*`[^`]*\$\{"), "SQL template literal with interpolation"),
    ("sql_injection", re.compile(r"\.(query|execute)\s*\([^)]*\+\s*\w"), "SQL built by concatenation"),
    ("ssrf", re.compile(r"\bfetch\s*\(\s*(?!['\"])"), "fetch() with a variable URL"),
    ("ssrf", re.compile(r"axios\.(get|post)\s*\(\s*(?!['\"])"), "axios call with a variable URL"),
]


def scan_js(text, filename):
    out = []
    for i, line in enumerate(text.splitlines(), start=1):
        for kind, pattern, _label in JS_RULES:
            if pattern.search(line):
                out.append(finding(kind, filename, i, line))
    return out


# ---------------------------------------------------------------- dispatch

CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".rb", ".java", ".go"}


def scan_text(text, filename):
    ext = Path(filename).suffix.lower()
    findings = scan_secrets_text(text, filename)
    if ext == ".py":
        findings += [f for f in scan_python(text, filename)
                     if f["type"] != "hardcoded_secret"]  # secrets already covered
    elif ext in {".js", ".ts", ".jsx", ".tsx"}:
        findings += scan_js(text, filename)
    # de-duplicate identical (type, file, line)
    seen, unique = set(), []
    for f in findings:
        key = (f["type"], f["file"], f["line"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return sorted(unique, key=lambda f: (f["file"], f["line"], f["type"]))


def scan_path(root):
    root = Path(root)
    all_findings, files_scanned = [], 0
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.suffix.lower() in CODE_EXTENSIONS:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            files_scanned += 1
            all_findings += scan_text(text, str(path.relative_to(root)))
    return build_report(all_findings, files_scanned, source=str(root))


def build_report(findings, files_scanned, source):
    by_type, by_severity = {}, {}
    for f in findings:
        by_type[f["type"]] = by_type.get(f["type"], 0) + 1
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
    return {
        "source": source,
        "files_scanned": files_scanned,
        "total_findings": len(findings),
        "by_type": by_type,
        "by_severity": by_severity,
        "findings": findings,
    }


# ---------------------------------------------------------------- external API 1: GitHub

def _http_json(url, payload=None, timeout=20):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url, data=data,
        headers={"User-Agent": "accuknox-mcp-sast-scanner",
                 "Accept": "application/vnd.github+json",
                 "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def scan_github_repo(owner, repo, max_files=200):
    """Fetch a public repo's code files through the GitHub API and scan them."""
    meta = _http_json(f"https://api.github.com/repos/{owner}/{repo}")
    branch = meta.get("default_branch", "main")
    tree = _http_json(
        f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1")
    findings, scanned = [], 0
    for item in tree.get("tree", []):
        path = item.get("path", "")
        if item.get("type") != "blob" or Path(path).suffix.lower() not in CODE_EXTENSIONS:
            continue
        if scanned >= max_files:
            break
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
        try:
            with urllib.request.urlopen(
                    urllib.request.Request(raw_url, headers={"User-Agent": "accuknox-mcp-sast-scanner"}),
                    timeout=20) as resp:
                text = resp.read().decode("utf-8", errors="ignore")
        except (urllib.error.URLError, TimeoutError):
            continue
        scanned += 1
        findings += scan_text(text, path)
    return build_report(findings, scanned, source=f"github.com/{owner}/{repo}@{branch}")


# ---------------------------------------------------------------- external API 2: OSV.dev

def parse_requirements(text):
    """Parse requirements.txt lines into (name, version) pairs."""
    deps = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.!+-]+)", line)
        if m:
            deps.append((m.group(1), m.group(2)))
    return deps


def check_dependencies_osv(deps):
    """Ask OSV.dev whether each pinned package version has known vulns.

    Returns (findings, unchecked): `unchecked` lists packages whose OSV
    query failed (network blocked, timeout), so "no findings" is never
    confused with "could not check".
    """
    findings, unchecked = [], []
    for name, version in deps:
        try:
            result = _http_json("https://api.osv.dev/v1/query",
                                {"package": {"name": name, "ecosystem": "PyPI"},
                                 "version": version})
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError,
                OSError, http.client.HTTPException):
            unchecked.append(f"{name}=={version}")
            continue
        for vuln in result.get("vulns", []):
            findings.append(finding(
                "vulnerable_dependency", "requirements.txt", 0,
                f"{name}=={version} — {vuln.get('id', 'OSV advisory')}: "
                f"{(vuln.get('summary') or '')[:100]}"))
    return findings, unchecked


# ---------------------------------------------------------------- CLI

if __name__ == "__main__":
    import sys
    if len(sys.argv) >= 3 and sys.argv[1] == "github":
        owner, repo = sys.argv[2].split("/", 1)
        print(json.dumps(scan_github_repo(owner, repo), indent=2))
    elif len(sys.argv) >= 2:
        print(json.dumps(scan_path(sys.argv[1]), indent=2))
    else:
        print("usage: python3 scanner.py <folder>  |  python3 scanner.py github <owner/repo>")

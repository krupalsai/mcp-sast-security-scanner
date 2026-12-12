# MCP SAST Security Scanner

An MCP (Model Context Protocol) server that scans code for security
problems and returns a structured report. Built for the AccuKnox
AI Security Engineer Trainee assignment (Step 2).

## What it does

1. Takes a GitHub repo (fetched through the **GitHub API**) or a local folder.
2. Checks every code file for four vulnerability classes:
   - **SQL injection** — SQL built with f-strings, `%`, `+`, or `.format()`
   - **XSS** — `innerHTML` / `document.write` / `mark_safe` on user data
   - **Hard-coded secrets** — API keys, passwords, private keys in code
     (values are redacted in the report, never printed)
   - **SSRF** — HTTP requests sent to a variable, user-controlled URL
3. Checks pinned dependencies against the **OSV.dev API** (second
   external API). Packages that could not be checked are reported as
   *unchecked* — "no findings" is never confused with "could not check".
4. Returns a structured JSON report: vulnerability type, file, line,
   severity, evidence, and a fix suggestion for every finding.

## How it works

- **Python files** are parsed with the `ast` module, so the scanner
  understands code structure: a parameterized query
  (`execute("... ?", (id,))`) is safe and is not flagged, while an
  f-string query is flagged.
- **JavaScript/TypeScript** files are checked with focused patterns
  (template-literal SQL, `innerHTML`, `fetch(variableUrl)`, ...).
- **Secrets** are checked in every file with name + pattern rules
  (AWS keys, GitHub tokens, private-key blocks, `password = "..."`).
- The scanner only **reads** code. It never executes scanned code.
- Pure Python standard library — no installs, runs anywhere Python 3 runs.

## MCP interface

`mcp_server.py` speaks MCP over stdio (JSON-RPC), the same protocol
FastMCP implements:

- `scan_local_path(path)` — scan a folder on disk
- `scan_github_repo(owner, repo)` — fetch a public repo via the GitHub
  API and scan it

## Run it

```bash
python3 scanner.py fixtures              # scan a folder
python3 scanner.py github pallets/flask  # scan a GitHub repo
python3 mcp_server.py                    # start the MCP server (stdio)
python3 -m unittest -v                   # run the tests
```

## Measured results (10 Dec 2026)

- **16 unit tests, all passing.** The tests cover: all four
  vulnerability classes in Python and JavaScript fixtures, a clean
  fixture with zero findings, parameterized queries not flagged,
  environment-variable secrets not flagged, secret values redacted
  from reports, report structure, dependency parsing, and the MCP
  protocol (initialize / tools/list / tools/call).
- **Demo fixtures:** 3 files scanned, 9 findings — 3 hard-coded
  secrets (Critical), 2 SQL injection, 2 XSS, 2 SSRF — each with the
  exact file and line. The clean fixture produced 0 findings.
- **Live GitHub scan of `pallets/flask`:** 83 files scanned,
  **0 findings**. The first live run produced 12 SSRF hits that turned
  out to be false positives — Flask's *test client* (`client.get`)
  makes no outbound HTTP request. The rule was narrowed to known HTTP
  clients (`requests`, `httpx`, `urllib`, `urlopen`) and a regression
  test now locks that fix in.
- **OSV.dev dependency check:** the query code and requirements parser
  are in place and parser-tested. The live OSV query could not run in
  the build sandbox (outbound POST blocked there); the scanner reports
  those packages as *unchecked* rather than clean. To be re-run on a
  normal network before submission.

## Honest limits

- Regex/AST rules catch common patterns, not every variant. A variable
  renamed through several assignments can hide a SQL string from the
  AST check (no taint tracking yet).
- SSRF detection flags variable URLs sent through known HTTP clients;
  it does not prove the variable is user-controlled.
- This is a SAST tool: it reads code, it does not run the app. Dynamic
  testing (DAST) is covered separately in the auto-pentest design.

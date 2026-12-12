"""MCP server wrapper for the SAST scanner.

MCP (Model Context Protocol) lets an AI assistant call tools through a
standard JSON-RPC interface. This server speaks MCP over stdio using
only the standard library — the same protocol FastMCP implements, kept
small so every step is explainable:

  - `initialize`  -> server name + protocol version
  - `tools/list`  -> the two tools this server offers
  - `tools/call`  -> run a tool and return the report as JSON text

Tools:
  - scan_local_path(path)          scan a folder on disk
  - scan_github_repo(owner, repo)  fetch a public repo via the GitHub
                                   API and scan it

Safety: the tools only read code. They never execute scanned code,
never write files, and the GitHub tool only reads public repos.
"""

import json
import sys

from scanner import scan_path, scan_github_repo

TOOLS = [
    {
        "name": "scan_local_path",
        "description": "Run SAST checks (SQL injection, XSS, hard-coded "
                       "secrets, SSRF) on a local folder and return a "
                       "structured JSON report.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "scan_github_repo",
        "description": "Fetch a public GitHub repo through the GitHub API "
                       "and run the same SAST checks on its code files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "owner": {"type": "string"},
                "repo": {"type": "string"},
            },
            "required": ["owner", "repo"],
        },
    },
]


def handle_message(msg):
    """Handle one JSON-RPC message; return the response dict or None."""
    method = msg.get("method", "")
    msg_id = msg.get("id")
    params = msg.get("params", {}) or {}

    if method == "initialize":
        result = {
            "protocolVersion": "2024-11-05",
            "serverInfo": {"name": "mcp-sast-scanner", "version": "1.0.0"},
            "capabilities": {"tools": {}},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments", {}) or {}
        try:
            if name == "scan_local_path":
                report = scan_path(args["path"])
            elif name == "scan_github_repo":
                report = scan_github_repo(args["owner"], args["repo"])
            else:
                return {"jsonrpc": "2.0", "id": msg_id,
                        "error": {"code": -32602, "message": f"unknown tool: {name}"}}
        except Exception as exc:  # report the failure, never crash the server
            return {"jsonrpc": "2.0", "id": msg_id,
                    "result": {"content": [{"type": "text",
                                            "text": f"scan failed: {exc}"}],
                               "isError": True}}
        result = {"content": [{"type": "text", "text": json.dumps(report, indent=2)}]}
    elif method.startswith("notifications/"):
        return None  # notifications need no reply
    else:
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601, "message": f"method not found: {method}"}}

    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle_message(msg)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()

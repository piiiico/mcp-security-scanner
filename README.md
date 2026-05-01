# mcp-security-scanner

Scans MCP (Model Context Protocol) server repos for CWE-22 path traversal vulnerabilities. Point it at a GitHub repo. It tells you if arbitrary file reads are possible.

Catches the vulnerability class documented in [MCP Path Traversal: One Pattern, Dozens of Servers](https://agentlair.dev/blog/mcp-path-traversal-pattern). Found in 7+ CVEs in 2026, including CVE-2026-40576, CVE-2026-33989, CVE-2026-27735, and CVE-2026-32871.

Supports **Python** and **TypeScript/JavaScript** MCP servers.

## Quick start

```bash
# Scan a GitHub repo (Bun required)
bunx github:piiiico/mcp-security-scanner owner/repo

# Or clone and run directly
git clone https://github.com/piiiico/mcp-security-scanner
cd mcp-security-scanner
bun mcp-scan.ts owner/repo

# Full GitHub URL
bun mcp-scan.ts https://github.com/owner/repo

# Local directory
bun mcp-scan.ts /path/to/local/repo

# JSON output (for CI/automation)
bun mcp-scan.ts owner/repo --json
```

## Example output

Running against a known-vulnerable MCP server:

```
$ bun mcp-scan.ts haris-musa/excel-mcp-server

╔══ MCP Path Traversal Scanner (CWE-22) ══╗
║ Target : github.com/haris-musa/excel-mcp-server
║ Files  : 24 scanned, 1 MCP server file(s), 8 tool handler(s)
╚══════════════════════════════════════════╝

── HIGH [path-join-no-realpath] ──
   File    : server.py:94
   Lang    : python
   Issue   : os.path.join() result used without os.path.realpath() validation —
             path traversal possible if any argument is user-controlled
   Snippet :
             def read_excel(filename: str) -> dict:
           >     file_path = os.path.join(EXCEL_FILES_PATH, filename)
                 workbook = openpyxl.load_workbook(file_path)

Summary: 1 finding(s) — 1 HIGH
```

After patching (adding `os.path.realpath()` validation):

```
$ bun mcp-scan.ts haris-musa/excel-mcp-server

╔══ MCP Path Traversal Scanner (CWE-22) ══╗
║ Target : github.com/haris-musa/excel-mcp-server
║ Files  : 24 scanned, 1 MCP server file(s), 8 tool handler(s)
╚══════════════════════════════════════════╝

✅  No path traversal findings.
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | No findings |
| 1    | Vulnerabilities found |
| 2    | Error (bad URL, clone failure) |

## Detection patterns

### Python

| Pattern ID | Severity | What it catches |
|-----------|---------|-----------------|
| `path-join-no-realpath` | HIGH | `os.path.join()` without `os.path.realpath()` validation |
| `open-fstring` | HIGH | `open(f"...")` with interpolated user input |
| `open-variable` | HIGH | `open(variable)` with non-literal path |
| `pathlib-variable` | HIGH | `Path(variable)` without `.resolve()` check |
| `startswith-no-realpath` | MEDIUM | `startswith()` prefix check without prior `realpath()` normalization |
| `fstring-path-concat` | HIGH | f-string path assigned to variable |
| `base-dir-concat` | HIGH | `BASE_DIR + user_input` string concatenation |

### TypeScript / JavaScript

| Pattern ID | Severity | What it catches |
|-----------|---------|-----------------|
| `path-join-no-resolve` | HIGH | `path.join()` without `path.resolve()` + prefix check |
| `template-literal-path` | HIGH | Template literal in `path.join()` |
| `fs-call-variable-path` | HIGH | `fs.readFile/writeFile/readdir` with non-literal path |
| `fs-call-template-literal` | HIGH | `fs.*` call with template literal path |
| `startswith-no-resolve` | MEDIUM | `startsWith()` without `path.resolve()` normalization |
| `base-dir-concat` | HIGH | `baseDir + user_input` concatenation |
| `template-path-interpolation` | HIGH | `` `${baseDir}/...` `` with user variable |

## How it works

Shallow-clones the target repo, walks Python and TypeScript/JavaScript files, and skips `node_modules`, `dist`, test directories, and similar non-production paths. For each file, it checks for MCP server markers (imports, tool registrations). In MCP files, it scans for the vulnerable patterns listed above.

For each match, it checks a ±25-line window for validation code. If validation is present, it suppresses the finding. Remaining findings are reported with file path, line number, and a code snippet.

## Limitations

- Window-based analysis, not true data-flow. False positives possible when validation is in a different function.
- No inter-file analysis. Each file scanned independently.
- Pattern matching, not AST-based. Edge cases exist.

## Background

Path traversal in MCP servers is subtle. The pattern is: take a filename from the LLM/user, join it with a base directory, read the file. Without normalizing the path first, `../../etc/passwd` works. The fix is one line (`os.path.realpath()` in Python, `path.resolve()` in Node), but it's missing in a surprising number of real servers.

Read the full write-up: [agentlair.dev/blog/mcp-path-traversal-pattern](https://agentlair.dev/blog/mcp-path-traversal-pattern)

## License

MIT

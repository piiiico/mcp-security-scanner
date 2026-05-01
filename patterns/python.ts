/**
 * CWE-22 Path Traversal — Python pattern scanner.
 *
 * Detects vulnerabilities in MCP server Python files by scanning for:
 *   1. os.path.join() used without a subsequent realpath()/abspath() check
 *   2. open() / Path() with user-controlled or f-string paths
 *   3. startswith() prefix check without prior realpath() normalization
 *   4. MCP tool handlers making file ops with no validation at all
 *
 * Strategy: window-based (±WINDOW lines). If a realpath/abspath pattern is
 * found in the same window as the vulnerable pattern, we suppress the finding
 * (likely already guarded). Remaining matches are reported.
 */

import { readFileSync } from 'fs';
import type { Finding, FileScanResult } from './types.ts';

// ----- Tunables ---------------------------------------------------------------

const WINDOW = 25; // lines either side to check for validation patterns

// ----- MCP server detection --------------------------------------------------

// If any of these match the file content, treat it as an MCP server file.
const MCP_INDICATORS: RegExp[] = [
  /from\s+mcp\b/,
  /import\s+mcp\b/,
  /FastMCP/,
  /mcp\.server/,
  /modelcontextprotocol/i,
  /@mcp\.tool/,
  /@server\.tool/,
];

// Lines that register an MCP tool handler.
const TOOL_MARKER_PATTERNS: RegExp[] = [
  /@mcp\.tool/,
  /@server\.tool/,
  /\.tool\s*\(/,
  /add_tool\s*\(/,
  /register_tool\s*\(/,
  /server\.tool/,
];

// ----- Validation patterns (safe signs) ---------------------------------------

// If any of these match within ±WINDOW lines of a vulnerability, suppress it.
const REALPATH_PATTERNS: RegExp[] = [
  /os\.path\.realpath\s*\(/,
  /os\.path\.abspath\s*\(/,
  /Path\s*\([^)]*\)\.resolve\s*\(\s*\)/,
  /\.resolve\s*\(\s*\)/,    // pathlib Path.resolve()
  /realpath\s*\(/,
  /abspath\s*\(/,
];

// ----- Vulnerable line patterns -----------------------------------------------

interface LinePattern {
  id: string;
  regex: RegExp;
  description: string;
  severity: 'HIGH' | 'MEDIUM';
  /** Suppress if realpath validation found in context window. */
  suppressIfValidation: boolean;
  /**
   * If defined, the line must also match this for the finding to fire.
   * Use to narrow false positives.
   */
  mustAlsoMatch?: RegExp;
  /**
   * If defined and matched on the same line, suppress (already safe).
   */
  safeIfMatches?: RegExp;
}

const LINE_PATTERNS: LinePattern[] = [
  // 1. os.path.join with a variable second argument — classic traversal setup.
  //    We look for join(something, var) where var is NOT a string literal.
  {
    id: 'path-join-no-realpath',
    regex: /os\.path\.join\s*\(/,
    description:
      'os.path.join() result used without realpath()/abspath() validation — ' +
      'path traversal possible if any argument is user-controlled',
    severity: 'HIGH',
    suppressIfValidation: true,
  },

  // 2. open() with an f-string — user input interpolated directly.
  {
    id: 'open-fstring',
    regex: /\bopen\s*\(\s*f['"][^'"]*\{/,
    description:
      'open() with f-string path — user input interpolated directly into file path',
    severity: 'HIGH',
    suppressIfValidation: true,
  },

  // 3. open() with an apparent user-controlled variable (not a string literal).
  {
    id: 'open-variable',
    regex: /\bopen\s*\(\s*(?!['"`])(?!os\.path\.join)/,
    description:
      'open() called with non-literal path — verify path is validated before use',
    severity: 'HIGH',
    suppressIfValidation: true,
    safeIfMatches: /open\s*\(\s*__file__/, // __file__ is safe
  },

  // 4. pathlib Path() constructed from a variable (not a literal).
  {
    id: 'pathlib-variable',
    regex: /\bPath\s*\(\s*(?!['"`])(?!__file__)/,
    description:
      'pathlib.Path() constructed from variable — verify path stays within allowed directory',
    severity: 'HIGH',
    suppressIfValidation: true,
    safeIfMatches: /Path\s*\(\s*(?:__file__|os\.path\.dirname|os\.path\.abspath)/,
  },

  // 5. startswith() prefix check without prior realpath normalization.
  //    This is the MEDIUM pattern: validation exists but may be bypassable.
  {
    id: 'startswith-no-realpath',
    regex: /\.startswith\s*\(/,
    description:
      'startswith() path check without realpath() normalization — ' +
      'bypassable with /allowed/../escape or /allowed/../../../etc patterns',
    severity: 'MEDIUM',
    suppressIfValidation: true, // suppress if realpath IS in the window (correctly guarded)
  },

  // 6. f-string path concatenation assigned to a variable (not a raise/return message).
  //    Pattern: variable = f"...{path_var}..."  where the assignment looks like a path.
  {
    id: 'fstring-path-concat',
    regex: /\b(?:full_path|file_path|abs_path|base_path|resolved)\s*=\s*f['"][^'"]*\{[^}]*\}/,
    description:
      'f-string path assigned to variable — user-controlled variable may escape base directory',
    severity: 'HIGH',
    suppressIfValidation: true,
    // Suppress if f-string is in a raise/return context (it's a message, not a path)
    safeIfMatches: /^\s*(?:raise|return|print|logger|log)\b/,
  },

  // 7. String concatenation with a base directory variable.
  {
    id: 'base-dir-concat',
    regex: /(?:BASE_DIR|BASE_PATH|ALLOWED_DIR|ALLOWED_PATH|ROOT_DIR|WORK_DIR|base_dir|base_path|allowed_dir|root_dir|working_dir)\s*\+/,
    description:
      'Base directory concatenated with user input — use os.path.join() + realpath() instead',
    severity: 'HIGH',
    suppressIfValidation: true,
  },
];

// ----- Helpers ----------------------------------------------------------------

function buildSnippet(lines: string[], centerIdx: number): string {
  const start = Math.max(0, centerIdx - 2);
  const end = Math.min(lines.length - 1, centerIdx + 2);
  return lines
    .slice(start, end + 1)
    .map((l, i) => {
      const lineNo = start + i + 1;
      const marker = lineNo === centerIdx + 1 ? '>' : ' ';
      return `${marker} ${String(lineNo).padStart(4)}: ${l}`;
    })
    .join('\n');
}

function windowContent(lines: string[], centerIdx: number): string {
  const start = Math.max(0, centerIdx - WINDOW);
  const end = Math.min(lines.length - 1, centerIdx + WINDOW);
  return lines.slice(start, end + 1).join('\n');
}

function hasValidation(window: string): boolean {
  return REALPATH_PATTERNS.some((p) => p.test(window));
}

// ----- Main export ------------------------------------------------------------

export function scanPythonFile(
  filePath: string,
  relPath: string
): FileScanResult {
  let content: string;
  try {
    content = readFileSync(filePath, 'utf-8');
  } catch {
    return { findings: [], toolsFound: 0, isMCPFile: false };
  }

  // Is this an MCP server file?
  const isMCPFile = MCP_INDICATORS.some((p) => p.test(content));
  if (!isMCPFile) {
    return { findings: [], toolsFound: 0, isMCPFile: false };
  }

  const lines = content.split('\n');
  const toolsFound = lines.filter((l) =>
    TOOL_MARKER_PATTERNS.some((p) => p.test(l))
  ).length;

  const findings: Finding[] = [];
  const seenKeys = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    for (const pat of LINE_PATTERNS) {
      // Primary match
      if (!pat.regex.test(line)) continue;

      // Skip if safe pattern matches same line
      if (pat.safeIfMatches?.test(line)) continue;

      // Skip if requiresAlso doesn't match
      if (pat.mustAlsoMatch && !pat.mustAlsoMatch.test(line)) continue;

      // Check validation window
      if (pat.suppressIfValidation) {
        const win = windowContent(lines, i);
        if (hasValidation(win)) continue;
      }

      // Deduplicate (same pattern + near line)
      const key = `${pat.id}:${Math.floor(i / 3)}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);

      findings.push({
        file: relPath,
        line: i + 1,
        patternId: pat.id,
        description: pat.description,
        severity: pat.severity,
        snippet: buildSnippet(lines, i),
        language: 'python',
      });
    }
  }

  return { findings, toolsFound, isMCPFile };
}

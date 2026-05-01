/**
 * CWE-22 Path Traversal — TypeScript / JavaScript pattern scanner.
 *
 * Detects vulnerabilities in MCP server TS/JS files by scanning for:
 *   1. path.join() used without path.resolve() + prefix check
 *   2. fs calls with non-literal or template literal paths
 *   3. startsWith() prefix check without prior path.resolve() normalization
 *   4. Template literal paths that embed user-controlled variables
 *
 * Strategy: window-based (±WINDOW lines). If path.resolve() + startsWith is
 * found near the vulnerable pattern, suppress (likely correctly guarded).
 */

import { readFileSync } from 'fs';
import type { Finding, FileScanResult } from './types.ts';

// ----- Tunables ---------------------------------------------------------------

const WINDOW = 25;

// ----- MCP server detection --------------------------------------------------

const MCP_INDICATORS: RegExp[] = [
  /@modelcontextprotocol\/sdk/,
  /from ['"]@modelcontextprotocol/,
  /McpServer|FastMCP|Server\s*from/,
  /server\.tool\s*\(/,
  /server\.setRequestHandler\s*\(/,
  /server\.addTool\s*\(/,
  /registerTool\s*\(/,
  /createServer\s*\(/,
  /new\s+Server\s*\(/,
];

const TOOL_MARKER_PATTERNS: RegExp[] = [
  /server\.tool\s*\(/,
  /server\.setRequestHandler\s*\(/,
  /server\.addTool\s*\(/,
  /registerTool\s*\(/,
  /addHandler\s*\(/,
];

// ----- Validation patterns (safe signs) ---------------------------------------

// path.resolve() is the correct mitigation for JS/TS
const RESOLVE_PATTERNS: RegExp[] = [
  /path\.resolve\s*\(/,
  /resolve\s*\([^)]+\)\s*\.startsWith/,
  /path\.normalize\s*\(/,
  /realpathSync\s*\(/,
  /realpath\s*\(/,
  /fs\.realpathSync/,
  /fs\.realpath/,
];

// ----- Vulnerable line patterns -----------------------------------------------

interface LinePattern {
  id: string;
  regex: RegExp;
  description: string;
  severity: 'HIGH' | 'MEDIUM';
  suppressIfValidation: boolean;
  safeIfMatches?: RegExp;
  mustAlsoMatch?: RegExp;
}

const LINE_PATTERNS: LinePattern[] = [
  // 1. path.join() — classic setup for traversal when no resolve check follows.
  {
    id: 'path-join-no-resolve',
    regex: /\bpath\.join\s*\(/,
    description:
      'path.join() result used without path.resolve() + prefix validation — ' +
      'path traversal possible if any argument is user-controlled',
    severity: 'HIGH',
    suppressIfValidation: true,
  },

  // 2. Template literal in a path.join or direct fs call.
  {
    id: 'template-literal-path',
    regex: /(?:path\.join|path\.resolve)\s*\([^)]*`[^`]*\$\{/,
    description:
      'Template literal in path.join()/path.resolve() — user variable interpolated into path',
    severity: 'HIGH',
    suppressIfValidation: false, // even with resolve, interpolation is a smell
  },

  // 3. fs.readFile / writeFile / readdir / stat / unlink with non-literal path.
  {
    id: 'fs-call-variable-path',
    regex: /\bfs(?:\.promises)?\s*\.\s*(?:readFile|writeFile|readFileSync|writeFileSync|readdir|readdirSync|stat|statSync|lstat|lstatSync|unlink|unlinkSync|open|openSync|appendFile|appendFileSync|createReadStream|createWriteStream)\s*\(\s*(?!['"`])/,
    description:
      'fs call with non-literal path — verify path is validated with path.resolve() before use',
    severity: 'HIGH',
    suppressIfValidation: true,
  },

  // 4. fs call with template literal path.
  {
    id: 'fs-call-template-literal',
    regex: /\bfs(?:\.promises)?\s*\.\s*\w+\s*\(\s*`[^`]*\$\{/,
    description:
      'fs call with template literal path — user input may escape sandbox directory',
    severity: 'HIGH',
    suppressIfValidation: true,
  },

  // 5. startsWith() prefix check without resolve normalization.
  {
    id: 'startswith-no-resolve',
    regex: /\.startsWith\s*\(/,
    description:
      'startsWith() path check without path.resolve() normalization — ' +
      'bypassable with /allowed/../escape patterns',
    severity: 'MEDIUM',
    suppressIfValidation: true,
  },

  // 6. String/template literal path concatenation with a known base variable.
  {
    id: 'base-dir-concat',
    regex: /(?:BASE_DIR|BASE_PATH|ALLOWED_DIR|baseDir|basePath|allowedDir|rootDir|workDir|ROOT_DIR|WORK_DIR)\s*[+]/,
    description:
      'Base directory concatenated with another value — use path.join() + path.resolve() validation instead',
    severity: 'HIGH',
    suppressIfValidation: true,
  },

  // 7. Template literal path building: `${basePath}/${userInput}`.
  {
    id: 'template-path-interpolation',
    regex: /`[^`]*\$\{[^}]*(?:basePath|baseDir|BASE_DIR|BASE_PATH|allowedDir|rootDir)[^}]*\}[^`]*\$\{/,
    description:
      'Template literal path with base dir + user variable — verify resolve() is applied to result',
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
  return RESOLVE_PATTERNS.some((p) => p.test(window));
}

// ----- Main export ------------------------------------------------------------

export function scanTSFile(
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
      if (!pat.regex.test(line)) continue;
      if (pat.safeIfMatches?.test(line)) continue;
      if (pat.mustAlsoMatch && !pat.mustAlsoMatch.test(line)) continue;

      if (pat.suppressIfValidation) {
        const win = windowContent(lines, i);
        if (hasValidation(win)) continue;
      }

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
        language: 'typescript',
      });
    }
  }

  return { findings, toolsFound, isMCPFile };
}

#!/usr/bin/env bun
/**
 * mcp-scan — CWE-22 Path Traversal Scanner for MCP Servers
 *
 * Scans a GitHub repo (or local directory) for path traversal vulnerabilities
 * in MCP (Model Context Protocol) server code.
 *
 * Supports Python and TypeScript/JavaScript MCP servers.
 *
 * Usage:
 *   bun mcp-scan.ts <github-url | local-path> [--json] [--verbose]
 *
 * Exit codes:
 *   0 = clean (no findings)
 *   1 = vulnerabilities found
 *   2 = error (invalid input, clone failure, etc.)
 *
 * Examples:
 *   bun mcp-scan.ts https://github.com/owner/repo
 *   bun mcp-scan.ts owner/repo
 *   bun mcp-scan.ts /path/to/local/repo
 *   bun mcp-scan.ts owner/repo --json
 */

import { existsSync, readdirSync, statSync, rmSync } from 'fs';
import { join, extname, relative, basename } from 'path';
import { spawnSync } from 'child_process';
import { scanPythonFile } from './patterns/python.ts';
import { scanTSFile } from './patterns/typescript.ts';
import type { Finding } from './patterns/types.ts';

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function parseArgs() {
  const args = process.argv.slice(2);
  const target = args.find((a) => !a.startsWith('--')) ?? '';
  return {
    target,
    json: args.includes('--json'),
    verbose: args.includes('--verbose'),
  };
}

// ---------------------------------------------------------------------------
// GitHub URL → clone URL
// ---------------------------------------------------------------------------

function resolveTarget(target: string): { isLocal: boolean; path: string } {
  // Local path
  if (target.startsWith('/') || target.startsWith('./') || target.startsWith('../')) {
    return { isLocal: true, path: target };
  }
  if (existsSync(target)) {
    return { isLocal: true, path: target };
  }
  // GitHub URL or shorthand
  return { isLocal: false, path: target };
}

function buildCloneUrl(target: string): string {
  // Already a full https URL
  if (target.startsWith('https://')) {
    return target.endsWith('.git') ? target : `${target}.git`;
  }
  // github.com/owner/repo
  if (target.startsWith('github.com/')) {
    const clean = target.replace(/\.git$/, '');
    return `https://${clean}.git`;
  }
  // owner/repo shorthand
  const clean = target.replace(/\.git$/, '');
  return `https://github.com/${clean}.git`;
}

function cloneRepo(url: string, dest: string): { ok: boolean; error?: string } {
  const result = spawnSync(
    'git',
    ['clone', '--depth', '1', '--quiet', url, dest],
    {
      stdio: 'pipe',
      timeout: 120_000,
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
    }
  );
  if (result.status !== 0) {
    const stderr = result.stderr?.toString() ?? '';
    return { ok: false, error: stderr.trim() || 'git clone failed' };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// File walker
// ---------------------------------------------------------------------------

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', '__pycache__',
  'target', '.next', 'out', 'coverage', '.cache', 'vendor',
  '.venv', 'venv', 'env', '.tox', '.smithery',
]);

const SUPPORTED_EXTENSIONS = new Set(['py', 'ts', 'js', 'mjs', 'cjs']);

function walkFiles(dir: string): string[] {
  const results: string[] = [];
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return results;
  }
  for (const entry of entries) {
    if (SKIP_DIRS.has(entry)) continue;
    const full = join(dir, entry);
    let st;
    try { st = statSync(full); } catch { continue; }
    if (st.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (st.isFile()) {
      const ext = extname(entry).replace('.', '').toLowerCase();
      if (SUPPORTED_EXTENSIONS.has(ext)) {
        results.push(full);
      }
    }
  }
  return results;
}

// ---------------------------------------------------------------------------
// Test file detection
// ---------------------------------------------------------------------------

function isTestFile(relPath: string): boolean {
  const dirs = ['/__tests__/', '/test/', '/tests/', '/spec/', '/fixtures/', '/mocks/'];
  for (const d of dirs) {
    if (relPath.includes(d)) return true;
  }
  const file = basename(relPath).toLowerCase();
  if (/(^|[-_.])test([-_.]|$)/.test(file)) return true;
  if (/(^|[-_.])spec([-_.]|$)/.test(file)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Scan orchestration
// ---------------------------------------------------------------------------

function scanDirectory(repoRoot: string): {
  findings: Finding[];
  filesScanned: number;
  mcpFilesFound: number;
  toolsFound: number;
} {
  const files = walkFiles(repoRoot);
  const findings: Finding[] = [];
  let mcpFilesFound = 0;
  let toolsFound = 0;

  for (const file of files) {
    const relPath = relative(repoRoot, file);

    // Skip test files — they're expected to contain vulnerable patterns
    if (isTestFile(relPath)) continue;

    const ext = extname(file).replace('.', '').toLowerCase();
    let result;

    if (ext === 'py') {
      result = scanPythonFile(file, relPath);
    } else if (['ts', 'js', 'mjs', 'cjs'].includes(ext)) {
      result = scanTSFile(file, relPath);
    } else {
      continue;
    }

    if (result.isMCPFile) {
      mcpFilesFound++;
      toolsFound += result.toolsFound;
      findings.push(...result.findings);
    }
  }

  return { findings, filesScanned: files.length, mcpFilesFound, toolsFound };
}

// ---------------------------------------------------------------------------
// Output formatting
// ---------------------------------------------------------------------------

function severityColor(s: string): string {
  if (process.env.NO_COLOR) return s;
  if (s === 'HIGH') return `\x1b[31m${s}\x1b[0m`;    // red
  if (s === 'MEDIUM') return `\x1b[33m${s}\x1b[0m`;  // yellow
  return s;
}

function printHuman(
  target: string,
  findings: Finding[],
  filesScanned: number,
  mcpFilesFound: number,
  toolsFound: number
): void {
  const high = findings.filter((f) => f.severity === 'HIGH').length;
  const medium = findings.filter((f) => f.severity === 'MEDIUM').length;

  console.log(`\n╔══ MCP Path Traversal Scanner (CWE-22) ══╗`);
  console.log(`║ Target : ${target}`);
  console.log(`║ Files  : ${filesScanned} scanned, ${mcpFilesFound} MCP server file(s), ${toolsFound} tool handler(s)`);
  console.log(`╚══════════════════════════════════════════╝\n`);

  if (findings.length === 0) {
    console.log('✅  No path traversal findings.\n');
    return;
  }

  for (const f of findings) {
    console.log(`── ${severityColor(f.severity)} [${f.patternId}] ──`);
    console.log(`   File    : ${f.file}:${f.line}`);
    console.log(`   Lang    : ${f.language}`);
    console.log(`   Issue   : ${f.description}`);
    console.log(`   Snippet :`);
    for (const line of f.snippet.split('\n')) {
      console.log(`             ${line}`);
    }
    console.log('');
  }

  const parts: string[] = [];
  if (high > 0) parts.push(`${high} HIGH`);
  if (medium > 0) parts.push(`${medium} MEDIUM`);

  console.log(`Summary: ${findings.length} finding(s) — ${parts.join(', ')}`);
  console.log('');
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main() {
  const { target, json, verbose } = parseArgs();

  if (!target) {
    console.error('Usage: bun mcp-scan.ts <github-url | local-path> [--json] [--verbose]');
    process.exit(2);
  }

  const { isLocal, path: targetPath } = resolveTarget(target);

  let repoRoot: string;
  let tempDir: string | null = null;
  let repoLabel = target;

  if (isLocal) {
    if (!existsSync(targetPath)) {
      console.error(`Path not found: ${targetPath}`);
      process.exit(2);
    }
    repoRoot = targetPath;
  } else {
    // GitHub clone
    const cloneUrl = buildCloneUrl(target);
    const hash = Buffer.from(target).toString('base64url').slice(0, 12);
    tempDir = `/tmp/mcp-scan-${hash}`;

    if (existsSync(tempDir)) {
      rmSync(tempDir, { recursive: true, force: true });
    }

    if (!json) {
      process.stderr.write(`[mcp-scan] Cloning ${cloneUrl}...\n`);
    }

    const cloneResult = cloneRepo(cloneUrl, tempDir);
    if (!cloneResult.ok) {
      console.error(`Clone failed: ${cloneResult.error}`);
      process.exit(2);
    }

    repoRoot = tempDir;
    repoLabel = cloneUrl.replace('https://', '').replace('.git', '');
  }

  if (!json) {
    process.stderr.write(`[mcp-scan] Scanning...\n`);
  }

  const { findings, filesScanned, mcpFilesFound, toolsFound } = scanDirectory(repoRoot);

  // Cleanup
  if (tempDir) {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch { /* best-effort */ }
  }

  if (json) {
    const high = findings.filter((f) => f.severity === 'HIGH').length;
    const medium = findings.filter((f) => f.severity === 'MEDIUM').length;
    const output = {
      target: repoLabel,
      filesScanned,
      mcpFilesFound,
      toolsFound,
      findings,
      summary: {
        total: findings.length,
        high,
        medium,
      },
    };
    process.stdout.write(JSON.stringify(output, null, 2) + '\n');
  } else {
    printHuman(repoLabel, findings, filesScanned, mcpFilesFound, toolsFound);
  }

  process.exit(findings.length > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error(`Unexpected error: ${err}`);
  process.exit(2);
});

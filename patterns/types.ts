/**
 * Shared types for MCP CWE-22 path traversal scanner.
 */

export type Severity = 'HIGH' | 'MEDIUM';

export interface Finding {
  file: string;        // relative path from repo root
  line: number;        // 1-indexed
  patternId: string;   // e.g. 'path-join-no-realpath'
  description: string;
  severity: Severity;
  snippet: string;     // matching line with ±2 lines of context
  language: 'python' | 'typescript';
}

export interface FileScanResult {
  findings: Finding[];
  toolsFound: number;   // number of MCP tool handlers detected in this file
  isMCPFile: boolean;   // whether this file appears to be an MCP server
}

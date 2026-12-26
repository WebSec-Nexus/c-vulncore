// LSP 3.17 Diagnostics Converter & Range Resolution
// Zero external runtime dependencies - pure Node.js ESM

/**
 * LSP DiagnosticSeverity enumeration
 */
export const DiagnosticSeverity = {
  Error: 1,
  Warning: 2,
  Information: 3,
  Hint: 4,
};

/**
 * LSP DiagnosticTag enumeration
 */
export const DiagnosticTag = {
  Unnecessary: 1,
  Deprecated: 2,
};

/**
 * Map CVSS severity string to LSP DiagnosticSeverity code.
 * @param {string} severity
 * @returns {number}
 */
export function mapSeverityToLsp(severity) {
  const s = String(severity || '').toUpperCase();
  switch (s) {
    case 'CRITICAL':
    case 'HIGH':
      return DiagnosticSeverity.Error;
    case 'MEDIUM':
      return DiagnosticSeverity.Warning;
    case 'LOW':
      return DiagnosticSeverity.Information;
    default:
      return DiagnosticSeverity.Hint;
  }
}

/**
 * Extract numeric ID from CWE string (e.g. "CWE-120" -> "120").
 * @param {string} cwe
 * @returns {string|null}
 */
export function extractCweNumber(cwe) {
  if (!cwe) return null;
  const match = String(cwe).match(/CWE-(\d+)/i);
  return match ? match[1] : null;
}

/**
 * Locate precise column start and end for a finding within a given line of code.
 * @param {string} lineText
 * @param {object} finding
 * @returns {{ start: number, end: number }}
 */
export function resolveColumnRange(lineText = '', finding = {}) {
  if (!lineText) return { start: 0, end: 0 };

  // 1. Try finding.function or finding.symbol if specified
  const targetSymbol = finding.function || finding.symbol || finding.target;
  if (targetSymbol && lineText.includes(targetSymbol)) {
    const idx = lineText.indexOf(targetSymbol);
    return { start: idx, end: idx + targetSymbol.length };
  }

  // 2. Try common vulnerable function patterns associated with the rule
  const commonKeywords = [
    'strcpy', 'strcat', 'sprintf', 'vsprintf', 'gets',
    'free', 'kfree', 'kfree_skb', 'dev_kfree_skb',
    'printf', 'fprintf', 'syslog', 'snprintf',
    'malloc', 'calloc', 'realloc', 'kmalloc',
    'system', 'popen', 'execl',
    'fopen', 'open', 'openat',
    'rand', 'srand', 'random',
    'tmpnam', 'tempnam', 'mktemp',
    'reset', 'release', 'get', 'move',
    'spin_lock', 'spin_unlock', 'rcu_read_lock', 'rcu_read_unlock',
    'msleep', 'schedule', 'mutex_lock',
    'bpf_map_lookup_elem', 'skb_put', 'skb_push',
    'GFP_KERNEL', 'GFP_ATOMIC',
    'ucie_send_flit', 'ucie_receive_flit', 'd2d_stream_send', 'ucie_init_die',
    'ucie_dma_map', 'jtag_enable_d2d', 'dci_unlock_chiplet',
    'v_mem', 'potential', 'v_thresh', 'read_conductance', 'apply_programming_pulse',
    'pulse_cell', 'stdp_update', 'r_hrs', 'r_lrs'
  ];

  for (const kw of commonKeywords) {
    const idx = lineText.indexOf(kw);
    if (idx !== -1) {
      return { start: idx, end: idx + kw.length };
    }
  }

  // 3. Fallback: span the non-whitespace text of the line
  const match = lineText.match(/\S/);
  const start = match ? match.index : 0;
  const end = Math.max(start + 1, lineText.trimEnd().length);
  return { start, end };
}

/**
 * Convert a c-vulncore finding into an LSP Diagnostic.
 * @param {object} finding
 * @param {string[]} lines
 * @returns {object}
 */
export function findingToDiagnostic(finding, lines = []) {
  const lineNum = Math.max(1, finding.line || 1);
  const zeroBasedLine = lineNum - 1;
  const lineText = zeroBasedLine < lines.length ? lines[zeroBasedLine] : '';

  const { start: colStart, end: colEnd } = resolveColumnRange(lineText, finding);

  const severityLevel = mapSeverityToLsp(finding.cvss?.severity || finding.severity);
  const cweNum = extractCweNumber(finding.cwe);

  const diagnostic = {
    range: {
      start: { line: zeroBasedLine, character: colStart },
      end: { line: zeroBasedLine, character: colEnd },
    },
    severity: severityLevel,
    code: finding.ruleId || 'C-SEC',
    source: 'c-vulncore',
    message: `[${finding.ruleId || 'C-SEC'}] ${finding.title || 'Security Finding'}: ${finding.message || ''}`,
    data: {
      ruleId: finding.ruleId,
      cwe: finding.cwe,
      owasp: finding.owasp,
      cvss: finding.cvss,
      function: finding.function,
      line: lineNum,
      lineText,
    },
  };

  if (cweNum) {
    diagnostic.codeDescription = {
      href: `https://cwe.mitre.org/data/definitions/${cweNum}.html`,
    };
  }

  // Mark deprecated functions with Deprecated tag
  if (finding.function === 'gets' || finding.function === 'tmpnam' || finding.function === 'mktemp') {
    diagnostic.tags = [DiagnosticTag.Deprecated];
  }

  return diagnostic;
}

/**
 * Convert a list of findings to LSP diagnostics for a document.
 * @param {object[]} findings
 * @param {string} sourceCode
 * @returns {object[]}
 */
export function convertFindingsToDiagnostics(findings = [], sourceCode = '') {
  const lines = sourceCode.split(/\r?\n/);
  return findings.map((f) => findingToDiagnostic(f, lines));
}

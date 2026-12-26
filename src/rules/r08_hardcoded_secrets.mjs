// C-SEC-008: Hardcoded Secrets & Private Keys (PEM banners, API tokens)
// CWE-798: Use of Hard-coded Credentials
// OWASP: A07:2026 - Identification and Authentication Failures

import { walk } from '../core/c_ast_parser.mjs';

const SECRET_PATTERNS = [
  { name: 'PEM Private Key', regex: /-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH)?\s*PRIVATE KEY-----/ },
  { name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'GitHub Personal Access Token', regex: /\bghp_[a-zA-Z0-9]{36}\b/ },
  { name: 'High-Entropy API/Secret Token', regex: /\b(?:sk_live|key|token|secret)_[a-zA-Z0-9_]{20,}\b/i },
];

const SECRET_NAME_REGEX = /(?:api[_-]?key|secret|password|access[_-]?token|private[_-]?key)/i;

export const rule = {
  id: 'C-SEC-008',
  name: 'Hardcoded Secrets & Private Keys',
  cwe: 'CWE-798',
  owasp: 'A07:2026 - Identification and Authentication Failures',
  cvss: {
    score: 8.9,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
  },

  check(ast, context) {
    const findings = [];
    const reportedLines = new Set();

    walk(ast, {
      enter(node) {
        // 1. Check string literals against token patterns
        if (node.type === 'Literal' && node.isString) {
          const val = node.value;
          for (const pattern of SECRET_PATTERNS) {
            if (pattern.regex.test(val)) {
              if (!reportedLines.has(node.line)) {
                reportedLines.add(node.line);
                findings.push({
                  ruleId: 'C-SEC-008',
                  title: `Hardcoded ${pattern.name}`,
                  line: node.line,
                  secretType: pattern.name,
                  message: `Hardcoded secret/credential detected at line ${node.line} (${pattern.name}). Private keys and sensitive tokens must never be embedded in source code. Use environment variables (getenv) or hardware security modules (HSM).`,
                  cwe: 'CWE-798',
                  cvss: rule.cvss,
                  owasp: rule.owasp,
                });
              }
              break;
            }
          }

          // Check line text for secret assignment pattern
          const lineText = context.getLineText(node.line);
          if (
            /(?:api[_-]?key|secret|password|access[_-]?token)\s*=\s*["'][a-zA-Z0-9_+\/=-]{16,}["']/i.test(lineText)
          ) {
            if (!reportedLines.has(node.line)) {
              reportedLines.add(node.line);
              findings.push({
                ruleId: 'C-SEC-008',
                title: 'Hardcoded Generic High-Entropy Secret Key',
                line: node.line,
                secretType: 'Generic High-Entropy Secret Key',
                message: `Hardcoded secret/credential detected at line ${node.line} (Generic High-Entropy Secret Key). Private keys and sensitive tokens must never be embedded in source code. Use environment variables (getenv) or hardware security modules (HSM).`,
                cwe: 'CWE-798',
                cvss: rule.cvss,
                owasp: rule.owasp,
              });
            }
          }
        }

        // 2. Check variable declarations with secret names assigned string literals
        if (node.type === 'VariableDeclaration') {
          for (const d of node.declarators || []) {
            if (
              d.name &&
              SECRET_NAME_REGEX.test(d.name) &&
              d.init &&
              d.init.type === 'Literal' &&
              d.init.isString &&
              d.init.value.length >= 16
            ) {
              if (!reportedLines.has(node.line)) {
                reportedLines.add(node.line);
                findings.push({
                  ruleId: 'C-SEC-008',
                  title: 'Hardcoded High-Entropy Secret Variable',
                  line: node.line,
                  secretType: 'Generic High-Entropy Secret Key',
                  message: `Sensitive credential variable '${d.name}' assigned hardcoded string literal at line ${node.line}. Use environment variables (getenv) or secret managers instead.`,
                  cwe: 'CWE-798',
                  cvss: rule.cvss,
                  owasp: rule.owasp,
                });
              }
            }
          }
        }
      },
    });

    return findings;
  },
};

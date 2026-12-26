// Enterprise Cryptographic Zero-Knowledge Circuit Subsystem: ZK Constraint Auditor
// Static & Symbolic Verification of Circom, Halo2, and PlonK R1CS Arithmetic Constraint Systems
// CWE-682: Incorrect Calculation
// CWE-369: Divide By Zero
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// OWASP: A08:2026 - Software and Data Integrity Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * ZK Constraint Finding Types.
 */
export const ZkConstraintFindingType = {
  ZK_UNDERCONSTRAINED_DIVISION: 'ZK_UNDERCONSTRAINED_DIVISION',
  ZK_UNCONSTRAINED_POLYNOMIAL_GATE: 'ZK_UNCONSTRAINED_POLYNOMIAL_GATE',
  ZK_HIGH_DEGREE_GATE_OVERFLOW: 'ZK_HIGH_DEGREE_GATE_OVERFLOW',
};

const ZK_FRAMEWORK_PATTERNS = {
  CIRCOM: /(?:calcWitness|Circom_CalcWitness|FrElement|Fr_div|Fr_inv|Fr_mul|Fr_sub|Fr_add|circom)/i,
  HALO2: /(?:halo2|AdviceColumn|FixedColumn|InstanceColumn|StandardPlonk|ConstraintSystem)/i,
  PLONK: /(?:plonk|Q_L|Q_R|Q_O|Q_M|Q_C|arithmetic_gate|lookup_table)/i,
  BELLMAN: /(?:bellman|LinearCombination|Variable|cs->enforce|cs\.enforce)/i,
};

const FIELD_DIV_PATTERNS = /(?:Fr_div\s*\(\s*([^,]+)\s*,\s*([^,]+)\s*,\s*([^)]+)\)|mpz_tdiv_q\s*\(|field_div\s*\(\s*([^,]+)\s*,\s*([^)]+)\)|Fr_inv\s*\(\s*([^,]+)\s*,\s*([^)]+)\))/;
const FIELD_DIV_OPERATOR_PATTERN = /([a-zA-Z0-9_]+)\s*(?:\/|\/=)\s*([a-zA-Z0-9_]+)/;

const NON_ZERO_CHECK_PATTERNS = /(?:Fr_isZero\s*\(\s*&?([a-zA-Z0-9_]+)\s*\)|assert\s*\(\s*!Fr_isZero|assert\s*\(\s*([a-zA-Z0-9_]+)\s*!=\s*0|assert_non_zero|is_non_zero|Fr_isTrue\s*\(\s*&?([a-zA-Z0-9_]+)\s*\)|check_non_zero|enforce_non_zero)/;
const INVERSE_CONSTRAINT_PATTERNS = /(?:cs->enforce(?:_constraint)?\s*\(\s*&?([a-zA-Z0-9_]+)\s*,\s*&?([a-zA-Z0-9_]+)\s*,\s*&?(?:Fr_one|one|1)\s*\)|add_constraint\s*\(\s*([a-zA-Z0-9_]+)\s*,\s*([a-zA-Z0-9_]+)\s*,\s*(?:Fr_one|1)\s*\))/;

const R1CS_CONSTRAINT_CALL_PATTERNS = /(?:cs->enforce|cs\.enforce|add_constraint|r1cs_add_constraint|addConstraint|check_constraint|enforce_constraint|assert_constraint)/;
const POLYNOMIAL_ASSIGNMENT_PATTERNS = /(?:signal\[\s*([a-zA-Z0-9_]+)\s*\]\s*=\s*([^;]+)|Fr_mul\s*\(\s*&?([a-zA-Z0-9_]+)\s*,\s*&?([a-zA-Z0-9_]+)\s*,\s*&?([a-zA-Z0-9_]+)\s*\)|([a-zA-Z0-9_]+)\s*=\s*([a-zA-Z0-9_]+)\s*\*\s*([a-zA-Z0-9_]+))/;

function stripComment(str) {
  return (str || '').replace(/\/\/.*|\/\*[\s\S]*?\*\//g, '');
}

function walkTree(node, callback) {
  walk(node, {
    enter(child) {
      if (child && child.type) {
        callback(child);
      }
    },
  });
}

export class ZkConstraintAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  detectFramework(sourceText = '', filePath = '') {
    const ext = filePath.split('.').pop()?.toLowerCase();
    if (ext === 'circom' || ZK_FRAMEWORK_PATTERNS.CIRCOM.test(sourceText)) {
      return 'CIRCOM_R1CS';
    }
    if (ZK_FRAMEWORK_PATTERNS.HALO2.test(sourceText)) {
      return 'HALO2';
    }
    if (ZK_FRAMEWORK_PATTERNS.PLONK.test(sourceText)) {
      return 'PLONK';
    }
    if (ZK_FRAMEWORK_PATTERNS.BELLMAN.test(sourceText)) {
      return 'BELLMAN';
    }
    return 'GENERIC_ZK';
  }

  auditZkConstraintAst(ast, filePath = 'anonymous.cpp', context = {}) {
    const findings = [];
    const summary = {
      zkAudited: true,
      framework: 'GENERIC_ZK',
      totalZkConstraintViolations: 0,
      underconstrainedDivisions: 0,
      unconstrainedGates: 0,
      highDegreeOverflows: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const rawLines = context.lines || sourceText.split(/\r?\n/);
    const lines = rawLines.map(stripComment);

    summary.framework = this.detectFramework(sourceText, filePath);

    // Track non-zero checked variables and inverse constraints
    const nonZeroCheckedVars = new Set();
    const inverseConstrainedVars = new Set();
    const constrainedSignals = new Set();

    // Pre-pass: Collect all non-zero checks, inversion constraints, and R1CS constraints
    lines.forEach((lineText, idx) => {
      // 1. Non-zero checks: assert(!Fr_isZero(&b)) or check_non_zero(b)
      const nzMatch = lineText.match(NON_ZERO_CHECK_PATTERNS);
      if (nzMatch) {
        const v = (nzMatch[1] || nzMatch[2] || nzMatch[3] || '').replace(/^&/, '').trim();
        if (v) nonZeroCheckedVars.add(v);
      }

      // 2. Inverse constraints: cs->enforce(&b, &b_inv, &Fr_one)
      const invMatch = lineText.match(INVERSE_CONSTRAINT_PATTERNS);
      if (invMatch) {
        const v1 = (invMatch[1] || '').replace(/^&/, '').trim();
        const v2 = (invMatch[2] || '').replace(/^&/, '').trim();
        if (v1) inverseConstrainedVars.add(v1);
        if (v2) inverseConstrainedVars.add(v2);
      }

      // 3. R1CS constraint calls
      if (R1CS_CONSTRAINT_CALL_PATTERNS.test(lineText)) {
        const words = lineText.match(/[a-zA-Z0-9_]+/g) || [];
        for (const w of words) {
          constrainedSignals.add(w);
        }
      }
    });

    // Pass 1: Audit Field Division & Inversion (C-SEC-044 Under-Constrained Polynomial Gate / Missing Non-Zero Divisor)
    lines.forEach((lineText, idx) => {
      const lineNo = idx + 1;
      const trimmed = lineText.trim();

      // Skip function signatures, extern declarations, and typedefs
      if (
        trimmed.startsWith('extern ') ||
        trimmed.startsWith('typedef ') ||
        (trimmed.endsWith(';') && trimmed.includes('(') && (trimmed.startsWith('void ') || trimmed.startsWith('bool ') || trimmed.startsWith('int ') || trimmed.startsWith('FrElement ')))
      ) {
        return;
      }

      // Check Fr_div(res, a, b) or Fr_inv(res, b)
      const divMatch = lineText.match(FIELD_DIV_PATTERNS);
      if (divMatch) {
        // Fr_div(res, a, b) -> divisor is b (divMatch[3])
        // Fr_inv(res, b) -> divisor is b (divMatch[7])
        // field_div(a, b) -> divisor is b (divMatch[5])
        let divisorVar = (divMatch[3] || divMatch[7] || divMatch[5] || '').replace(/^&/, '').trim();

        if (divisorVar && !nonZeroCheckedVars.has(divisorVar) && !inverseConstrainedVars.has(divisorVar)) {
          findings.push({
            type: ZkConstraintFindingType.ZK_UNDERCONSTRAINED_DIVISION,
            ruleId: 'C-SEC-044',
            severity: 'CRITICAL',
            line: lineNo,
            column: 1,
            message: `Finite field division or inversion on divisor variable '${divisorVar}' without non-zero constraint assertion or field inverse enforcement. An attacker can supply a zero witness to forge valid proofs or trigger prover division-by-zero crashes.`,
            remediation: `Assert non-zero divisor state via 'if (Fr_isZero(&${divisorVar})) return CIRCOM_ERROR_DIV_BY_ZERO;' and enforce inverse constraint 'cs->enforce_constraint(&${divisorVar}, &${divisorVar}_inv, &Fr_one);'.`,
            evidence: lineText.trim(),
            zkFramework: summary.framework,
            divisor: divisorVar,
            cwe: 'CWE-682',
            owasp: 'A08:2026 - Software and Data Integrity Failures',
            cvss: {
              score: 8.8,
              severity: 'CRITICAL',
              vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
            },
          });
          summary.underconstrainedDivisions++;
        }
      }

      // Check field division operator on types: a / b or a /= b
      if ((lineText.includes('/') || lineText.includes('/=')) && (lineText.includes('FrElement') || lineText.includes('Field') || lineText.includes('Fr_') || summary.framework !== 'GENERIC_ZK')) {
        const opMatch = lineText.match(FIELD_DIV_OPERATOR_PATTERN);
        if (opMatch && !lineText.includes('//') && !lineText.includes('/*')) {
          const divisorVar = opMatch[2].trim();
          if (
            divisorVar &&
            !nonZeroCheckedVars.has(divisorVar) &&
            !inverseConstrainedVars.has(divisorVar) &&
            !['2', '4', '8', '16', '32', '64'].includes(divisorVar)
          ) {
            // Only report if not already reported on this line
            const alreadyReported = findings.some((f) => f.line === lineNo && f.type === ZkConstraintFindingType.ZK_UNDERCONSTRAINED_DIVISION);
            if (!alreadyReported) {
              findings.push({
                type: ZkConstraintFindingType.ZK_UNDERCONSTRAINED_DIVISION,
                ruleId: 'C-SEC-044',
                severity: 'CRITICAL',
                line: lineNo,
                column: 1,
                message: `Field division operator with divisor '${divisorVar}' lacks non-zero check or R1CS inverse constraint.`,
                remediation: `Add non-zero validation guard 'assert(!Fr_isZero(&${divisorVar}))' and enforce inversion equality in the R1CS constraint matrix.`,
                evidence: lineText.trim(),
                zkFramework: summary.framework,
                divisor: divisorVar,
                cwe: 'CWE-682',
                owasp: 'A08:2026 - Software and Data Integrity Failures',
                cvss: {
                  score: 8.8,
                  severity: 'CRITICAL',
                  vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
                },
              });
              summary.underconstrainedDivisions++;
            }
          }
        }
      }
    });

    // Pass 2: Audit Unconstrained Polynomial Gates & Assignments
    // When intermediate polynomial products or output signals are assigned without adding an R1CS constraint
    lines.forEach((lineText, idx) => {
      const lineNo = idx + 1;
      const trimmed = lineText.trim();

      if (
        trimmed.startsWith('extern ') ||
        trimmed.startsWith('typedef ') ||
        (trimmed.endsWith(';') && trimmed.includes('(') && (trimmed.startsWith('void ') || trimmed.startsWith('bool ') || trimmed.startsWith('int ') || trimmed.startsWith('FrElement ')))
      ) {
        return;
      }

      // 1. Fr_mul(&out_gate, &a, &b)
      const frMulMatch = lineText.match(/Fr_mul\s*\(\s*&?([a-zA-Z0-9_]+)\s*,\s*([^,]+)\s*,\s*([^)]+)\)/);
      if (frMulMatch) {
        const outputSignal = frMulMatch[1].trim();
        const factor1 = frMulMatch[2].replace(/^&/, '').trim();
        const factor2 = frMulMatch[3].replace(/^&/, '').trim();

        if (outputSignal && (outputSignal.startsWith('out') || outputSignal.startsWith('signal') || outputSignal.startsWith('res') || outputSignal.includes('gate'))) {
          const isConstrained = constrainedSignals.has(outputSignal);
          const hasAdjacentEnforce = lines.slice(Math.max(0, idx - 4), Math.min(lines.length, idx + 5)).some(
            (nearbyLine) => R1CS_CONSTRAINT_CALL_PATTERNS.test(nearbyLine) && nearbyLine.includes(outputSignal)
          );

          if (!isConstrained && !hasAdjacentEnforce) {
            findings.push({
              type: ZkConstraintFindingType.ZK_UNCONSTRAINED_POLYNOMIAL_GATE,
              ruleId: 'C-SEC-044',
              severity: 'HIGH',
              line: lineNo,
              column: 1,
              message: `Polynomial gate assignment to '${outputSignal}' without accompanying R1CS quadratic constraint enforcement. An unconstrained intermediate witness allows arbitrary proof malleability.`,
              remediation: `Bind assignment to circuit constraint system via 'cs->enforce_constraint(&${factor1 || 'signalA'}, &${factor2 || 'signalB'}, &${outputSignal});'.`,
              evidence: lineText.trim(),
              zkFramework: summary.framework,
              signal: outputSignal,
              cwe: 'CWE-682',
              owasp: 'A08:2026 - Software and Data Integrity Failures',
              cvss: {
                score: 8.4,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
              },
            });
            summary.unconstrainedGates++;
          }
        }
      }

      // 2. out = a * b
      const multMatch = lineText.match(/([a-zA-Z0-9_]+)\s*=\s*([a-zA-Z0-9_]+)\s*\*\s*([a-zA-Z0-9_]+)/);
      if (multMatch && !frMulMatch) {
        const outputSignal = multMatch[1].trim();
        const factor1 = multMatch[2].trim();
        const factor2 = multMatch[3].trim();

        if (outputSignal && (outputSignal.startsWith('out') || outputSignal.startsWith('signal') || outputSignal.startsWith('res') || outputSignal.includes('gate'))) {
          const isConstrained = constrainedSignals.has(outputSignal);
          const hasAdjacentEnforce = lines.slice(Math.max(0, idx - 4), Math.min(lines.length, idx + 5)).some(
            (nearbyLine) => R1CS_CONSTRAINT_CALL_PATTERNS.test(nearbyLine) && nearbyLine.includes(outputSignal)
          );

          if (!isConstrained && !hasAdjacentEnforce) {
            findings.push({
              type: ZkConstraintFindingType.ZK_UNCONSTRAINED_POLYNOMIAL_GATE,
              ruleId: 'C-SEC-044',
              severity: 'HIGH',
              line: lineNo,
              column: 1,
              message: `Polynomial gate assignment to '${outputSignal}' without accompanying R1CS quadratic constraint enforcement. An unconstrained intermediate witness allows arbitrary proof malleability.`,
              remediation: `Bind assignment to circuit constraint system via 'cs->enforce_constraint(&${factor1}, &${factor2}, &${outputSignal});'.`,
              evidence: lineText.trim(),
              zkFramework: summary.framework,
              signal: outputSignal,
              cwe: 'CWE-682',
              owasp: 'A08:2026 - Software and Data Integrity Failures',
              cvss: {
                score: 8.4,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
              },
            });
            summary.unconstrainedGates++;
          }
        }
      }

      // Check high degree polynomial gate (e.g. degree > 3 in PlonK custom gates)
      if (
        summary.framework === 'PLONK' &&
        (lineText.includes('poly_degree') || lineText.includes('degree =') || lineText.includes('pow('))
      ) {
        const degMatch = lineText.match(/(?:degree\s*=\s*|pow\([^,]+,\s*)(\d+)/);
        if (degMatch) {
          const degree = parseInt(degMatch[1], 10);
          if (degree > 3) {
            findings.push({
              type: ZkConstraintFindingType.ZK_HIGH_DEGREE_GATE_OVERFLOW,
              ruleId: 'C-SEC-044',
              severity: 'MEDIUM',
              line: lineNo,
              column: 1,
              message: `Custom polynomial gate degree ${degree} exceeds standard PlonK quotient splitting limit (max degree 3). Requires quotient decomposition gates.`,
              remediation: `Split polynomial gate into intermediate degree-2 quotient gates using auxiliary selector columns.`,
              evidence: lineText.trim(),
              zkFramework: summary.framework,
              degree,
              cwe: 'CWE-682',
              owasp: 'A08:2026 - Software and Data Integrity Failures',
              cvss: {
                score: 6.5,
                severity: 'MEDIUM',
                vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:M/A:N',
              },
            });
            summary.highDegreeOverflows++;
          }
        }
      }
    });

    summary.totalZkConstraintViolations = findings.length;
    return { findings, summary };
  }
}

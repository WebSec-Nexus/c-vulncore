// Enterprise Cryptographic Zero-Knowledge Circuit Subsystem: Witness Soundness Auditor
// Static Analysis of C/C++ Prover Witness Generation Routines and Constraint Desynchronization
// CWE-682: Incorrect Calculation
// CWE-354: Improper Validation of Integrity Check Value
// OWASP: A08:2026 - Software and Data Integrity Failures
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Witness Soundness Finding Types.
 */
export const WitnessSoundnessFindingType = {
  ZK_WITNESS_CONSTRAINT_DESYNC: 'ZK_WITNESS_CONSTRAINT_DESYNC',
  ZK_UNCONSTRAINED_PRIVATE_SIGNAL: 'ZK_UNCONSTRAINED_PRIVATE_SIGNAL',
  ZK_UNSOUND_WITNESS_BRANCH: 'ZK_UNSOUND_WITNESS_BRANCH',
};

const BIT_OP_PATTERNS = /(?:>>|<<|&|\||\^|%)\s*(?:\d+|0x[0-9a-fA-F]+|[a-zA-Z0-9_]+)/;
const RANGE_CONSTRAINT_PATTERNS = /(?:num2bits|bit_decomposition|check_range|RangeProof|assert_bit|enforce_bits|enforce_range|less_than|assert_boolean)/i;

const PRIVATE_SIGNAL_DECL_PATTERNS = /(?:signal\s+input\s+([a-zA-Z0-9_]+)|FrElement\s+([a-zA-Z0-9_]*(?:private|secret|witness)[a-zA-Z0-9_]*)|AdviceColumn\s+([a-zA-Z0-9_]+)|witness_input\[\s*([a-zA-Z0-9_]+)\s*\])/i;
const BOOLEAN_CONSTRAINT_PATTERNS = /(?:enforce_constraint\s*\([^,]+,\s*&?one_sub_[^,]+,\s*&?Fr_zero|add_constraint\s*\([^,]+,\s*1\s*-\s*[^,]+,\s*0\)|assert_boolean|boolean_gate)/;

const UNSOUND_BRANCH_PATTERNS = /if\s*\(\s*(?:secret_|witness_|priv_|is_valid|check_)\s*([a-zA-Z0-9_]*)/;

function stripComment(str) {
  return (str || '').replace(/\/\/.*|\/\*[\s\S]*?\*\//g, '');
}

export class WitnessSoundnessAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  detectFramework(sourceText = '', filePath = '') {
    const ext = filePath.split('.').pop()?.toLowerCase();
    if (ext === 'circom' || sourceText.includes('FrElement') || sourceText.includes('calcWitness')) {
      return 'CIRCOM_R1CS';
    }
    if (sourceText.includes('halo2') || sourceText.includes('AdviceColumn')) {
      return 'HALO2';
    }
    if (sourceText.includes('plonk') || sourceText.includes('Q_L')) {
      return 'PLONK';
    }
    if (sourceText.includes('bellman') || sourceText.includes('LinearCombination')) {
      return 'BELLMAN';
    }
    return 'GENERIC_ZK';
  }

  auditWitnessSoundnessAst(ast, filePath = 'anonymous.cpp', context = {}) {
    const findings = [];
    const summary = {
      witnessAudited: true,
      framework: 'GENERIC_ZK',
      totalWitnessSoundnessViolations: 0,
      witnessConstraintDesyncs: 0,
      unconstrainedPrivateSignals: 0,
      unsoundWitnessBranches: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const rawLines = context.lines || sourceText.split(/\r?\n/);
    const lines = rawLines.map(stripComment);

    summary.framework = this.detectFramework(sourceText, filePath);

    // Track declared private signals and boolean constraints
    const declaredPrivateSignals = new Map(); // name -> line
    const booleanConstrainedSignals = new Set();
    let hasGlobalRangeProof = false;

    // Pre-pass: Collect declared private signals and constraints
    lines.forEach((lineText, idx) => {
      const lineNo = idx + 1;

      // Range proof check
      if (RANGE_CONSTRAINT_PATTERNS.test(lineText)) {
        hasGlobalRangeProof = true;
      }

      // Private signal declarations
      const privMatch = lineText.match(PRIVATE_SIGNAL_DECL_PATTERNS);
      if (privMatch) {
        const sigName = privMatch[1] || privMatch[2] || privMatch[3] || privMatch[4];
        if (sigName) {
          declaredPrivateSignals.set(sigName, lineNo);
        }
      }

      // Boolean constraints: e.g. cs->enforce_constraint(&x, &one_sub_x, &Fr_zero)
      if (BOOLEAN_CONSTRAINT_PATTERNS.test(lineText)) {
        const words = lineText.match(/[a-zA-Z0-9_]+/g) || [];
        for (const w of words) {
          booleanConstrainedSignals.add(w);
        }
      }
    });

    // Pass 1: Audit Assignment vs Constraint Desynchronization (Bit-level ops vs Missing Range Proof)
    lines.forEach((lineText, idx) => {
      const lineNo = idx + 1;

      // Look for witness assignments doing bitwise ops: signal[i] = (val >> 3) & 1;
      if (
        (lineText.includes('signal[') || lineText.includes('witness[') || lineText.includes('Fr_set') || lineText.includes('=')) &&
        BIT_OP_PATTERNS.test(lineText) &&
        !lineText.includes('//') &&
        !lineText.includes('/*')
      ) {
        // If file lacks range proof or bit decomposition constraint
        const hasLocalRangeConstraint = lines.slice(Math.max(0, idx - 5), Math.min(lines.length, idx + 6)).some(
          (nearby) => RANGE_CONSTRAINT_PATTERNS.test(nearby)
        );

        if (!hasGlobalRangeProof && !hasLocalRangeConstraint) {
          findings.push({
            type: WitnessSoundnessFindingType.ZK_WITNESS_CONSTRAINT_DESYNC,
            ruleId: 'C-SEC-045',
            severity: 'HIGH',
            line: lineNo,
            column: 1,
            message: `Witness calculation performs bit-level extraction or modulo operations without a corresponding range proof or bit-decomposition constraint in the circuit constraint system. An attacker can supply out-of-range field elements that satisfy polynomial constraints while violating the witness generation semantics.`,
            remediation: `Constrain witness bits using a verified range-checking gadget (e.g. 'num2bits' / 'check_range' / 'RangeProof') to ensure value fits within intended bit-width in finite field.`,
            evidence: lineText.trim(),
            zkFramework: summary.framework,
            cwe: 'CWE-682',
            owasp: 'A08:2026 - Software and Data Integrity Failures',
            cvss: {
              score: 8.5,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
            },
          });
          summary.witnessConstraintDesyncs++;
        }
      }

      // Pass 2: Audit Unconstrained Private Signals
      declaredPrivateSignals.forEach((declLine, sigName) => {
        if (booleanConstrainedSignals.has(sigName)) return;
        if (lineNo > declLine && (sigName.includes('bit') || sigName.includes('flag') || sigName.includes('is_'))) {
          // If signal is named *bit* or *flag* and is used in calculation without boolean constraint
          if (lineText.includes(sigName)) {
            const hasNearbyBoolConstraint = lines.slice(Math.max(0, idx - 4), Math.min(lines.length, idx + 5)).some(
              (nearby) => BOOLEAN_CONSTRAINT_PATTERNS.test(nearby) && nearby.includes(sigName)
            );

            if (!hasNearbyBoolConstraint) {
              const alreadyReported = findings.some((f) => f.signalName === sigName && f.type === WitnessSoundnessFindingType.ZK_UNCONSTRAINED_PRIVATE_SIGNAL);
              if (!alreadyReported) {
                findings.push({
                  type: WitnessSoundnessFindingType.ZK_UNCONSTRAINED_PRIVATE_SIGNAL,
                  ruleId: 'C-SEC-045',
                  severity: 'HIGH',
                  line: lineNo,
                  column: 1,
                  message: `Private witness signal '${sigName}' (declared at line ${declLine}) represents a boolean or binary state but lacks an R1CS boolean constraint (x * (1 - x) === 0). An adversary can set '${sigName}' to any non-boolean field element (e.g., 2, -1) to forge invalid proofs.`,
                  remediation: `Enforce R1CS boolean constraint: 'FrElement one_sub_x; Fr_sub(&one_sub_x, &Fr_one, &${sigName}); cs->enforce_constraint(&${sigName}, &one_sub_x, &Fr_zero);'.`,
                  evidence: lineText.trim(),
                  zkFramework: summary.framework,
                  signalName: sigName,
                  cwe: 'CWE-682',
                  owasp: 'A08:2026 - Software and Data Integrity Failures',
                  cvss: {
                    score: 8.2,
                    severity: 'HIGH',
                    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
                  },
                });
                summary.unconstrainedPrivateSignals++;
              }
            }
          }
        }
      });

      // Pass 3: Audit Unsound Witness Branching
      const branchMatch = lineText.match(UNSOUND_BRANCH_PATTERNS);
      if (branchMatch && (summary.framework === 'CIRCOM_R1CS' || summary.framework === 'HALO2')) {
        const branchVar = branchMatch[1] || 'witness';
        const hasConstraintInBranch = lines.slice(idx, Math.min(lines.length, idx + 8)).some(
          (nearby) => nearby.includes('enforce') || nearby.includes('add_constraint')
        );

        if (!hasConstraintInBranch) {
          findings.push({
            type: WitnessSoundnessFindingType.ZK_UNSOUND_WITNESS_BRANCH,
            ruleId: 'C-SEC-045',
            severity: 'MEDIUM',
            line: lineNo,
            column: 1,
            message: `Witness generation routine contains non-deterministic conditional branch on '${branchVar}' without corresponding polynomial constraint branching in the arithmetic circuit. This allows branch-path divergence between prover witness calculation and verifier circuit evaluation.`,
            remediation: `Replace dynamic conditional branches in witness calculator with multiplexer (Mux / IfThenElse) constraint gates to maintain circuit soundness across all execution branches.`,
            evidence: lineText.trim(),
            zkFramework: summary.framework,
            branchVar,
            cwe: 'CWE-354',
            owasp: 'A08:2026 - Software and Data Integrity Failures',
            cvss: {
              score: 7.5,
              severity: 'MEDIUM',
              vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N',
            },
          });
          summary.unsoundWitnessBranches++;
        }
      }
    });

    summary.totalWitnessSoundnessViolations = findings.length;
    return { findings, summary };
  }
}

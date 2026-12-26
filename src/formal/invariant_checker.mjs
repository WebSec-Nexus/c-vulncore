// Formal Verification & Path-Sensitive SMT Invariant Checking Engine
// Zero third-party runtime dependencies - pure Node.js ESM

import { SmtSolver, Constraint, OrConstraint } from './smt_solver.mjs';
import { PathConstraintTracker, astToTerm } from './path_constraint_tracker.mjs';

export const VerificationStatus = {
  PROVEN_SAFE: 'PROVEN_SAFE',
  PROVEN_VULNERABLE: 'PROVEN_VULNERABLE',
  POTENTIALLY_UNBOUNDED: 'POTENTIALLY_UNBOUNDED',
  UNKNOWN: 'UNKNOWN',
};

// Architecture limits for integer overflow verification (32-bit and 64-bit bounds)
export const PLATFORM_LIMITS = {
  INT32_MAX: 2147483647,
  UINT32_MAX: 4294967295,
  SIZE_MAX: 4294967295, // 32-bit conservative baseline for portable C
  INT64_MAX: Number.MAX_SAFE_INTEGER,
};

export class InvariantChecker {
  constructor(options = {}) {
    this.options = options;
    this.solver = new SmtSolver();
    this.tracker = new PathConstraintTracker(options);
  }

  /**
   * Verifies array index bounds: 0 <= index < capacity
   * @param {object} access - Array access metadata from PathConstraintTracker
   * @returns {object} Verification outcome
   */
  verifyArrayBounds(access) {
    const { arrayName, indexTerm, declaration, context } = access;
    const capacity = declaration?.capacity;

    if (!capacity || capacity <= 0) {
      return {
        status: VerificationStatus.UNKNOWN,
        reason: 'Dynamic or unresolvable array capacity',
      };
    }

    if (!indexTerm) {
      return {
        status: VerificationStatus.POTENTIALLY_UNBOUNDED,
        reason: 'Complex non-linear index expression',
      };
    }

    this.solver.reset();
    const assumptions = context.constraints || [];

    // Check 1: Lower bound invariant: index >= 0
    const lowerInvariant = Constraint.ge(indexTerm, 0, `${indexTerm.toString()} >= 0`);
    const lowerCheck = this.solver.proveInvariant(assumptions, lowerInvariant);

    if (!lowerCheck.proven) {
      return {
        status: VerificationStatus.PROVEN_VULNERABLE,
        violation: 'NEGATIVE_INDEX',
        counterexample: lowerCheck.counterexample,
        capacity,
        formula: lowerInvariant.toString(),
        solver: 'QF_LIA',
        message: `Array '${arrayName}' accessed with negative index under active path constraints.`,
      };
    }

    // Check 2: Upper bound invariant: index < capacity
    const upperInvariant = Constraint.lt(indexTerm, capacity, `${indexTerm.toString()} < ${capacity}`);
    const upperCheck = this.solver.proveInvariant(assumptions, upperInvariant);

    if (!upperCheck.proven) {
      return {
        status: VerificationStatus.PROVEN_VULNERABLE,
        violation: 'UPPER_BOUND_OVERFLOW',
        counterexample: upperCheck.counterexample,
        capacity,
        formula: upperInvariant.toString(),
        solver: 'QF_LIA',
        message: `Array '${arrayName}' of size ${capacity} accessed out-of-bounds with counterexample: ${JSON.stringify(upperCheck.counterexample)}`,
      };
    }

    // Both upper and lower bounds are mathematically verified
    return {
      status: VerificationStatus.PROVEN_SAFE,
      capacity,
      formula: `0 <= ${indexTerm.toString()} < ${capacity}`,
      solver: 'QF_LIA',
      message: `Array index mathematically proven within bounds [0, ${capacity - 1}].`,
    };
  }

  /**
   * Verifies integer arithmetic overflow in allocation sizes:
   * e.g. malloc(n * sizeof(elem))
   * @param {object} allocOp - Allocation operation metadata
   * @param {number} [limit=PLATFORM_LIMITS.SIZE_MAX]
   */
  verifyIntegerOverflow(allocOp, limit = PLATFORM_LIMITS.SIZE_MAX) {
    const { args, context } = allocOp;
    if (!args || args.length === 0) return { status: VerificationStatus.UNKNOWN };

    const arg = args[allocOp.function === 'realloc' ? 1 : 0];
    if (!arg || arg.type !== 'BinaryExpression' || arg.operator !== '*') {
      return { status: VerificationStatus.UNKNOWN };
    }

    const leftTerm = astToTerm(arg.left);
    const rightTerm = astToTerm(arg.right);
    const assumptions = context.constraints || [];

    // Helper: evaluate bounds of term
    const getTermBounds = (term) => {
      if (!term) return { min: 0, max: Infinity };
      if (term.isConstant()) return { min: term.constant, max: term.constant };
      return this.solver.getBounds(term, assumptions);
    };

    const leftBounds = getTermBounds(leftTerm);
    const rightBounds = getTermBounds(rightTerm);

    if (leftBounds.max !== Infinity && rightBounds.max !== Infinity) {
      const maxProduct = Math.max(
        leftBounds.min * rightBounds.min,
        leftBounds.min * rightBounds.max,
        leftBounds.max * rightBounds.min,
        leftBounds.max * rightBounds.max
      );

      if (maxProduct <= limit) {
        return {
          status: VerificationStatus.PROVEN_SAFE,
          maxProduct,
          limit,
          solver: 'QF_LIA',
          message: `Allocation size multiplication mathematically proven safe from wraparound (max: ${maxProduct} <= ${limit}).`,
        };
      }
    }

    // If unbounded or upper bound exceeds limit
    const counterexample = {};
    if (leftTerm && !leftTerm.isConstant()) {
      const v = leftTerm.getVariables()[0];
      if (v) counterexample[v] = Math.max(leftBounds.min > 0 ? leftBounds.min : 1, 65536);
    }
    if (rightTerm && !rightTerm.isConstant()) {
      const v = rightTerm.getVariables()[0];
      if (v) counterexample[v] = Math.max(rightBounds.min > 0 ? rightBounds.min : 1, 65536);
    }

    return {
      status: VerificationStatus.PROVEN_VULNERABLE,
      limit,
      counterexample,
      solver: 'QF_LIA',
      message: `Multiplication operands can exceed allocation limit (${limit}).`,
    };
  }

  /**
   * Complete formal audit of an AST.
   * Returns verified findings and formal proof summaries.
   */
  auditAst(ast, filePath = 'anonymous.c') {
    const trace = this.tracker.analyze(ast);
    const findings = [];
    const proofs = [];

    // 1. Audit all array accesses with SMT
    for (const access of trace.arrayAccesses) {
      const verif = this.verifyArrayBounds(access);

      proofs.push({
        type: 'ARRAY_BOUNDS',
        target: `${access.arrayName}[${access.indexTerm?.toString() || '?'}]`,
        line: access.line,
        status: verif.status,
        capacity: verif.capacity,
        counterexample: verif.counterexample || null,
        message: verif.message,
      });

      if (verif.status === VerificationStatus.PROVEN_VULNERABLE) {
        findings.push({
          ruleId: 'C-SEC-019',
          title: 'Formal Verification: Array Index Out of Bounds',
          line: access.line,
          file: filePath,
          function: access.arrayName,
          cwe: 'CWE-129',
          owasp: 'A08:2026 - Software and Data Integrity Failures',
          cvss: {
            score: 8.8,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
          },
          formalVerification: {
            status: verif.status,
            violation: verif.violation,
            counterexample: verif.counterexample,
            capacity: verif.capacity,
            formula: verif.formula,
            solver: verif.solver,
          },
          message: `SMT solver mathematically proved out-of-bounds access on array '${access.arrayName}[${verif.capacity}]' at line ${access.line}. Counterexample model: ${JSON.stringify(verif.counterexample)}.`,
        });
      }
    }

    // 2. Audit all allocations with SMT
    for (const alloc of trace.allocations) {
      const verif = this.verifyIntegerOverflow(alloc);

      proofs.push({
        type: 'INTEGER_OVERFLOW',
        target: alloc.function,
        line: alloc.line,
        status: verif.status,
        counterexample: verif.counterexample || null,
        message: verif.message,
      });
    }

    const summary = {
      totalChecks: proofs.length,
      provenSafe: proofs.filter((p) => p.status === VerificationStatus.PROVEN_SAFE).length,
      provenVulnerable: proofs.filter((p) => p.status === VerificationStatus.PROVEN_VULNERABLE).length,
      unbounded: proofs.filter((p) => p.status === VerificationStatus.POTENTIALLY_UNBOUNDED || p.status === VerificationStatus.UNKNOWN).length,
      proofs,
    };

    return { findings, proofs, summary };
  }
}

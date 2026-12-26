import test from 'node:test';
import assert from 'node:assert/strict';
import {
  Term,
  Constraint,
  OrConstraint,
  SmtSolver,
  PathConstraintTracker,
  InvariantChecker,
  VerificationStatus,
  PLATFORM_LIMITS,
} from '../src/formal/index.mjs';
import { parse } from '../src/core/c_ast_parser.mjs';

test('Term - affine algebra, evaluation, and string formatting', () => {
  const x = Term.fromVariable('x');
  const y = Term.fromVariable('y');
  const c5 = Term.fromConstant(5);

  const sum = x.add(y).add(c5);
  assert.equal(sum.getCoeff('x'), 1);
  assert.equal(sum.getCoeff('y'), 1);
  assert.equal(sum.getConstant(), 5);
  assert.equal(sum.evaluate({ x: 2, y: 3 }), 10);

  const scaled = sum.mulConstant(2);
  assert.equal(scaled.getCoeff('x'), 2);
  assert.equal(scaled.getCoeff('y'), 2);
  assert.equal(scaled.getConstant(), 10);
  assert.equal(scaled.evaluate({ x: 2, y: 3 }), 20);

  const diff = sum.sub(x);
  assert.equal(diff.getCoeff('x'), 0);
  assert.equal(diff.getCoeff('y'), 1);
  assert.equal(diff.getConstant(), 5);
});

test('Constraint - canonical normalization and negation', () => {
  const c1 = Constraint.lt('x', 10);
  assert.equal(c1.op, '<');
  const neg1 = c1.negate();
  assert.equal(neg1.op, '>=');

  const ineqs = c1.toCanonicalInequalities();
  assert.equal(ineqs.length, 1);
  // x < 10 <=> x <= 9
  assert.equal(ineqs[0].coeffs['x'], 1);
  assert.equal(ineqs[0].b, 9);

  const cEq = Constraint.eq('x', 5);
  const eqIneqs = cEq.toCanonicalInequalities();
  assert.equal(eqIneqs.length, 2); // x <= 5 AND -x <= -5
});

test('SmtSolver - basic satisfiability and contradiction detection', () => {
  const solver = new SmtSolver();

  // Satisfiable system: 2 <= x <= 8
  solver.add(Constraint.ge('x', 2));
  solver.add(Constraint.le('x', 8));
  const resSat = solver.checkSat();
  assert.equal(resSat.sat, true);
  assert.ok(resSat.model.x >= 2 && resSat.model.x <= 8);

  // Add contradiction: x >= 10
  solver.add(Constraint.ge('x', 10));
  const resUnsat = solver.checkSat();
  assert.equal(resUnsat.sat, false);
});

test('SmtSolver - relational transitivity (x < y && y < z && z <= 10 => x < 10)', () => {
  const solver = new SmtSolver();
  const assumptions = [
    Constraint.lt('x', 'y'),
    Constraint.lt('y', 'z'),
    Constraint.le('z', 10),
    Constraint.ge('x', 0),
  ];

  // Invariant to prove: x < 10
  const inv = Constraint.lt('x', 10);
  const proof = solver.proveInvariant(assumptions, inv);
  assert.equal(proof.proven, true);
  assert.equal(proof.status, 'PROVEN_SAFE');
});

test('SmtSolver - off-by-one counterexample generation', () => {
  const solver = new SmtSolver();
  // Loop with condition i <= 10 (capacity is 10)
  const assumptions = [
    Constraint.ge('i', 0),
    Constraint.le('i', 10),
  ];

  const safeInvariant = Constraint.lt('i', 10);
  const proof = solver.proveInvariant(assumptions, safeInvariant);

  assert.equal(proof.proven, false);
  assert.equal(proof.status, 'PROVEN_VULNERABLE');
  assert.deepEqual(proof.counterexample, { i: 10 });
});

test('SmtSolver - disjunctive branching (x < 0 || x >= 64)', () => {
  const solver = new SmtSolver();
  const disjunction = new OrConstraint([
    Constraint.lt('x', 0),
    Constraint.ge('x', 64),
  ]);

  solver.add(disjunction);
  solver.add(Constraint.ge('x', 0)); // rule out x < 0

  const res = solver.checkSat();
  assert.equal(res.sat, true);
  assert.ok(res.model.x >= 64, `Expected x >= 64, got ${res.model.x}`);
});

test('PathConstraintTracker - extracts loop invariant and early-return guards', () => {
  const code = `
    void process(int idx) {
        int arr[32];
        if (idx < 0 || idx >= 32) {
            return;
        }
        arr[idx] = 100;

        int table[8];
        for (int i = 0; i < 8; i++) {
            table[i] = i * 2;
        }
    }
  `;

  const ast = parse(code);
  const tracker = new PathConstraintTracker();
  const trace = tracker.analyze(ast);

  assert.equal(trace.arrayAccesses.length, 2);

  // Access 1: arr[idx] after early return
  const acc1 = trace.arrayAccesses[0];
  assert.equal(acc1.arrayName, 'arr');
  assert.equal(acc1.declaration?.capacity, 32);

  // Check invariants on acc1
  const solver = new SmtSolver();
  const lowerProof = solver.proveInvariant(acc1.context.constraints, Constraint.ge('idx', 0));
  const upperProof = solver.proveInvariant(acc1.context.constraints, Constraint.lt('idx', 32));
  assert.equal(lowerProof.proven, true);
  assert.equal(upperProof.proven, true);

  // Access 2: table[i] inside bounded for-loop
  const acc2 = trace.arrayAccesses[1];
  assert.equal(acc2.arrayName, 'table');
  assert.equal(acc2.declaration?.capacity, 8);
  const loopProof = solver.proveInvariant(acc2.context.constraints, Constraint.lt('i', 8));
  assert.equal(loopProof.proven, true);
});

test('InvariantChecker - proves safe array accesses and catches out-of-bounds with model', () => {
  const safeCode = `
    void safe_func(int index) {
        int buf[16];
        if (index >= 0 && index < 16) {
            buf[index] = 1;
        }
    }
  `;

  const vulnCode = `
    void vuln_func(int index) {
        int buf[16];
        if (index >= 0 && index <= 16) {
            buf[index] = 1;
        }
    }
  `;

  const checker = new InvariantChecker();

  const safeAst = parse(safeCode);
  const safeRes = checker.auditAst(safeAst, 'safe.c');
  assert.equal(safeRes.findings.length, 0);
  assert.equal(safeRes.summary.provenSafe, 1);

  const vulnAst = parse(vulnCode);
  const vulnRes = checker.auditAst(vulnAst, 'vuln.c');
  assert.equal(vulnRes.findings.length, 1);
  assert.equal(vulnRes.findings[0].ruleId, 'C-SEC-019');
  assert.deepEqual(vulnRes.findings[0].formalVerification.counterexample, { index: 16 });
});

test('InvariantChecker - verifies integer overflow bounds in malloc', () => {
  const safeAlloc = `
    void safe_alloc(int n) {
        if (n >= 1 && n <= 100) {
            int *p = (int *)malloc(n * 4);
        }
    }
  `;

  const checker = new InvariantChecker();
  const ast = parse(safeAlloc);
  const res = checker.auditAst(ast, 'alloc.c');

  const allocProof = res.proofs.find((p) => p.type === 'INTEGER_OVERFLOW');
  assert.ok(allocProof);
  assert.equal(allocProof.status, VerificationStatus.PROVEN_SAFE);
});

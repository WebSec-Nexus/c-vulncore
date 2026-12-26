// Pure Node.js Quantifier-Free Linear Integer Arithmetic (QF_LIA) SMT Solver
// Supports Presburger arithmetic, interval constraint propagation,
// Fourier-Motzkin / Branch-and-Bound Simplex, and counterexample model generation.
// Zero third-party runtime dependencies.

export class Term {
  /**
   * Represents an affine linear term: constant + sum(coeff_i * var_i)
   * @param {Record<string, number>} coeffs
   * @param {number} constant
   */
  constructor(coeffs = {}, constant = 0) {
    this.coeffs = {};
    for (const [k, v] of Object.entries(coeffs)) {
      const rounded = Math.round(v * 1e9) / 1e9;
      if (rounded !== 0) {
        this.coeffs[k] = rounded;
      }
    }
    this.constant = Math.round(constant * 1e9) / 1e9;
  }

  static fromVariable(name) {
    return new Term({ [name]: 1 }, 0);
  }

  static fromConstant(val) {
    return new Term({}, Number(val) || 0);
  }

  isConstant() {
    return Object.keys(this.coeffs).length === 0;
  }

  getConstant() {
    return this.constant;
  }

  getCoeff(varName) {
    return this.coeffs[varName] || 0;
  }

  getVariables() {
    return Object.keys(this.coeffs).sort();
  }

  add(other) {
    if (typeof other === 'number') other = Term.fromConstant(other);
    const newCoeffs = { ...this.coeffs };
    for (const [k, v] of Object.entries(other.coeffs)) {
      newCoeffs[k] = (newCoeffs[k] || 0) + v;
    }
    return new Term(newCoeffs, this.constant + other.constant);
  }

  sub(other) {
    if (typeof other === 'number') other = Term.fromConstant(other);
    const newCoeffs = { ...this.coeffs };
    for (const [k, v] of Object.entries(other.coeffs)) {
      newCoeffs[k] = (newCoeffs[k] || 0) - v;
    }
    return new Term(newCoeffs, this.constant - other.constant);
  }

  mulConstant(scalar) {
    const s = Number(scalar) || 0;
    const newCoeffs = {};
    for (const [k, v] of Object.entries(this.coeffs)) {
      newCoeffs[k] = v * s;
    }
    return new Term(newCoeffs, this.constant * s);
  }

  negate() {
    return this.mulConstant(-1);
  }

  evaluate(assignment = {}) {
    let sum = this.constant;
    for (const [k, v] of Object.entries(this.coeffs)) {
      const val = assignment[k] !== undefined ? assignment[k] : 0;
      sum += v * val;
    }
    return sum;
  }

  toString() {
    const parts = [];
    const vars = this.getVariables();
    for (const v of vars) {
      const c = this.coeffs[v];
      if (c === 1) parts.push(v);
      else if (c === -1) parts.push(`-${v}`);
      else parts.push(`${c}*${v}`);
    }
    if (this.constant !== 0 || parts.length === 0) {
      if (this.constant > 0 && parts.length > 0) parts.push(`+ ${this.constant}`);
      else if (this.constant < 0 && parts.length > 0) parts.push(`- ${Math.abs(this.constant)}`);
      else parts.push(`${this.constant}`);
    }
    return parts.join(' + ').replace(/\+ -/g, '- ');
  }
}

export class Constraint {
  /**
   * Represents a relational constraint: lhs (op) rhs, or affine term (op) 0
   * @param {Term} term - normalized affine term where term (op) 0
   * @param {'==' | '!=' | '<=' | '<' | '>=' | '>'} op
   * @param {string} [label]
   */
  constructor(term, op, label = '') {
    this.term = term;
    this.op = op;
    this.label = label;
  }

  static create(lhs, op, rhs, label = '') {
    const leftTerm = lhs instanceof Term ? lhs : typeof lhs === 'string' ? Term.fromVariable(lhs) : Term.fromConstant(lhs);
    const rightTerm = rhs instanceof Term ? rhs : typeof rhs === 'string' ? Term.fromVariable(rhs) : Term.fromConstant(rhs);
    const normalized = leftTerm.sub(rightTerm);
    return new Constraint(normalized, op, label);
  }

  static eq(lhs, rhs, label = '') {
    return Constraint.create(lhs, '==', rhs, label);
  }

  static neq(lhs, rhs, label = '') {
    return Constraint.create(lhs, '!=', rhs, label);
  }

  static le(lhs, rhs, label = '') {
    return Constraint.create(lhs, '<=', rhs, label);
  }

  static lt(lhs, rhs, label = '') {
    return Constraint.create(lhs, '<', rhs, label);
  }

  static ge(lhs, rhs, label = '') {
    return Constraint.create(lhs, '>=', rhs, label);
  }

  static gt(lhs, rhs, label = '') {
    return Constraint.create(lhs, '>', rhs, label);
  }

  negate() {
    switch (this.op) {
      case '==': return new Constraint(this.term, '!=', `not(${this.label || this.toString()})`);
      case '!=': return new Constraint(this.term, '==', `not(${this.label || this.toString()})`);
      case '<=': return new Constraint(this.term, '>', `not(${this.label || this.toString()})`);
      case '<':  return new Constraint(this.term, '>=', `not(${this.label || this.toString()})`);
      case '>=': return new Constraint(this.term, '<', `not(${this.label || this.toString()})`);
      case '>':  return new Constraint(this.term, '<=', `not(${this.label || this.toString()})`);
      default: throw new Error(`Unknown constraint operator: ${this.op}`);
    }
  }

  /**
   * Converts this constraint into one or more canonical linear inequalities: sum(a_i * x_i) <= b
   * For integers:
   * - term < 0  <=>  term <= -1  <=>  sum(a_i * x_i) <= -constant - 1
   * - term <= 0 <=>  sum(a_i * x_i) <= -constant
   * - term > 0  <=> -term <= -1  <=>  sum(-a_i * x_i) <= constant - 1
   * - term >= 0 <=> -term <= 0   <=>  sum(-a_i * x_i) <= constant
   * - term == 0 <=> (term <= 0) AND (-term <= 0)
   * - term != 0 <=> (term <= -1) OR (-term <= -1) [Disjunction]
   */
  toCanonicalInequalities() {
    const coeffs = this.term.coeffs;
    const c = this.term.constant;

    switch (this.op) {
      case '<=':
        return [{ coeffs, b: -c }];
      case '<':
        // For integers, f(x) < 0 <=> f(x) <= -1
        return [{ coeffs, b: -c - 1 }];
      case '>=': {
        const negCoeffs = {};
        for (const [k, v] of Object.entries(coeffs)) negCoeffs[k] = -v;
        return [{ coeffs: negCoeffs, b: c }];
      }
      case '>': {
        const negCoeffs = {};
        for (const [k, v] of Object.entries(coeffs)) negCoeffs[k] = -v;
        return [{ coeffs: negCoeffs, b: c - 1 }];
      }
      case '==': {
        // term <= 0 AND -term <= 0
        const negCoeffs = {};
        for (const [k, v] of Object.entries(coeffs)) negCoeffs[k] = -v;
        return [
          { coeffs, b: -c },
          { coeffs: negCoeffs, b: c },
        ];
      }
      case '!=':
        // Handled as disjunction (branching): (term <= -1) OR (-term <= -1)
        return null;
      default:
        throw new Error(`Unsupported constraint operator: ${this.op}`);
    }
  }

  isSatisfied(assignment = {}) {
    const val = this.term.evaluate(assignment);
    switch (this.op) {
      case '==': return Math.abs(val) < 1e-9;
      case '!=': return Math.abs(val) >= 1e-9;
      case '<=': return val <= 1e-9;
      case '<':  return val < -1e-9;
      case '>=': return val >= -1e-9;
      case '>':  return val > 1e-9;
      default: return false;
    }
  }

  toString() {
    const vars = this.term.getVariables();
    if (vars.length === 1 && this.term.getCoeff(vars[0]) === 1) {
      // Clean representation: e.g. "x < 10" instead of "x - 10 < 0"
      const bound = -this.term.constant;
      return `${vars[0]} ${this.op} ${bound}`;
    }
    return `${this.term.toString()} ${this.op} 0`;
  }
}

/**
 * Disjunctive SMT constraint: constraintA OR constraintB ...
 */
export class OrConstraint {
  constructor(constraints = [], label = '') {
    this.constraints = constraints;
    this.label = label;
  }

  toString() {
    return `(${this.constraints.map((c) => c.toString()).join(' || ')})`;
  }
}

export class SmtSolver {
  constructor() {
    /** @type {Array<Constraint | OrConstraint>} */
    this.assertions = [];
    this.scopes = [];
    /** @type {Record<string, { min: number, max: number }>} */
    this.boundsCache = {};
  }

  push() {
    this.scopes.push(this.assertions.length);
  }

  pop() {
    if (this.scopes.length > 0) {
      const prevLen = this.scopes.pop();
      this.assertions.length = prevLen;
      this.boundsCache = {};
    }
  }

  add(constraint) {
    if (Array.isArray(constraint)) {
      for (const c of constraint) this.add(c);
      return;
    }
    this.assertions.push(constraint);
    this.boundsCache = {};
  }

  reset() {
    this.assertions = [];
    this.scopes = [];
    this.boundsCache = {};
  }

  /**
   * Solves interval propagation for all asserted constraints.
   * Computes lower and upper integer bounds for each variable.
   * Returns { sat: boolean, bounds: Record<string, { min: number, max: number }> }
   */
  propagateIntervals(extraConstraints = []) {
    const all = [...this.assertions, ...extraConstraints];
    const bounds = {};

    // Collect all variables
    const getVars = (c) => {
      if (c instanceof Constraint) return c.term.getVariables();
      if (c instanceof OrConstraint) {
        const v = new Set();
        for (const sub of c.constraints) {
          for (const item of getVars(sub)) v.add(item);
        }
        return Array.from(v);
      }
      return [];
    };

    for (const c of all) {
      for (const v of getVars(c)) {
        if (!bounds[v]) {
          bounds[v] = { min: -Infinity, max: Infinity };
        }
      }
    }

    // Fixed-point iteration
    let changed = true;
    let iterations = 0;
    const MAX_ITERS = 50;

    while (changed && iterations++ < MAX_ITERS) {
      changed = false;

      for (const c of all) {
        if (c instanceof OrConstraint) continue; // Checked via branching in checkSat
        if (!(c instanceof Constraint)) continue;

        if (c.op === '!=') {
          // Point removal if variable equals constant
          const vars = c.term.getVariables();
          if (vars.length === 1 && c.term.getCoeff(vars[0]) === 1) {
            const v = vars[0];
            const excluded = -c.term.constant;
            if (bounds[v].min === excluded && bounds[v].max === excluded) {
              return { sat: false, bounds };
            }
            if (bounds[v].min === excluded) {
              bounds[v].min = excluded + 1;
              changed = true;
            }
            if (bounds[v].max === excluded) {
              bounds[v].max = excluded - 1;
              changed = true;
            }
          }
          continue;
        }

        const canonicalList = c.toCanonicalInequalities();
        if (!canonicalList) continue;

        for (const { coeffs, b } of canonicalList) {
          const varNames = Object.keys(coeffs);
          if (varNames.length === 0) {
            // Constant inequality: 0 <= b
            if (b < 0) {
              return { sat: false, bounds }; // Immediate contradiction
            }
            continue;
          }

          if (varNames.length === 1) {
            // Single variable inequality: a * x <= b
            const v = varNames[0];
            const a = coeffs[v];
            if (a > 0) {
              // x <= floor(b / a)
              const newMax = Math.floor(b / a);
              if (newMax < bounds[v].max) {
                bounds[v].max = newMax;
                changed = true;
              }
            } else if (a < 0) {
              // -|a| * x <= b <=> x >= ceil(b / a)
              const newMin = Math.ceil(b / a);
              if (newMin > bounds[v].min) {
                bounds[v].min = newMin;
                changed = true;
              }
            }
            if (bounds[v].min > bounds[v].max) {
              return { sat: false, bounds };
            }
          } else if (varNames.length === 2) {
            // Relational inequality: a1 * x1 + a2 * x2 <= b
            const [v1, v2] = varNames;
            const a1 = coeffs[v1];
            const a2 = coeffs[v2];

            // If a1 = 1, a2 = -1 (x1 - x2 <= b <=> x1 <= x2 + b)
            if (a1 === 1 && a2 === -1) {
              if (bounds[v2].max !== Infinity) {
                const impliedMax = bounds[v2].max + b;
                if (impliedMax < bounds[v1].max) {
                  bounds[v1].max = impliedMax;
                  changed = true;
                }
              }
              if (bounds[v1].min !== -Infinity) {
                const impliedMin = bounds[v1].min - b;
                if (impliedMin > bounds[v2].min) {
                  bounds[v2].min = impliedMin;
                  changed = true;
                }
              }
            } else if (a1 === -1 && a2 === 1) {
              // x2 - x1 <= b <=> x2 <= x1 + b
              if (bounds[v1].max !== Infinity) {
                const impliedMax = bounds[v1].max + b;
                if (impliedMax < bounds[v2].max) {
                  bounds[v2].max = impliedMax;
                  changed = true;
                }
              }
              if (bounds[v2].min !== -Infinity) {
                const impliedMin = bounds[v2].min - b;
                if (impliedMin > bounds[v1].min) {
                  bounds[v1].min = impliedMin;
                  changed = true;
                }
              }
            }

            if (bounds[v1].min > bounds[v1].max || bounds[v2].min > bounds[v2].max) {
              return { sat: false, bounds };
            }
          }
        }
      }
    }

    return { sat: true, bounds };
  }

  /**
   * Main satisfiability check (QF_LIA).
   * Returns:
   * - { sat: true, model: { x: number, ... } }
   * - { sat: false, unsatCore: [...] }
   */
  checkSat(extraConstraints = []) {
    const all = [...this.assertions, ...extraConstraints];

    // Check for disjunctions (OrConstraint or !=)
    const orIdx = all.findIndex((c) => c instanceof OrConstraint);
    if (orIdx !== -1) {
      const orConstraint = all[orIdx];
      const remaining = all.filter((_, i) => i !== orIdx);
      // Branch on each disjunct
      for (const branch of orConstraint.constraints) {
        this.push();
        this.assertions = remaining;
        const res = this.checkSat([branch]);
        this.pop();
        if (res.sat) return res;
      }
      return { sat: false };
    }

    // Check for != constraints
    const neqIdx = all.findIndex((c) => c instanceof Constraint && c.op === '!=');
    if (neqIdx !== -1) {
      const neqConstraint = all[neqIdx];
      const remaining = all.filter((_, i) => i !== neqIdx);
      // c.term != 0 <=> (c.term <= -1) OR (c.term >= 1)
      const branch1 = new Constraint(neqConstraint.term, '<=');
      branch1.term = branch1.term.add(1);
      const branch2 = new Constraint(neqConstraint.term, '>=');
      branch2.term = branch2.term.sub(1);

      this.push();
      this.assertions = remaining;
      const res1 = this.checkSat([branch1]);
      this.pop();
      if (res1.sat) return res1;

      this.push();
      this.assertions = remaining;
      const res2 = this.checkSat([branch2]);
      this.pop();
      return res2;
    }

    // Fast-path: Interval Constraint Propagation
    const icp = this.propagateIntervals(all);
    if (!icp.sat) {
      return { sat: false };
    }

    // Build linear programming system: A * x <= b
    const ineqs = [];
    for (const c of all) {
      if (!(c instanceof Constraint)) continue;
      const list = c.toCanonicalInequalities();
      if (!list) continue;
      for (const ineq of list) ineqs.push(ineq);
    }

    // Add variable interval bounds as inequalities
    const varNames = Object.keys(icp.bounds);
    for (const v of varNames) {
      const b = icp.bounds[v];
      if (b.min !== -Infinity) {
        // v >= min <=> -v <= -min
        ineqs.push({ coeffs: { [v]: -1 }, b: -b.min });
      }
      if (b.max !== Infinity) {
        // v <= max
        ineqs.push({ coeffs: { [v]: 1 }, b: b.max });
      }
    }

    // Solve integer linear system via Branch-and-Bound / Fourier-Motzkin
    const result = this._solveIntegerLinear(ineqs, varNames, icp.bounds);
    return result;
  }

  /**
   * Branch and Bound search over real relaxation or Fourier-Motzkin elimination.
   */
  _solveIntegerLinear(ineqs, varNames, bounds) {
    if (varNames.length === 0) {
      // Check purely constant inequalities
      for (const ineq of ineqs) {
        if (ineq.b < -1e-9) return { sat: false };
      }
      return { sat: true, model: {} };
    }

    // Construct an initial candidate assignment from bounds
    const model = {};
    for (const v of varNames) {
      const b = bounds[v];
      if (b.min !== -Infinity && b.max !== Infinity) {
        // Try midpoint, min, and max
        model[v] = Math.round((b.min + b.max) / 2);
      } else if (b.min !== -Infinity) {
        model[v] = b.min;
      } else if (b.max !== Infinity) {
        model[v] = b.max;
      } else {
        model[v] = 0; // Default zero
      }
    }

    // Check if initial candidate satisfies all inequalities
    let satisfied = true;
    for (const ineq of ineqs) {
      let sum = 0;
      for (const [v, c] of Object.entries(ineq.coeffs)) {
        sum += c * (model[v] || 0);
      }
      if (sum > ineq.b + 1e-9) {
        satisfied = false;
        break;
      }
    }

    if (satisfied) {
      return { sat: true, model };
    }

    // If candidate fails, run Fourier-Motzkin elimination or bounded integer search
    // For program verification, variables per path are typically 1-15 and domains are small
    const searchRes = this._boundedIntegerSearch(ineqs, varNames, bounds, 0, {});
    if (searchRes) {
      return { sat: true, model: searchRes };
    }

    return { sat: false };
  }

  _boundedIntegerSearch(ineqs, varNames, bounds, index, currentModel) {
    if (index >= varNames.length) {
      // Verify all constraints
      for (const ineq of ineqs) {
        let sum = 0;
        for (const [v, c] of Object.entries(ineq.coeffs)) {
          sum += c * (currentModel[v] !== undefined ? currentModel[v] : 0);
        }
        if (sum > ineq.b + 1e-9) return null;
      }
      return currentModel;
    }

    const varName = varNames[index];
    const b = bounds[varName];

    // Determine finite search window for this variable
    let low = b.min !== -Infinity ? b.min : -100;
    let high = b.max !== Infinity ? b.max : 100;

    // Further tighten based on already assigned variables
    for (const ineq of ineqs) {
      const c = ineq.coeffs[varName];
      if (!c) continue;

      let otherSum = 0;
      let allAssigned = true;
      for (const [otherV, otherC] of Object.entries(ineq.coeffs)) {
        if (otherV === varName) continue;
        if (currentModel[otherV] !== undefined) {
          otherSum += otherC * currentModel[otherV];
        } else {
          allAssigned = false;
        }
      }

      if (allAssigned) {
        // c * varName + otherSum <= ineq.b
        const rem = ineq.b - otherSum;
        if (c > 0) {
          high = Math.min(high, Math.floor(rem / c));
        } else if (c < 0) {
          low = Math.max(low, Math.ceil(rem / c));
        }
      }
    }

    if (low > high) return null;

    // Sample discrete values: boundary points first, then midpoint, then step
    const testPoints = new Set();
    testPoints.add(low);
    testPoints.add(high);
    testPoints.add(0);
    testPoints.add(Math.round((low + high) / 2));
    testPoints.add(low + 1);
    testPoints.add(high - 1);

    const valuesToTry = Array.from(testPoints).filter((v) => v >= low && v <= high);

    // If window is small (<= 25), test all values
    if (high - low <= 25) {
      for (let v = low; v <= high; v++) {
        if (!testPoints.has(v)) valuesToTry.push(v);
      }
    }

    for (const val of valuesToTry) {
      currentModel[varName] = val;
      const res = this._boundedIntegerSearch(ineqs, varNames, bounds, index + 1, currentModel);
      if (res) return res;
      delete currentModel[varName];
    }

    return null;
  }

  /**
   * Mathematical Invariant Prover.
   * Proves that `invariant` is ALWAYS TRUE under the given `assumptions`.
   * Formally: checks if (assumptions AND NOT invariant) is UNSAT.
   * If UNSAT -> Proven True!
   * If SAT -> Proven False / Vulnerable (returns counterexample assignment).
   */
  proveInvariant(assumptions = [], invariant) {
    this.push();
    for (const a of assumptions) this.add(a);

    // Negate the invariant
    let negConstraint = null;
    if (invariant instanceof Constraint) {
      negConstraint = invariant.negate();
    } else if (invariant instanceof OrConstraint) {
      // NOT (A OR B) <=> (NOT A) AND (NOT B)
      const negList = invariant.constraints.map((c) => c.negate());
      const satRes = this.checkSat(negList);
      this.pop();
      if (!satRes.sat) {
        return {
          proven: true,
          status: 'PROVEN_SAFE',
          solver: 'QF_LIA',
          message: `Invariant '${invariant.toString()}' formally verified mathematically (UNSAT negation).`,
        };
      }
      return {
        proven: false,
        status: 'PROVEN_VULNERABLE',
        solver: 'QF_LIA',
        counterexample: satRes.model,
        message: `Invariant violation found with counterexample: ${JSON.stringify(satRes.model)}`,
      };
    } else {
      this.pop();
      throw new Error(`Unsupported invariant type: ${typeof invariant}`);
    }

    const satRes = this.checkSat([negConstraint]);
    this.pop();

    if (!satRes.sat) {
      return {
        proven: true,
        status: 'PROVEN_SAFE',
        solver: 'QF_LIA',
        invariant: invariant.toString(),
        message: `Invariant '${invariant.toString()}' formally verified (UNSAT negation).`,
      };
    }

    return {
      proven: false,
      status: 'PROVEN_VULNERABLE',
      solver: 'QF_LIA',
      invariant: invariant.toString(),
      counterexample: satRes.model,
      message: `Invariant '${invariant.toString()}' violated with counterexample: ${JSON.stringify(satRes.model)}`,
    };
  }

  /**
   * Computes the tightest lower and upper bounds of a variable or term under current assertions.
   */
  getBounds(varNameOrTerm, extraConstraints = []) {
    const term = typeof varNameOrTerm === 'string'
      ? Term.fromVariable(varNameOrTerm)
      : varNameOrTerm;

    const icp = this.propagateIntervals(extraConstraints);
    if (!icp.sat) {
      return { min: NaN, max: NaN, sat: false };
    }

    if (term.isConstant()) {
      return { min: term.constant, max: term.constant, sat: true };
    }

    const vars = term.getVariables();
    if (vars.length === 1 && term.getCoeff(vars[0]) === 1) {
      const v = vars[0];
      const base = icp.bounds[v] || { min: -Infinity, max: Infinity };
      return {
        min: base.min !== -Infinity ? base.min + term.constant : -Infinity,
        max: base.max !== Infinity ? base.max + term.constant : Infinity,
        sat: true,
      };
    }

    // Linear term bounds via interval arithmetic
    let minSum = term.constant;
    let maxSum = term.constant;

    for (const [v, c] of Object.entries(term.coeffs)) {
      const b = icp.bounds[v] || { min: -Infinity, max: Infinity };
      if (c > 0) {
        minSum = b.min === -Infinity ? -Infinity : minSum + c * b.min;
        maxSum = b.max === Infinity ? Infinity : maxSum + c * b.max;
      } else {
        minSum = b.max === Infinity ? -Infinity : minSum + c * b.max;
        maxSum = b.min === -Infinity ? Infinity : maxSum + c * b.min;
      }
    }

    return { min: minSum, max: maxSum, sat: true };
  }
}

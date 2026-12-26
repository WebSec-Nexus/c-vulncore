// Path-Sensitive Symbolic Execution & Constraint Accumulation Engine
// Zero third-party runtime dependencies - pure Node.js ESM

import { Term, Constraint, OrConstraint } from './smt_solver.mjs';

function getCalleeName(callee) {
  if (!callee) return null;
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'CastExpression') return getCalleeName(callee.expression);
  if (callee.type === 'UnaryExpression') return getCalleeName(callee.argument);
  return null;
}

/**
 * Checks if a statement or block unconditionally terminates control flow.
 */
function isTerminating(stmt) {
  if (!stmt) return false;
  if (stmt.type === 'ReturnStatement') return true;
  if (stmt.type === 'BreakStatement' || stmt.type === 'ContinueStatement') return true;

  if (stmt.type === 'ExpressionStatement' && stmt.expression?.type === 'CallExpression') {
    const callee = stmt.expression.callee;
    const name = callee?.name;
    if (name === 'exit' || name === '_exit' || name === 'abort' || name === 'panic' || name === '__builtin_trap') {
      return true;
    }
  }

  if (stmt.type === 'CompoundStatement' && Array.isArray(stmt.body)) {
    for (const s of stmt.body) {
      if (isTerminating(s)) return true;
    }
  }

  return false;
}

/**
 * Converts an AST numeric/identifier/binary expression into a linear Term.
 */
export function astToTerm(node) {
  if (!node) return null;

  if (node.type === 'Literal') {
    const raw = String(node.value || node.raw || '0').trim();
    let num = 0;
    if (raw.startsWith('0x') || raw.startsWith('0X')) {
      num = parseInt(raw, 16);
    } else {
      num = parseInt(raw, 10);
    }
    return !isNaN(num) ? Term.fromConstant(num) : null;
  }

  if (node.type === 'Identifier') {
    if (node.name === 'NULL' || node.name === 'nullptr') {
      return Term.fromConstant(0);
    }
    return Term.fromVariable(node.name);
  }

  if (node.type === 'UnaryExpression') {
    if (node.operator === '-') {
      const inner = astToTerm(node.argument);
      return inner ? inner.negate() : null;
    }
    if (node.operator === '+') {
      return astToTerm(node.argument);
    }
  }

  if (node.type === 'BinaryExpression') {
    const left = astToTerm(node.left);
    const right = astToTerm(node.right);
    if (!left || !right) return null;

    if (node.operator === '+') {
      return left.add(right);
    }
    if (node.operator === '-') {
      return left.sub(right);
    }
    if (node.operator === '*') {
      if (left.isConstant()) return right.mulConstant(left.getConstant());
      if (right.isConstant()) return left.mulConstant(right.getConstant());
      // Non-linear: return pseudo-term or null (handled via interval analysis in invariant checker)
      return null;
    }
  }

  return null;
}

/**
 * Converts an AST condition (IfStatement.test, WhileStatement.test, etc.)
 * into SMT constraints.
 * @param {object} node - AST expression node
 * @param {boolean} isNegated - whether to invert the condition
 * @returns {Array<Constraint | OrConstraint>}
 */
export function astToConstraints(node, isNegated = false) {
  if (!node) return [];

  // 1. Unary negation !expr
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    return astToConstraints(node.argument, !isNegated);
  }

  // 2. Logical AND: (A && B)
  if (node.type === 'BinaryExpression' && node.operator === '&&') {
    if (!isNegated) {
      // A && B => [A, B]
      const left = astToConstraints(node.left, false);
      const right = astToConstraints(node.right, false);
      return [...left, ...right];
    } else {
      // !(A && B) <=> !A || !B
      const left = astToConstraints(node.left, true);
      const right = astToConstraints(node.right, true);
      if (left.length === 1 && right.length === 1) {
        return [new OrConstraint([left[0], right[0]], `!(${node.left} && ${node.right})`)];
      }
      return [...left, ...right];
    }
  }

  // 3. Logical OR: (A || B)
  if (node.type === 'BinaryExpression' && node.operator === '||') {
    if (!isNegated) {
      // A || B => OrConstraint([A, B])
      const left = astToConstraints(node.left, false);
      const right = astToConstraints(node.right, false);
      if (left.length === 1 && right.length === 1) {
        return [new OrConstraint([left[0], right[0]], `(${node.left} || ${node.right})`)];
      }
      return [new OrConstraint([...left, ...right])];
    } else {
      // !(A || B) <=> !A && !B
      const left = astToConstraints(node.left, true);
      const right = astToConstraints(node.right, true);
      return [...left, ...right];
    }
  }

  // 4. Relational comparisons (<, <=, >, >=, ==, !=)
  const relOps = ['<', '<=', '>', '>=', '==', '!='];
  if (node.type === 'BinaryExpression' && relOps.includes(node.operator)) {
    const leftTerm = astToTerm(node.left);
    const rightTerm = astToTerm(node.right);

    if (leftTerm && rightTerm) {
      let op = node.operator;
      if (isNegated) {
        switch (op) {
          case '<': op = '>='; break;
          case '<=': op = '>'; break;
          case '>': op = '<='; break;
          case '>=': op = '<'; break;
          case '==': op = '!='; break;
          case '!=': op = '=='; break;
        }
      }
      return [Constraint.create(leftTerm, op, rightTerm)];
    }
  }

  // 5. Truthy/Falsy identifier: if (ptr) or if (!ptr)
  if (node.type === 'Identifier') {
    const term = Term.fromVariable(node.name);
    const zero = Term.fromConstant(0);
    const op = isNegated ? '==' : '!=';
    return [Constraint.create(term, op, zero)];
  }

  return [];
}

/**
 * Execution Path Context tracking constraints, declarations, and bounds.
 */
export class PathContext {
  constructor() {
    /** @type {Array<Constraint | OrConstraint>} */
    this.constraints = [];
    /** @type {Map<string, { type: string, capacity?: number, isArray: boolean, isPointer: boolean, line: number }>} */
    this.declarations = new Map();
    /** @type {Map<string, Term>} */
    this.variables = new Map();
  }

  fork() {
    const copy = new PathContext();
    copy.constraints = [...this.constraints];
    copy.declarations = new Map(this.declarations);
    copy.variables = new Map(this.variables);
    return copy;
  }

  addConstraint(c) {
    if (Array.isArray(c)) {
      for (const item of c) this.addConstraint(item);
      return;
    }
    if (c) this.constraints.push(c);
  }

  registerDeclaration(name, meta) {
    this.declarations.set(name, meta);
  }

  getDeclaration(name) {
    return this.declarations.get(name);
  }

  setVariable(name, term) {
    this.variables.set(name, term);
  }

  getVariable(name) {
    return this.variables.get(name);
  }
}

/**
 * Main Path Constraint Tracker.
 * Traverses a Function AST and discovers all array accesses, string operations,
 * and memory allocations alongside their active path constraints.
 */
export class PathConstraintTracker {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Analyzes an entire TranslationUnit or Function AST.
   */
  analyze(ast) {
    const results = {
      arrayAccesses: [],
      allocations: [],
      stringOps: [],
      functions: [],
    };

    if (!ast || !ast.body) return results;

    // Scan global declarations first (e.g. global arrays)
    const globalContext = new PathContext();
    for (const node of ast.body) {
      if (node.type === 'VariableDeclaration') {
        this._recordDeclarations(node, globalContext);
      }
    }

    // Traverse functions
    for (const node of ast.body) {
      if (node.type === 'FunctionDeclaration' && node.body) {
        const fnContext = globalContext.fork();
        this._recordParameters(node.params, fnContext);

        const fnResult = {
          name: node.name,
          line: node.line,
          returnType: node.returnType,
          paths: [],
        };

        this._traverseStatements(node.body, fnContext, results, fnResult);
        results.functions.push(fnResult);
      }
    }

    return results;
  }

  _recordParameters(params, context) {
    if (!Array.isArray(params)) return;
    for (const p of params) {
      if (p.name) {
        context.registerDeclaration(p.name, {
          type: p.dataType || 'int',
          isArray: Boolean(p.isArray),
          isPointer: Boolean(p.isPointer),
          line: p.line || 1,
        });
      }
    }
  }

  _recordDeclarations(node, context) {
    if (!node.declarators) return;
    for (const d of node.declarators) {
      let capacity = undefined;
      if (d.isArray && Array.isArray(d.arrayDimensions) && d.arrayDimensions.length > 0) {
        const dim = d.arrayDimensions[0];
        if (dim.type === 'Literal') {
          capacity = parseInt(dim.value, 10);
        }
      }

      context.registerDeclaration(d.name, {
        type: node.dataType || 'int',
        capacity,
        isArray: Boolean(d.isArray),
        isPointer: Boolean(d.isPointer),
        line: node.line,
      });

      if (d.init) {
        const initTerm = astToTerm(d.init);
        if (initTerm) {
          context.setVariable(d.name, initTerm);
          context.addConstraint(Constraint.eq(d.name, initTerm));
        }
      }
    }
  }

  _traverseStatements(stmt, context, results, fnResult) {
    if (!stmt) return;

    if (stmt.type === 'CompoundStatement' && Array.isArray(stmt.body)) {
      for (const s of stmt.body) {
        this._traverseStatements(s, context, results, fnResult);
      }
      return;
    }

    if (stmt.type === 'VariableDeclaration') {
      this._recordDeclarations(stmt, context);
      // Check for expressions in initializers
      if (stmt.declarators) {
        for (const d of stmt.declarators) {
          if (d.init) {
            this._inspectExpression(d.init, context, results, stmt.line);
          }
        }
      }
      return;
    }

    if (stmt.type === 'ExpressionStatement' && stmt.expression) {
      const expr = stmt.expression;
      // Track variable assignment: x = expr
      if (expr.type === 'AssignmentExpression' && expr.left.type === 'Identifier') {
        const varName = expr.left.name;
        const assignedTerm = astToTerm(expr.right);
        if (assignedTerm) {
          context.setVariable(varName, assignedTerm);
          context.addConstraint(Constraint.eq(varName, assignedTerm));
        }
      }
      this._inspectExpression(expr, context, results, stmt.line);
      return;
    }

    if (stmt.type === 'IfStatement') {
      const cond = stmt.test;
      const posConstraints = astToConstraints(cond, false);
      const negConstraints = astToConstraints(cond, true);

      // Branch 1: Consequent (True path)
      const thenContext = context.fork();
      for (const c of posConstraints) thenContext.addConstraint(c);
      this._traverseStatements(stmt.consequent, thenContext, results, fnResult);

      // Branch 2: Alternate (False path if present)
      if (stmt.alternate) {
        const elseContext = context.fork();
        for (const c of negConstraints) elseContext.addConstraint(c);
        this._traverseStatements(stmt.alternate, elseContext, results, fnResult);
      }

      // Early-exit propagation:
      // If consequent unconditionally terminates (return, break, exit),
      // then all subsequent statements along this path are executed only when
      // the condition was FALSE!
      if (isTerminating(stmt.consequent)) {
        for (const c of negConstraints) {
          context.addConstraint(c);
        }
      }
      return;
    }

    if (stmt.type === 'ForStatement') {
      const loopContext = context.fork();

      // 1. Process initializer: For loop variables, initialize range without locking equality to initial value
      let loopVar = null;
      if (stmt.init && stmt.init.type === 'VariableDeclaration' && stmt.init.declarators?.[0]) {
        const decl = stmt.init.declarators[0];
        loopVar = decl.name;
        loopContext.registerDeclaration(decl.name, {
          type: stmt.init.dataType || 'int',
          isArray: false,
          isPointer: false,
          line: stmt.line,
        });
        const initTerm = astToTerm(decl.init);
        if (initTerm && initTerm.isConstant()) {
          // Invariant: i >= initVal (for standard incrementing loops)
          loopContext.addConstraint(Constraint.ge(decl.name, initTerm.getConstant()));
        }
      } else if (stmt.init) {
        this._traverseStatements(stmt.init, loopContext, results, fnResult);
      }

      // 2. Loop test: for (int i = 0; i < N; i++) or i <= N
      if (stmt.test) {
        const testConstraints = astToConstraints(stmt.test, false);
        for (const c of testConstraints) loopContext.addConstraint(c);
      }

      // 3. Process loop body under loop invariant
      this._traverseStatements(stmt.body, loopContext, results, fnResult);

      // 4. After loop termination: condition is inverted
      if (stmt.test) {
        const exitConstraints = astToConstraints(stmt.test, true);
        for (const c of exitConstraints) context.addConstraint(c);
      }
      return;
    }

    if (stmt.type === 'WhileStatement') {
      const loopContext = context.fork();
      if (stmt.test) {
        const testConstraints = astToConstraints(stmt.test, false);
        for (const c of testConstraints) loopContext.addConstraint(c);
      }
      this._traverseStatements(stmt.body, loopContext, results, fnResult);

      if (stmt.test) {
        const exitConstraints = astToConstraints(stmt.test, true);
        for (const c of exitConstraints) context.addConstraint(c);
      }
      return;
    }
  }

  _inspectExpression(expr, context, results, defaultLine) {
    if (!expr) return;

    const line = expr.line || defaultLine;

    // Check 1: Array access: a[x]
    if (expr.type === 'ArrayAccessExpression') {
      const objName = expr.object?.type === 'Identifier' ? expr.object.name : null;
      if (objName) {
        results.arrayAccesses.push({
          arrayName: objName,
          indexNode: expr.index,
          indexTerm: astToTerm(expr.index),
          line,
          context: context.fork(),
          declaration: context.getDeclaration(objName),
        });
      }
    }

    // Check 2: Function calls: malloc, calloc, strcpy, etc.
    if (expr.type === 'CallExpression') {
      const fnName = getCalleeName(expr.callee);

      if (fnName === 'malloc' || fnName === 'realloc' || fnName === 'calloc') {
        results.allocations.push({
          function: fnName,
          args: expr.args,
          line,
          context: context.fork(),
        });
      } else if (fnName === 'strcpy' || fnName === 'strcat' || fnName === 'sprintf') {
        results.stringOps.push({
          function: fnName,
          args: expr.args,
          line,
          context: context.fork(),
        });
      }
    }

    // Recursive traversal for sub-expressions
    for (const key of Object.keys(expr)) {
      const child = expr[key];
      if (child && typeof child === 'object') {
        if (Array.isArray(child)) {
          for (const item of child) {
            if (item && item.type) this._inspectExpression(item, context, results, line);
          }
        } else if (child.type) {
          this._inspectExpression(child, context, results, line);
        }
      }
    }
  }
}

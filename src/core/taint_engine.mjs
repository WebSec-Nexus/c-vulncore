// Enterprise Inter-Procedural Taint Propagation Engine
// Zero external runtime dependencies - pure Node.js ESM

export class TaintEngine {
  constructor() {
    this.taintedSymbols = new Map(); // name -> { source, line, sanitizers: [] }
    this.bufferSizes = new Map(); // name -> size in bytes or elements
    this.sanitizers = new Set();
  }

  reset() {
    this.taintedSymbols.clear();
    this.bufferSizes.clear();
    this.sanitizers.clear();
  }

  registerBuffer(name, size) {
    this.bufferSizes.set(name, size);
  }

  getBufferSize(name) {
    return this.bufferSizes.get(name) || null;
  }

  markTainted(name, source, line) {
    this.taintedSymbols.set(name, {
      name,
      source,
      line,
      sanitized: false,
      sanitizers: [],
    });
  }

  isTainted(name) {
    const t = this.taintedSymbols.get(name);
    return Boolean(t && !t.sanitized);
  }

  markSanitized(name, sanitizer) {
    const t = this.taintedSymbols.get(name);
    if (t) {
      t.sanitized = true;
      t.sanitizers.push(sanitizer);
    }
  }

  propagateAssignment(destName, srcExpr) {
    if (this.isExpressionTainted(srcExpr)) {
      this.markTainted(destName, 'assignment', srcExpr.line || 0);
    }
  }

  isExpressionTainted(expr) {
    if (!expr) return false;

    if (expr.type === 'Identifier') {
      return this.isTainted(expr.name);
    }

    if (expr.type === 'BinaryExpression') {
      return this.isExpressionTainted(expr.left) || this.isExpressionTainted(expr.right);
    }

    if (expr.type === 'UnaryExpression') {
      return this.isExpressionTainted(expr.argument);
    }

    if (expr.type === 'MemberExpression') {
      return this.isExpressionTainted(expr.object);
    }

    if (expr.type === 'ArrayAccessExpression') {
      return this.isExpressionTainted(expr.object) || this.isExpressionTainted(expr.index);
    }

    if (expr.type === 'CastExpression') {
      return this.isExpressionTainted(expr.expression);
    }

    return false;
  }
}

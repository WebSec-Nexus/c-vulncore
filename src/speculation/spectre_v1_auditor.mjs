// Microarchitectural Speculation Static Auditor: Spectre Variant 1 (Bounds Check Bypass)
// CWE-1037: Processor Speculative Execution Vulnerability / CWE-200: Information Exposure
// Zero external runtime dependencies - pure Node.js ESM

import { walk } from '../core/c_ast_parser.mjs';

export const SPECULATION_BARRIERS = new Set([
  '_mm_lfence',
  'lfence',
  'speculation_barrier',
  '__builtin_speculation_safe_value',
  'arch_speculation_barrier',
  'array_index_nospec',
  'array_index_mask_nospec',
  'csdb',
  'dsb',
]);

/**
 * Extract identifier name from expression node.
 */
function extractIdentifier(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression') {
    const obj = extractIdentifier(node.object);
    const prop = extractIdentifier(node.property);
    return obj && prop ? `${obj}.${prop}` : prop || obj;
  }
  if (node.type === 'CastExpression') return extractIdentifier(node.expression);
  return null;
}

/**
 * Check if expression contains a variable identifier.
 */
function expressionContainsVar(node, varName) {
  if (!node || !varName) return false;
  let found = false;
  walk(node, {
    enter(child) {
      if (child.type === 'Identifier' && child.name === varName) {
        found = true;
      }
    },
  });
  return found;
}

/**
 * Extract all identifiers mentioned in an expression.
 */
function extractAllIdentifiers(node) {
  const ids = new Set();
  if (!node) return ids;
  walk(node, {
    enter(child) {
      if (child.type === 'Identifier') {
        ids.add(child.name);
      }
    },
  });
  return ids;
}

/**
 * Check whether a statement or block contains a speculation fence.
 */
function hasSpeculationFence(node) {
  if (!node) return false;
  let hasFence = false;
  walk(node, {
    enter(child) {
      if (child.type === 'CallExpression') {
        const calleeName = extractIdentifier(child.callee);
        if (calleeName && SPECULATION_BARRIERS.has(calleeName)) {
          hasFence = true;
        }
      }
    },
  });
  return hasFence;
}

export class SpectreV1Auditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Statically audit AST for Spectre-v1 speculative bounds check bypass gadgets.
   * Pattern:
   *   if (index < size) {
   *       // Missing speculation barrier (_mm_lfence / array_index_nospec)
   *       val = array1[index];
   *       ... array2[val * SCALE] ... // Cache line timing transmission
   *   }
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditSpectreV1Ast(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const source = context.source || (ast && ast.source) || '';
    let totalGadgets = 0;
    let barriersFound = 0;

    // Scan all IfStatements
    walk(ast, {
      enter: (node) => {
        if (node.type === 'IfStatement' && node.test && node.consequent) {
          const checkInfo = this.extractBoundsCheck(node.test);
          if (!checkInfo) return;

          const { indexVar, limitVar } = checkInfo;

          // Check if consequent contains a speculation fence before the dependent load
          if (hasSpeculationFence(node.consequent)) {
            barriersFound++;
            return;
          }

          // Inspect consequent body for speculative load gadget
          const gadget = this.findSpeculativeGadget(node.consequent, indexVar);
          if (gadget) {
            totalGadgets++;
            findings.push({
              ruleId: 'C-SEC-024',
              title: 'Speculative Bounds Check Bypass (Spectre-v1) Gadget Detected',
              message: `Speculative execution can bypass bounds check on '${indexVar}' and speculatively read '${gadget.array1Name}[${indexVar}]', transmitting secret data through cache timing via dependent access '${gadget.array2Name}[...]' without speculation barrier.`,
              file: filePath,
              line: gadget.line || node.line || 1,
              column: gadget.column || 1,
              function: gadget.functionName || 'unknown',
              severity: 'HIGH',
              speculationType: 'SPECTRE_V1_BOUNDS_BYPASS',
              cwe: 'CWE-1037',
              owasp: 'A08:2026 - Software and Data Integrity Failures',
              cvss: {
                score: 7.5,
                severity: 'HIGH',
                vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N',
              },
              gadget: {
                boundCheckVar: indexVar,
                boundCheckLimit: limitVar,
                array1: gadget.array1Name,
                array2: gadget.array2Name,
                dependentVar: gadget.dependentVar,
              },
              remediation: `Insert '_mm_lfence();' immediately following 'if (${indexVar} < ${limitVar})', or sanitize the index with 'array_index_nospec(${indexVar}, ${limitVar})'.`,
            });
          }
        }
      },
    });

    return {
      findings,
      summary: {
        totalGadgets,
        barriersFound,
        violations: findings.length,
      },
    };
  }

  /**
   * Extract bounds check index variable and limit from test expression.
   * e.g. `x < array1_size`, `x <= size - 1`, `size > x`
   */
  extractBoundsCheck(testNode) {
    if (!testNode) return null;

    if (testNode.type === 'BinaryExpression') {
      const op = testNode.operator;
      if (op === '<' || op === '<=') {
        const indexVar = extractIdentifier(testNode.left);
        const limitVar = extractIdentifier(testNode.right) || 'size';
        if (indexVar) return { indexVar, limitVar };
      } else if (op === '>' || op === '>=') {
        const indexVar = extractIdentifier(testNode.right);
        const limitVar = extractIdentifier(testNode.left) || 'size';
        if (indexVar) return { indexVar, limitVar };
      }
    }

    return null;
  }

  /**
   * Find primary array read and subsequent dependent access in consequent node.
   */
  findSpeculativeGadget(consequentNode, indexVar) {
    let array1Name = null;
    let array2Name = null;
    let dependentVar = null;
    let gadgetLine = null;

    // Track assigned variable holding primary load: e.g. `val = array1[x]` or `uint8_t val = array1[x]`
    const intermediateVars = new Set();

    walk(consequentNode, {
      enter: (child) => {
        // 1. Check VariableDeclaration: `uint8_t val = array1[x];`
        if (child.type === 'VariableDeclaration') {
          for (const decl of child.declarators || []) {
            if (decl.init && decl.init.type === 'ArrayAccessExpression') {
              if (expressionContainsVar(decl.init.index, indexVar)) {
                array1Name = extractIdentifier(decl.init.object) || 'array1';
                dependentVar = decl.name;
                intermediateVars.add(decl.name);
                gadgetLine = child.line || decl.init.line;
              }
            }
          }
        }

        // 2. Check AssignmentExpression: `val = array1[x];`
        if ((child.type === 'AssignmentExpression' || child.type === 'BinaryExpression') && child.operator === '=') {
          if (child.right && child.right.type === 'ArrayAccessExpression') {
            if (expressionContainsVar(child.right.index, indexVar)) {
              array1Name = extractIdentifier(child.right.object) || 'array1';
              const targetVar = extractIdentifier(child.left);
              if (targetVar) {
                dependentVar = targetVar;
                intermediateVars.add(targetVar);
                gadgetLine = child.line || child.right.line;
              }
            }
          }
        }

        // 3. Direct nested array access: `array2[array1[x] * 512]`
        if (child.type === 'ArrayAccessExpression') {
          if (child.index && child.index.type === 'BinaryExpression') {
            let innerArrayAccess = null;
            if (child.index.left?.type === 'ArrayAccessExpression') innerArrayAccess = child.index.left;
            else if (child.index.right?.type === 'ArrayAccessExpression') innerArrayAccess = child.index.right;

            if (innerArrayAccess && expressionContainsVar(innerArrayAccess.index, indexVar)) {
              array1Name = extractIdentifier(innerArrayAccess.object) || 'array1';
              array2Name = extractIdentifier(child.object) || 'array2';
              gadgetLine = child.line;
            }
          }
        }
      },
    });

    // If we have an intermediate variable, look for secondary dependent array access: `array2[val * SCALE]`
    if (intermediateVars.size > 0 && !array2Name) {
      walk(consequentNode, {
        enter: (child) => {
          if (child.type === 'ArrayAccessExpression') {
            const indexIds = extractAllIdentifiers(child.index);
            for (const v of intermediateVars) {
              if (indexIds.has(v)) {
                const arrName = extractIdentifier(child.object) || 'array2';
                // Avoid matching the same array if it was array1
                if (arrName !== array1Name || intermediateVars.size > 0) {
                  array2Name = arrName;
                  gadgetLine = child.line || gadgetLine;
                  break;
                }
              }
            }
          }
        },
      });
    }

    if (array1Name && array2Name) {
      return {
        array1Name,
        array2Name,
        dependentVar: dependentVar || indexVar,
        line: gadgetLine,
      };
    }

    return null;
  }
}

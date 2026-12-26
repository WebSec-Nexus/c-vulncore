// Microarchitectural Speculation & Side-Channel Auditor: Cache Timing & Speculative Store Bypass
// CWE-1037: Speculative Execution / CWE-208: Observable Timing Discrepancy / CWE-385: Covert Channel
// Zero external runtime dependencies - pure Node.js ESM

import { walk } from '../core/c_ast_parser.mjs';

const SECRET_IDENTIFIER_PATTERN = /secret|key|passwd|password|privkey|private_key|token|seed|cipher/i;
const TABLE_IDENTIFIER_PATTERN = /sbox|table|lut|te\d|td\d|box|rcon|poly/i;

const SERIALIZATION_BARRIERS = new Set([
  'mfence',
  '_mm_mfence',
  'sfence',
  '_mm_sfence',
  'speculative_store_bypass_disable',
  'arch_speculation_barrier',
  '__sync_synchronize',
  'atomic_thread_fence',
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
 * Check if a function is explicitly marked constant-time or implements constant-time masking.
 */
function isConstantTimeImplementation(fnNode, source = '') {
  const fnName = fnNode.name || '';
  if (/constant_time|ct_|safe_lookup|masked_lookup/i.test(fnName)) return true;

  // Check if body has bitwise masking loop (e.g., mask = -(...); result |= (sbox[i] & mask))
  let hasBitwiseMaskLoop = false;
  walk(fnNode.body, {
    enter(child) {
      if (child.type === 'BinaryExpression' && (child.operator === '|=' || child.operator === '&=')) {
        hasBitwiseMaskLoop = true;
      }
    },
  });
  return hasBitwiseMaskLoop;
}

export class CacheTimingAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Statically audit AST for cache timing side-channel leaks and speculative store bypass hazards.
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditCacheTimingAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const source = context.source || (ast && ast.source) || '';
    let cacheTimingLeaks = 0;
    let storeBypassLeaks = 0;

    walk(ast, {
      enter: (node) => {
        if (node.type === 'FunctionDeclaration' && node.body) {
          // If the function is a constant-time mitigation routine, skip false positives
          if (isConstantTimeImplementation(node, source)) {
            return;
          }

          // 1. Audit secret-dependent cache timing leaks
          const fnTimingFindings = this.auditFunctionTimingLeaks(node, filePath);
          for (const f of fnTimingFindings) {
            cacheTimingLeaks++;
            findings.push(f);
          }

          // 2. Audit speculative store bypass (Spectre-v4) patterns
          const fnSsbFindings = this.auditFunctionStoreBypass(node, filePath);
          for (const f of fnSsbFindings) {
            storeBypassLeaks++;
            findings.push(f);
          }
        }
      },
    });

    return {
      findings,
      summary: {
        cacheTimingLeaks,
        storeBypassLeaks,
        violations: findings.length,
      },
    };
  }

  /**
   * Audit secret-dependent table lookups and secret-dependent branches.
   */
  auditFunctionTimingLeaks(fnNode, filePath) {
    const findings = [];
    const secretVars = new Set();

    // Identify secret parameters: const uint8_t *secret_key, char *password, etc.
    for (const p of fnNode.params || []) {
      const pName = p.name || '';
      if (SECRET_IDENTIFIER_PATTERN.test(pName)) {
        secretVars.add(pName);
      }
    }

    // Identify secret local variables: uint8_t key[16], char *secret = ...
    walk(fnNode.body, {
      enter: (child) => {
        if (child.type === 'VariableDeclaration') {
          for (const decl of child.declarators || []) {
            if (SECRET_IDENTIFIER_PATTERN.test(decl.name)) {
              secretVars.add(decl.name);
            }
            // Propagate secret taint: e.g. uint8_t k = secret_key[i];
            if (decl.init) {
              const initIds = extractAllIdentifiers(decl.init);
              for (const s of secretVars) {
                if (initIds.has(s)) {
                  secretVars.add(decl.name);
                  break;
                }
              }
            }
          }
        } else if ((child.type === 'AssignmentExpression' || child.type === 'BinaryExpression') && child.operator === '=') {
          const lhs = extractIdentifier(child.left);
          if (lhs) {
            const rhsIds = extractAllIdentifiers(child.right);
            for (const s of secretVars) {
              if (rhsIds.has(s)) {
                secretVars.add(lhs);
                break;
              }
            }
          }
        }
      },
    });

    if (secretVars.size === 0) return findings;

    // Scan for table lookups using secret variables
    walk(fnNode.body, {
      enter: (child) => {
        // Table lookup: `sbox[k]`, `table[secret_key[i]]`
        if (child.type === 'ArrayAccessExpression') {
          const tableName = extractIdentifier(child.object) || '';
          const indexIds = extractAllIdentifiers(child.index);

          let triggeringSecret = null;
          for (const s of secretVars) {
            if (indexIds.has(s)) {
              triggeringSecret = s;
              break;
            }
          }

          if (triggeringSecret) {
            findings.push({
              ruleId: 'C-SEC-025',
              title: 'Secret-Dependent Cache Line Timing Leak in Table Lookup',
              message: `Array/table access '${tableName}[...]' uses secret variable '${triggeringSecret}' as index, introducing observable microarchitectural cache timing side-channel (Flush+Reload / Prime+Probe).`,
              file: filePath,
              line: child.line || 1,
              column: 1,
              function: fnNode.name || 'unknown',
              severity: 'MEDIUM',
              speculationType: 'CACHE_TIMING_TABLE_LOOKUP',
              cwe: 'CWE-1037',
              owasp: 'A02:2026 - Cryptographic Failures',
              cvss: {
                score: 6.8,
                severity: 'MEDIUM',
                vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N',
              },
              sideChannel: {
                table: tableName,
                secretVar: triggeringSecret,
                leakMechanism: 'CACHE_LINE_TIMING_ACCESS',
              },
              remediation: `Replace secret-dependent table lookup with a constant-time lookup algorithm (e.g., bitwise mask scan) or hardware acceleration (AES-NI / ARMv8 Crypto).`,
            });
          }
        }

        // Secret-dependent branching: `if (secret_key[i] & mask)`
        if (child.type === 'IfStatement' && child.test) {
          const testIds = extractAllIdentifiers(child.test);
          for (const s of secretVars) {
            if (testIds.has(s) && !isConstantTimeImplementation(fnNode)) {
              findings.push({
                ruleId: 'C-SEC-025',
                title: 'Secret-Dependent Non-Constant-Time Branch',
                message: `Conditional statement 'if (...)' branches directly on secret variable '${s}', exposing secret bits through variable execution timing and branch predictor history.`,
                file: filePath,
                line: child.line || 1,
                column: 1,
                function: fnNode.name || 'unknown',
                severity: 'MEDIUM',
                speculationType: 'SECRET_DEPENDENT_BRANCH',
                cwe: 'CWE-208',
                owasp: 'A02:2026 - Cryptographic Failures',
                cvss: {
                  score: 6.5,
                  severity: 'MEDIUM',
                  vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N',
                },
                sideChannel: {
                  secretVar: s,
                  leakMechanism: 'BRANCH_PREDICTOR_TIMING',
                },
                remediation: `Eliminate secret-dependent branching using constant-time conditional selection (ct_select) or arithmetic masking.`,
              });
              break;
            }
          }
        }
      },
    });

    return findings;
  }

  /**
   * Audit Speculative Store Bypass (SSB / Spectre-v4):
   * Pattern: store through pointer `*p = val` followed by load `*q` where aliasing is unresolved
   * without serialization/memory fence (`mfence`, `sfence`, `speculative_store_bypass_disable`).
   */
  auditFunctionStoreBypass(fnNode, filePath) {
    const findings = [];
    if (!fnNode.body || !fnNode.body.body) return findings;

    const stmts = fnNode.body.body;
    let pendingStore = null;

    for (const stmt of stmts) {
      // Check if statement contains a serialization fence
      let hasFence = false;
      walk(stmt, {
        enter(child) {
          if (child.type === 'CallExpression') {
            const callee = extractIdentifier(child.callee);
            if (callee && SERIALIZATION_BARRIERS.has(callee)) {
              hasFence = true;
            }
          }
        },
      });

      if (hasFence) {
        pendingStore = null;
        continue;
      }

      // Check for store operation: `*p = val` or `arr[i] = val`
      if (stmt.type === 'ExpressionStatement' && stmt.expression) {
        const expr = stmt.expression;
        if ((expr.type === 'AssignmentExpression' || expr.type === 'BinaryExpression') && expr.operator === '=') {
          if (expr.left?.type === 'UnaryExpression' && expr.left.operator === '*') {
            pendingStore = {
              target: extractIdentifier(expr.left.argument),
              line: stmt.line || expr.line,
            };
            continue;
          }
        }
      }

      // If a store is pending, check for speculative load before serialization
      if (pendingStore) {
        let hasLoad = false;
        let loadedTarget = null;

        walk(stmt, {
          enter(child) {
            if (child.type === 'UnaryExpression' && child.operator === '*') {
              hasLoad = true;
              loadedTarget = extractIdentifier(child.argument);
            }
          },
        });

        // If load occurs on different or potentially aliased pointer in close proximity
        if (hasLoad && loadedTarget && loadedTarget !== pendingStore.target) {
          findings.push({
            ruleId: 'C-SEC-025',
            title: 'Speculative Store Bypass (Spectre-v4) Hazard Detected',
            message: `Speculative execution can bypass pending store to '*${pendingStore.target}' and load stale data from '*${loadedTarget}' before memory disambiguation completes.`,
            file: filePath,
            line: stmt.line || 1,
            column: 1,
            function: fnNode.name || 'unknown',
            severity: 'MEDIUM',
            speculationType: 'SPECULATIVE_STORE_BYPASS',
            cwe: 'CWE-1037',
            owasp: 'A08:2026 - Software and Data Integrity Failures',
            cvss: {
              score: 6.8,
              severity: 'MEDIUM',
              vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N',
            },
            remediation: `Insert a memory serialization fence (_mm_mfence() or arch_speculation_barrier()) between store and load operations, or enable SSB mitigations.`,
          });
          pendingStore = null;
        }
      }
    }

    return findings;
  }
}

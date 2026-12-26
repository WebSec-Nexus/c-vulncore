// C-SEC-016: Linux Kernel Lock Imbalance & Asymmetric Exit
// CWE-772: Missing Release of Resource after Effective Lifetime
// CWE-667: Improper Locking
// Severity: HIGH (CVSS 7.5)

import { walk } from '../core/c_ast_parser.mjs';

const LOCK_PAIRS = [
  {
    type: 'spinlock',
    acquire: new Set([
      'spin_lock', 'spin_lock_irq', 'spin_lock_irqsave', 'spin_lock_bh',
      'raw_spin_lock', 'raw_spin_lock_irq', 'raw_spin_lock_irqsave', 'raw_spin_lock_bh',
    ]),
    release: new Set([
      'spin_unlock', 'spin_unlock_irq', 'spin_unlock_irqrestore', 'spin_unlock_bh',
      'raw_spin_unlock', 'raw_spin_unlock_irq', 'raw_spin_unlock_irqrestore', 'raw_spin_unlock_bh',
    ]),
  },
  {
    type: 'mutex',
    acquire: new Set([
      'mutex_lock', 'mutex_lock_interruptible', 'mutex_lock_killable',
    ]),
    release: new Set([
      'mutex_unlock',
    ]),
  },
  {
    type: 'rcu',
    acquire: new Set([
      'rcu_read_lock', 'rcu_read_lock_bh', 'rcu_read_lock_sched',
    ]),
    release: new Set([
      'rcu_read_unlock', 'rcu_read_unlock_bh', 'rcu_read_unlock_sched',
    ]),
  },
];

function extractCalleeName(callee) {
  if (!callee) return null;
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'MemberExpression' && callee.property) return callee.property.name;
  return null;
}

function stringifyLockArg(arg) {
  if (!arg) return '';
  if (arg.type === 'Identifier') return arg.name;
  if (arg.type === 'UnaryExpression' && arg.argument) {
    return stringifyLockArg(arg.argument);
  }
  if (arg.type === 'MemberExpression') {
    return `${stringifyLockArg(arg.object)}->${stringifyLockArg(arg.property)}`;
  }
  return JSON.stringify(arg);
}

function findMatchingPair(calleeName) {
  for (const pair of LOCK_PAIRS) {
    if (pair.acquire.has(calleeName)) return { pair, isAcquire: true };
    if (pair.release.has(calleeName)) return { pair, isAcquire: false };
  }
  return null;
}

export const rule = {
  id: 'C-SEC-016',
  name: 'Kernel Lock Imbalance & Asymmetric Exit',
  cwe: 'CWE-772',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 7.5,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H',
  },

  check(ast, context) {
    const findings = [];

    function analyzeFunction(fnNode) {
      // Skip helper/wrapper functions whose primary job is locking
      if (fnNode.name && (fnNode.name.endsWith('_lock') || fnNode.name.endsWith('_acquire'))) {
        return;
      }

      const statements = fnNode.body && fnNode.body.body ? fnNode.body.body : [];
      const heldLocks = new Map(); // lockKey -> { name, line, callee, type }

      for (let i = 0; i < statements.length; i++) {
        const stmt = statements[i];

        // 1. Check for call expressions at top-level statements
        walk(stmt, {
          enter(node) {
            if (node !== stmt && (node.type === 'FunctionDeclaration' || node.type === 'FunctionPrototype')) {
              return;
            }

            if (node.type === 'CallExpression') {
              const callee = extractCalleeName(node.callee);
              const match = findMatchingPair(callee);
              if (!match) return;

              const lockKey = node.args && node.args[0] ? stringifyLockArg(node.args[0]) : callee;

              if (match.isAcquire) {
                // Double locking / self-deadlock
                if (heldLocks.has(lockKey)) {
                  const prior = heldLocks.get(lockKey);
                  findings.push({
                    ruleId: 'C-SEC-016',
                    ruleName: 'Kernel Lock Imbalance & Asymmetric Exit',
                    severity: 'HIGH',
                    cwe: 'CWE-667',
                    line: node.line || stmt.line || fnNode.line,
                    column: node.column || 1,
                    message: `Double acquisition of lock '${lockKey}' via '${callee}()' while already held from line ${prior.line}. Causes immediate self-deadlock.`,
                    snippet: context.getLineText ? context.getLineText(node.line || stmt.line) : `${callee}(...);`,
                    recommendation: `Ensure lock '${lockKey}' is released before re-acquiring, or eliminate recursive lock invocation.`,
                  });
                } else {
                  heldLocks.set(lockKey, {
                    name: lockKey,
                    line: node.line || stmt.line || fnNode.line,
                    callee,
                    type: match.pair.type,
                  });
                }
              } else {
                // Release
                heldLocks.delete(lockKey);
                // Also check if lock key matches stripped reference
                for (const k of heldLocks.keys()) {
                  if (k === lockKey || k.includes(lockKey) || lockKey.includes(k)) {
                    heldLocks.delete(k);
                    break;
                  }
                }
              }
            }
          },
        });

        // 2. Check early return / exit inside IfStatement while locks are held
        if (stmt.type === 'IfStatement' && heldLocks.size > 0) {
          const ifBody = stmt.consequent;
          let hasReturn = false;
          let returnLine = stmt.line;
          const unlockedInIf = new Set();

          walk(ifBody, {
            enter(node) {
              if (node.type === 'ReturnStatement') {
                hasReturn = true;
                returnLine = node.line || stmt.line;
              }
              if (node.type === 'CallExpression') {
                const callee = extractCalleeName(node.callee);
                const match = findMatchingPair(callee);
                if (match && !match.isAcquire) {
                  const lockKey = node.args && node.args[0] ? stringifyLockArg(node.args[0]) : callee;
                  unlockedInIf.add(lockKey);
                  for (const k of heldLocks.keys()) {
                    if (k === lockKey || k.includes(lockKey) || lockKey.includes(k)) {
                      unlockedInIf.add(k);
                    }
                  }
                }
              }
            },
          });

          if (hasReturn) {
            for (const [lockKey, lockInfo] of heldLocks.entries()) {
              if (!unlockedInIf.has(lockKey)) {
                findings.push({
                  ruleId: 'C-SEC-016',
                  ruleName: 'Kernel Lock Imbalance & Asymmetric Exit',
                  severity: 'HIGH',
                  cwe: 'CWE-772',
                  line: returnLine,
                  column: 1,
                  message: `Early exit path via return at line ${returnLine} fails to unlock ${lockInfo.type} '${lockKey}' acquired at line ${lockInfo.line}.`,
                  snippet: context.getLineText ? context.getLineText(returnLine) : 'return ...;',
                  recommendation: `Unlock '${lockKey}' on all exit paths prior to return, or use guard cleanup macros / goto out error handling.`,
                });
              }
            }
          }
        }
      }

      // 3. Check if any lock remains held at end of function
      if (heldLocks.size > 0) {
        for (const [lockKey, lockInfo] of heldLocks.entries()) {
          findings.push({
            ruleId: 'C-SEC-016',
            ruleName: 'Kernel Lock Imbalance & Asymmetric Exit',
            severity: 'HIGH',
            cwe: 'CWE-772',
            line: fnNode.line || 1,
            column: 1,
            message: `Function '${fnNode.name}' exits with ${lockInfo.type} '${lockKey}' still held (acquired at line ${lockInfo.line}).`,
            snippet: context.getLineText ? context.getLineText(lockInfo.line) : `${lockInfo.callee}(...);`,
            recommendation: `Ensure '${lockKey}' is released symmetrically before function exit.`,
          });
        }
      }
    }

    walk(ast, {
      enter(node) {
        if (node.type === 'FunctionDeclaration' && node.body) {
          analyzeFunction(node);
        }
      },
    });

    return findings;
  },
};

// C-SEC-014: Use-After-Move Inspection
// CWE-672: Operation on Resource After Expiration or Release
// CWE-416: Use After Free
// OWASP: A08:2026 - Software and Data Integrity Failures

import { walk } from '../core/c_ast_parser.mjs';

export const rule = {
  id: 'C-SEC-014',
  name: 'Use-After-Move Inspection',
  cwe: 'CWE-672',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 7.8,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H',
  },

  check(ast, context) {
    const findings = [];

    function isMoveCall(node) {
      if (!node || node.type !== 'CallExpression') return false;
      const callee = node.callee;
      if (!callee) return false;

      // std::move(var)
      if (callee.type === 'ScopeResolutionExpression' && callee.name === 'std::move') {
        return true;
      }
      // unqualified move(var)
      if (callee.type === 'Identifier' && callee.name === 'move') {
        return true;
      }
      // member std::move
      if (callee.type === 'MemberExpression' && callee.property && callee.property.name === 'move') {
        return true;
      }
      return false;
    }

    function analyzeBlock(blockNode) {
      const movedVariables = new Map(); // varName -> lineMoved

      walk(blockNode, {
        enter(node) {
          if (node !== blockNode && node.type === 'FunctionDeclaration') {
            return;
          }

          // 1. Detect Self-Move: x = std::move(x)
          if (
            node.type === 'AssignmentExpression' &&
            node.left.type === 'Identifier' &&
            isMoveCall(node.right) &&
            node.right.args &&
            node.right.args.length > 0 &&
            node.right.args[0].type === 'Identifier' &&
            node.right.args[0].name === node.left.name
          ) {
            findings.push({
              ruleId: 'C-SEC-014',
              title: 'Self-Move Assignment Defect',
              line: node.line,
              variable: node.left.name,
              message: `Self-move assignment on variable '${node.left.name}' at line ${node.line} leaves the object in an invalid or unspecified state.`,
              cwe: 'CWE-672',
              cvss: rule.cvss,
              owasp: rule.owasp,
            });
            movedVariables.set(node.left.name, node.line);
            return;
          }

          // 2. Detect Variable Declaration with move init: auto b = std::move(a);
          if (node.type === 'VariableDeclaration') {
            for (const decl of node.declarators || []) {
              if (
                decl.init &&
                isMoveCall(decl.init) &&
                decl.init.args &&
                decl.init.args.length > 0 &&
                decl.init.args[0].type === 'Identifier'
              ) {
                const movedVar = decl.init.args[0].name;
                movedVariables.set(movedVar, node.line);
              }
            }
          }

          // 3. Detect Reassignment (resets moved state): var = ...
          if (node.type === 'AssignmentExpression' && node.left.type === 'Identifier') {
            const varName = node.left.name;
            // If the RHS is a move of another variable, record the move
            if (
              isMoveCall(node.right) &&
              node.right.args &&
              node.right.args.length > 0 &&
              node.right.args[0].type === 'Identifier'
            ) {
              const movedVar = node.right.args[0].name;
              movedVariables.set(movedVar, node.line);
            }

            // The LHS variable is reassigned with new value, clearing its moved state
            if (movedVariables.has(varName)) {
              movedVariables.delete(varName);
            }
            return;
          }

          // 3. Detect std::move(var) as a function argument: func(std::move(var))
          if (node.type === 'CallExpression' && !isMoveCall(node)) {
            for (const arg of node.args || []) {
              if (
                isMoveCall(arg) &&
                arg.args &&
                arg.args.length > 0 &&
                arg.args[0].type === 'Identifier'
              ) {
                const movedName = arg.args[0].name;
                movedVariables.set(movedName, node.line);
              }
            }
          }

          // 4. Detect Use-After-Move on Member Access: var.method() or var->member
          if (node.type === 'MemberExpression' && node.object && node.object.type === 'Identifier') {
            const varName = node.object.name;
            if (movedVariables.has(varName)) {
              const moveLine = movedVariables.get(varName);
              findings.push({
                ruleId: 'C-SEC-014',
                title: 'Use-After-Move Member Access',
                line: node.line,
                variable: varName,
                moveLine,
                message: `Object '${varName}' accessed at line ${node.line} after its state was transferred via std::move at line ${moveLine}.`,
                cwe: 'CWE-672',
                cvss: rule.cvss,
                owasp: rule.owasp,
              });
            }
          }

          // 5. Detect Use-After-Move on Dereference: *var
          if (
            node.type === 'UnaryExpression' &&
            node.operator === '*' &&
            node.argument &&
            node.argument.type === 'Identifier'
          ) {
            const varName = node.argument.name;
            if (movedVariables.has(varName)) {
              const moveLine = movedVariables.get(varName);
              findings.push({
                ruleId: 'C-SEC-014',
                title: 'Use-After-Move Dereference',
                line: node.line,
                variable: varName,
                moveLine,
                message: `Object '${varName}' dereferenced at line ${node.line} after its state was transferred via std::move at line ${moveLine}.`,
                cwe: 'CWE-672',
                cvss: rule.cvss,
                owasp: rule.owasp,
              });
            }
          }

          // 6. Detect Use-After-Move as Function Call Argument: func(var)
          if (node.type === 'CallExpression' && !isMoveCall(node)) {
            for (const arg of node.args || []) {
              if (arg.type === 'Identifier' && movedVariables.has(arg.name)) {
                const moveLine = movedVariables.get(arg.name);
                findings.push({
                  ruleId: 'C-SEC-014',
                  title: 'Use-After-Move Argument Pass',
                  line: node.line,
                  variable: arg.name,
                  moveLine,
                  message: `Object '${arg.name}' passed as function argument at line ${node.line} after being moved at line ${moveLine}.`,
                  cwe: 'CWE-672',
                  cvss: rule.cvss,
                  owasp: rule.owasp,
                });
              }
            }
          }
        },
      });
    }

    let hasFunctions = false;
    for (const item of ast.body || []) {
      if (item.type === 'FunctionDeclaration') {
        hasFunctions = true;
        analyzeBlock(item);
      }
    }
    if (!hasFunctions) {
      analyzeBlock(ast);
    }

    return findings;
  },
};

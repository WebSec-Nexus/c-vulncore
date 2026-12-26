// C-SEC-013: Smart Pointer Lifetime Escape & Dangling Raw Pointer
// CWE-672: Operation on Resource After Expiration or Release
// CWE-825: Expired Pointer Dereference
// OWASP: A08:2026 - Software and Data Integrity Failures

import { walk } from '../core/c_ast_parser.mjs';

export const rule = {
  id: 'C-SEC-013',
  name: 'Smart Pointer Lifetime Escape',
  cwe: 'CWE-672',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.4,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },

  check(ast, context) {
    const findings = [];

    function analyzeBlock(blockNode) {
      const localSmartPtrs = new Set();
      const rawToSmart = new Map(); // rawVarName -> { smartVarName, lineExtracted }
      const invalidatedRaws = new Map(); // rawVarName -> { smartVarName, resetLine }

      walk(blockNode, {
        enter(node) {
          if (node !== blockNode && node.type === 'FunctionDeclaration') {
            return;
          }

          // 1. Detect Smart Pointer Declarations (std::unique_ptr, std::shared_ptr, make_unique, make_shared)
          if (node.type === 'VariableDeclaration') {
            const typeStr = (node.dataType || '').toLowerCase();
            const isSmartType = typeStr.includes('unique_ptr') || typeStr.includes('shared_ptr');

            for (const decl of node.declarators || []) {
              if (isSmartType) {
                localSmartPtrs.add(decl.name);
              } else if (decl.init) {
                // Check if init is std::make_unique or std::make_shared
                const initStr = JSON.stringify(decl.init);
                if (initStr.includes('make_unique') || initStr.includes('make_shared')) {
                  localSmartPtrs.add(decl.name);
                }
              }
            }
          }

          // 2. Detect raw pointer extraction: raw = smart.get() or auto raw = smart.get()
          if (node.type === 'AssignmentExpression' && node.left.type === 'Identifier') {
            const rawVar = node.left.name;
            const right = node.right;
            if (
              right &&
              right.type === 'CallExpression' &&
              right.callee &&
              right.callee.type === 'MemberExpression' &&
              right.callee.property &&
              right.callee.property.name === 'get' &&
              right.callee.object &&
              right.callee.object.type === 'Identifier'
            ) {
              const smartVar = right.callee.object.name;
              rawToSmart.set(rawVar, { smartVar, lineExtracted: node.line });
            }
          }

          if (node.type === 'VariableDeclaration') {
            for (const decl of node.declarators || []) {
              if (
                decl.init &&
                decl.init.type === 'CallExpression' &&
                decl.init.callee &&
                decl.init.callee.type === 'MemberExpression' &&
                decl.init.callee.property &&
                decl.init.callee.property.name === 'get' &&
                decl.init.callee.object &&
                decl.init.callee.object.type === 'Identifier'
              ) {
                const smartVar = decl.init.callee.object.name;
                rawToSmart.set(decl.name, { smartVar, lineExtracted: node.line });
              }
            }
          }

          // 3. Detect uncaptured .release() calls (orphan pointer leak)
          if (
            node.type === 'ExpressionStatement' &&
            node.expression &&
            node.expression.type === 'CallExpression' &&
            node.expression.callee &&
            node.expression.callee.type === 'MemberExpression' &&
            node.expression.callee.property &&
            node.expression.callee.property.name === 'release' &&
            node.expression.callee.object &&
            node.expression.callee.object.type === 'Identifier'
          ) {
            const smartVar = node.expression.callee.object.name;
            findings.push({
              ruleId: 'C-SEC-013',
              title: 'Uncaptured Smart Pointer Release',
              line: node.line,
              variable: smartVar,
              message: `Smart pointer '${smartVar}' called .release() without capturing the returned raw pointer at line ${node.line}, causing an immediate memory leak.`,
              cwe: 'CWE-401',
              cvss: rule.cvss,
              owasp: rule.owasp,
            });
          }

          // 4. Detect smart pointer reset: smart.reset() or smart = nullptr
          if (
            node.type === 'CallExpression' &&
            node.callee &&
            node.callee.type === 'MemberExpression' &&
            node.callee.property &&
            node.callee.property.name === 'reset' &&
            node.callee.object &&
            node.callee.object.type === 'Identifier'
          ) {
            const smartVar = node.callee.object.name;
            for (const [rawVar, info] of rawToSmart.entries()) {
              if (info.smartVar === smartVar) {
                invalidatedRaws.set(rawVar, { smartVar, resetLine: node.line });
              }
            }
          }

          if (
            node.type === 'AssignmentExpression' &&
            node.left.type === 'Identifier' &&
            (node.right.value === 'nullptr' || node.right.value === 'NULL' || node.right.value === '0')
          ) {
            const smartVar = node.left.name;
            for (const [rawVar, info] of rawToSmart.entries()) {
              if (info.smartVar === smartVar) {
                invalidatedRaws.set(rawVar, { smartVar, resetLine: node.line });
              }
            }
          }

          // 5. Detect dereference or access of invalidated raw pointer
          if (
            node.type === 'UnaryExpression' &&
            node.operator === '*' &&
            node.argument &&
            node.argument.type === 'Identifier'
          ) {
            const rawVar = node.argument.name;
            if (invalidatedRaws.has(rawVar)) {
              const info = invalidatedRaws.get(rawVar);
              findings.push({
                ruleId: 'C-SEC-013',
                title: 'Dangling Raw Pointer Dereference from Reset Smart Pointer',
                line: node.line,
                variable: rawVar,
                smartPointer: info.smartVar,
                resetLine: info.resetLine,
                message: `Dangling raw pointer '${rawVar}' dereferenced at line ${node.line} after managing smart pointer '${info.smartVar}' was reset at line ${info.resetLine}.`,
                cwe: 'CWE-672',
                cvss: rule.cvss,
                owasp: rule.owasp,
              });
            }
          }

          if (
            node.type === 'MemberExpression' &&
            node.pointerDeref &&
            node.object &&
            node.object.type === 'Identifier'
          ) {
            const rawVar = node.object.name;
            if (invalidatedRaws.has(rawVar)) {
              const info = invalidatedRaws.get(rawVar);
              findings.push({
                ruleId: 'C-SEC-013',
                title: 'Dangling Raw Pointer Member Access from Reset Smart Pointer',
                line: node.line,
                variable: rawVar,
                smartPointer: info.smartVar,
                resetLine: info.resetLine,
                message: `Dangling raw pointer '${rawVar}' accessed via '->' at line ${node.line} after managing smart pointer '${info.smartVar}' was reset at line ${info.resetLine}.`,
                cwe: 'CWE-672',
                cvss: rule.cvss,
                owasp: rule.owasp,
              });
            }
          }

          // 6. Detect returning raw pointer from local smart pointer
          if (node.type === 'ReturnStatement' && node.argument) {
            let retObj = null;
            if (
              node.argument.type === 'CallExpression' &&
              node.argument.callee &&
              node.argument.callee.type === 'MemberExpression' &&
              node.argument.callee.property &&
              node.argument.callee.property.name === 'get' &&
              node.argument.callee.object &&
              node.argument.callee.object.type === 'Identifier'
            ) {
              retObj = node.argument.callee.object.name;
            } else if (node.argument.type === 'Identifier' && rawToSmart.has(node.argument.name)) {
              retObj = rawToSmart.get(node.argument.name).smartVar;
            }

            if (retObj && localSmartPtrs.has(retObj)) {
              findings.push({
                ruleId: 'C-SEC-013',
                title: 'Escaping Raw Pointer from Local Smart Pointer',
                line: node.line,
                variable: retObj,
                message: `Returning raw pointer extracted from local smart pointer '${retObj}' at line ${node.line}. The smart pointer destructor deallocates the resource upon function exit, resulting in a dangling pointer.`,
                cwe: 'CWE-672',
                cvss: rule.cvss,
                owasp: rule.owasp,
              });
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

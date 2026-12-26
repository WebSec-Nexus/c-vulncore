// C-SEC-017: eBPF Verifier Bounds & Packet Access Omission
// CWE-125: Out-of-bounds Read
// CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
// CWE-476: NULL Pointer Dereference
// Severity: HIGH (CVSS 8.2)

import { walk } from '../core/c_ast_parser.mjs';

function isEbpfContext(ast, context, fnNode) {
  const source = context.source || '';
  if (source.includes('SEC(') || source.includes('<linux/bpf.h>') || source.includes('bpf_helpers.h')) {
    return true;
  }
  if (!fnNode) return false;
  const fnParams = fnNode.params || [];
  for (const p of fnParams) {
    const t = (p.type || '').toLowerCase();
    if (t.includes('xdp_md') || t.includes('__sk_buff') || t.includes('pt_regs') || t.includes('bpf_sock')) {
      return true;
    }
  }
  const fnName = (fnNode.name || '').toLowerCase();
  if (fnName.startsWith('xdp_') || fnName.startsWith('tc_') || fnName.startsWith('bpf_')) {
    return true;
  }
  return false;
}

function stringifyNode(node) {
  if (!node) return '';
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'Literal') return String(node.value);
  if (node.type === 'MemberExpression') {
    return `${stringifyNode(node.object)}->${stringifyNode(node.property)}`;
  }
  if (node.type === 'BinaryExpression') {
    return `${stringifyNode(node.left)} ${node.operator} ${stringifyNode(node.right)}`;
  }
  return JSON.stringify(node);
}

export const rule = {
  id: 'C-SEC-017',
  name: 'eBPF Verifier Bounds & Packet Access Omission',
  cwe: 'CWE-125',
  owasp: 'A08:2026 - Software and Data Integrity Failures',
  cvss: {
    score: 8.2,
    severity: 'HIGH',
    vector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H',
  },

  check(ast, context) {
    const findings = [];

    function analyzeFunction(fnNode) {
      if (!isEbpfContext(ast, context, fnNode)) return;

      const packetPtrs = new Set();
      let dataEndVar = null;
      let checkedBoundsLines = new Set();
      const mapLookups = new Map(); // varName -> { line, checked: false }
      let totalStackBytes = 0;

      // First pass: identify data, data_end, map lookups, bounds checks, stack sizes
      walk(fnNode.body, {
        enter(node) {
          if (node !== fnNode.body && (node.type === 'FunctionDeclaration' || node.type === 'FunctionPrototype')) {
            return;
          }

          // 1. Stack Size Tracking: char buf[1024];
          if (node.type === 'VariableDeclaration') {
            for (const decl of node.declarators || []) {
              if (decl.isArray) {
                let elemSize = 1;
                const dt = (node.dataType || '').toLowerCase();
                if (dt.includes('int') || dt.includes('u32') || dt.includes('s32')) elemSize = 4;
                else if (dt.includes('long') || dt.includes('u64') || dt.includes('s64')) elemSize = 8;
                else if (dt.includes('short') || dt.includes('u16') || dt.includes('s16')) elemSize = 2;

                let count = 1;
                if (Array.isArray(decl.arrayDimensions) && decl.arrayDimensions.length > 0) {
                  for (const dim of decl.arrayDimensions) {
                    const val = parseInt(dim.value || dim.raw || '1', 10) || 1;
                    count *= val;
                  }
                } else if (decl.arraySize) {
                  count = parseInt(decl.arraySize, 10) || 1;
                }
                totalStackBytes += count * elemSize;
              }
            }
          }

          // 2. Identify data and data_end extraction: data = (void *)(long)ctx->data;
          if (node.type === 'AssignmentExpression' && node.left.type === 'Identifier') {
            const varName = node.left.name;
            const rightStr = stringifyNode(node.right);
            if (rightStr.includes('->data_end')) {
              dataEndVar = varName;
            } else if (rightStr.includes('->data')) {
              packetPtrs.add(varName);
            } else if (packetPtrs.has(rightStr) || [...packetPtrs].some((p) => rightStr.startsWith(p))) {
              packetPtrs.add(varName);
            }
          }

          if (node.type === 'VariableDeclaration') {
            for (const decl of node.declarators || []) {
              if (decl.init) {
                const initStr = stringifyNode(decl.init);
                if (initStr.includes('->data_end')) {
                  dataEndVar = decl.name;
                } else if (initStr.includes('->data')) {
                  packetPtrs.add(decl.name);
                } else if (packetPtrs.has(initStr) || [...packetPtrs].some((p) => initStr.startsWith(p))) {
                  packetPtrs.add(decl.name);
                }

                // Map lookup: val = bpf_map_lookup_elem(&map, &key);
                if (initStr.includes('bpf_map_lookup_elem')) {
                  mapLookups.set(decl.name, { line: node.line, checked: false });
                }
              }
            }
          }

          // Map lookup assignment: val = bpf_map_lookup_elem(...)
          if (node.type === 'AssignmentExpression' && node.left.type === 'Identifier') {
            const rightStr = stringifyNode(node.right);
            if (rightStr.includes('bpf_map_lookup_elem')) {
              mapLookups.set(node.left.name, { line: node.line, checked: false });
            }
          }

          // 3. Identify Bounds Checks: if (data + sizeof(...) > data_end)
          if (node.type === 'IfStatement') {
            const condStr = stringifyNode(node.test);
            if (
              (dataEndVar && condStr.includes(dataEndVar)) ||
              condStr.includes('data_end') ||
              condStr.includes('>') ||
              condStr.includes('>=')
            ) {
              checkedBoundsLines.add(node.line);
            }

            // Check if map lookup was null-checked: if (!val) or if (val == NULL)
            for (const [varName, info] of mapLookups.entries()) {
              if (
                condStr.includes(`!${varName}`) ||
                condStr.includes(`${varName} == NULL`) ||
                condStr.includes(`${varName} == 0`) ||
                condStr.includes(`${varName} != NULL`) ||
                condStr.includes(varName)
              ) {
                info.checked = true;
              }
            }
          }
        },
      });

      // 4. Audit eBPF 512-byte stack limit
      if (totalStackBytes > 512) {
        findings.push({
          ruleId: 'C-SEC-017',
          ruleName: 'eBPF Verifier Bounds & Packet Access Omission',
          severity: 'HIGH',
          cwe: 'CWE-119',
          line: fnNode.line || 1,
          column: 1,
          message: `eBPF stack allocation of ${totalStackBytes} bytes exceeds the 512-byte Linux kernel BPF verifier limit. Program will be rejected at load time.`,
          snippet: context.getLineText ? context.getLineText(fnNode.line) : `stack allocation: ${totalStackBytes} bytes`,
          recommendation: `Reduce stack usage below 512 bytes or store large state buffers in a BPF per-CPU array or map.`,
        });
      }

      // Second pass: detect unchecked dereference of packet pointers and map lookups
      walk(fnNode.body, {
        enter(node) {
          if (node !== fnNode.body && (node.type === 'FunctionDeclaration' || node.type === 'FunctionPrototype')) {
            return;
          }

          // Detect packet pointer dereference: eth->h_proto or *data
          if (node.type === 'MemberExpression') {
            let base = node.object;
            while (base && base.type === 'MemberExpression') {
              base = base.object;
            }
            if (base && base.type === 'Identifier' && packetPtrs.has(base.name)) {
              // Check if any bounds check occurred before this line
              const hasPriorCheck = [...checkedBoundsLines].some((l) => l < node.line);
              if (!hasPriorCheck) {
                findings.push({
                  ruleId: 'C-SEC-017',
                  ruleName: 'eBPF Verifier Bounds & Packet Access Omission',
                  severity: 'HIGH',
                  cwe: 'CWE-125',
                  line: node.line || fnNode.line,
                  column: node.column || 1,
                  message: `Direct packet access '${base.name}->${node.property?.name || '...'}' without prior verifier bounds check against data_end. Rejected by eBPF verifier (out-of-bounds packet access).`,
                  snippet: context.getLineText ? context.getLineText(node.line) : `${base.name}->${node.property?.name};`,
                  recommendation: `Validate that '${base.name} + 1 <= data_end' (or data + sizeof(...) <= data_end) before accessing packet header fields.`,
                });
                packetPtrs.delete(base.name); // Report once per pointer
              }
            }

            // Detect unchecked map lookup dereference: val->count
            if (base && base.type === 'Identifier' && mapLookups.has(base.name)) {
              const info = mapLookups.get(base.name);
              if (!info.checked && node.line > info.line) {
                findings.push({
                  ruleId: 'C-SEC-017',
                  ruleName: 'eBPF Verifier Bounds & Packet Access Omission',
                  severity: 'HIGH',
                  cwe: 'CWE-476',
                  line: node.line || fnNode.line,
                  column: node.column || 1,
                  message: `Dereference of eBPF map lookup result '${base.name}' without NULL verification. Verifier error: R0 invalid mem access 'map_value_or_null'.`,
                  snippet: context.getLineText ? context.getLineText(node.line) : `${base.name}->...;`,
                  recommendation: `Verify 'if (!${base.name}) return ...;' immediately after calling bpf_map_lookup_elem().`,
                });
                mapLookups.delete(base.name);
              }
            }
          }
        },
      });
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

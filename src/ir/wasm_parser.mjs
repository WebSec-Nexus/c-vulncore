// Enterprise WebAssembly (.wasm & .wat) Binary Parser & Memory Safety Auditor
// Pure Node.js ESM architecture - zero external runtime dependencies

import { calculateCvss31 } from '../cvss/cvss_calculator.mjs';

const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);
const PAGE_SIZE = 65536; // WebAssembly standard memory page: 64 KB

export function isWasmBinary(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) return false;
  return buf[0] === 0x00 && buf[1] === 0x61 && buf[2] === 0x73 && buf[3] === 0x6d;
}

export class WasmParser {
  constructor(options = {}) {
    this.options = options;
  }

  parse(input, filePath = 'anonymous.wasm') {
    if (Buffer.isBuffer(input) && isWasmBinary(input)) {
      return this._parseBinary(input, filePath);
    }

    const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input);
    if (text.trim().startsWith('(module') || text.includes('(func') || text.includes('(memory')) {
      return this._parseWat(text, filePath);
    }

    // Default to binary if buffer provided even if magic check failed
    if (Buffer.isBuffer(input)) {
      return this._parseBinary(input, filePath);
    }

    return this._parseWat(text, filePath);
  }

  _parseBinary(buf, filePath) {
    let offset = 0;

    const readByte = () => buf[offset++];
    const readU32Leb = () => {
      let result = 0;
      let shift = 0;
      while (offset < buf.length) {
        const byte = buf[offset++];
        result |= (byte & 0x7f) << shift;
        if ((byte & 0x80) === 0) break;
        shift += 7;
      }
      return result >>> 0;
    };
    const readI32Leb = () => {
      let result = 0;
      let shift = 0;
      let byte = 0;
      while (offset < buf.length) {
        byte = buf[offset++];
        result |= (byte & 0x7f) << shift;
        shift += 7;
        if ((byte & 0x80) === 0) break;
      }
      if (shift < 32 && (byte & 0x40) !== 0) {
        result |= (~0 << shift);
      }
      return result;
    };
    const readString = (len) => {
      const str = buf.toString('utf8', offset, offset + len);
      offset += len;
      return str;
    };

    // Header validation
    const magic = buf.slice(0, 4);
    const version = buf.readUInt32LE(4);
    offset = 8;

    const module = {
      format: 'wasm-binary',
      filePath,
      version,
      types: [],
      imports: [],
      functions: [],
      tables: [],
      memories: [],
      globals: [],
      exports: [],
      dataSegments: [],
      codeBodies: [],
      customSections: new Map(),
    };

    while (offset < buf.length) {
      const sectionId = readByte();
      const sectionSize = readU32Leb();
      const nextSectionOffset = offset + sectionSize;

      switch (sectionId) {
        case 0: { // Custom section
          const nameLen = readU32Leb();
          const customName = readString(nameLen);
          const customData = buf.slice(offset, nextSectionOffset);
          module.customSections.set(customName, customData);
          break;
        }
        case 1: { // Type section
          const count = readU32Leb();
          for (let i = 0; i < count; i++) {
            const form = readByte(); // 0x60 = func
            const paramCount = readU32Leb();
            const params = [];
            for (let p = 0; p < paramCount; p++) params.push(readByte());
            const returnCount = readU32Leb();
            const returns = [];
            for (let r = 0; r < returnCount; r++) returns.push(readByte());
            module.types.push({ form, params, returns });
          }
          break;
        }
        case 2: { // Import section
          const count = readU32Leb();
          for (let i = 0; i < count; i++) {
            const modLen = readU32Leb();
            const modName = readString(modLen);
            const fieldLen = readU32Leb();
            const fieldName = readString(fieldLen);
            const kind = readByte(); // 0=func, 1=table, 2=mem, 3=global
            let desc = null;
            if (kind === 0) {
              desc = { typeIdx: readU32Leb() };
            } else if (kind === 1) {
              const elemType = readByte();
              const flags = readByte();
              const initial = readU32Leb();
              const maximum = flags & 1 ? readU32Leb() : null;
              desc = { elemType, initial, maximum };
            } else if (kind === 2) {
              const flags = readByte();
              const initial = readU32Leb();
              const maximum = flags & 1 ? readU32Leb() : null;
              desc = { initial, maximum };
            } else if (kind === 3) {
              const valType = readByte();
              const mut = readByte();
              desc = { valType, mut };
            }
            module.imports.push({ module: modName, field: fieldName, kind, desc });
          }
          break;
        }
        case 3: { // Function section
          const count = readU32Leb();
          for (let i = 0; i < count; i++) {
            module.functions.push({ typeIdx: readU32Leb() });
          }
          break;
        }
        case 4: { // Table section
          const count = readU32Leb();
          for (let i = 0; i < count; i++) {
            const elemType = readByte();
            const flags = readByte();
            const initial = readU32Leb();
            const maximum = flags & 1 ? readU32Leb() : null;
            module.tables.push({ elemType, initial, maximum });
          }
          break;
        }
        case 5: { // Memory section
          const count = readU32Leb();
          for (let i = 0; i < count; i++) {
            const flags = readByte();
            const initial = readU32Leb();
            const maximum = flags & 1 ? readU32Leb() : null;
            module.memories.push({ initial, maximum });
          }
          break;
        }
        case 7: { // Export section
          const count = readU32Leb();
          for (let i = 0; i < count; i++) {
            const nameLen = readU32Leb();
            const exportName = readString(nameLen);
            const kind = readByte();
            const index = readU32Leb();
            module.exports.push({ name: exportName, kind, index });
          }
          break;
        }
        case 10: { // Code section
          const count = readU32Leb();
          for (let i = 0; i < count; i++) {
            const bodySize = readU32Leb();
            const endBodyOffset = offset + bodySize;
            const localCount = readU32Leb();
            const locals = [];
            for (let l = 0; l < localCount; l++) {
              const countLoc = readU32Leb();
              const typeLoc = readByte();
              locals.push({ count: countLoc, type: typeLoc });
            }

            // Disassemble instructions until 0x0B (end)
            const instructions = [];
            while (offset < endBodyOffset) {
              const opcode = readByte();
              if (opcode === 0x0b) {
                instructions.push({ opcode: 0x0b, name: 'end' });
                break;
              }

              if (opcode === 0x10) { // call
                const calleeIdx = readU32Leb();
                instructions.push({ opcode, name: 'call', index: calleeIdx });
              } else if (opcode === 0x11) { // call_indirect
                const typeIdx = readU32Leb();
                const tableIdx = readByte();
                instructions.push({ opcode, name: 'call_indirect', typeIdx, tableIdx });
              } else if (opcode >= 0x28 && opcode <= 0x3b) { // load / store
                const align = readU32Leb();
                const memOffset = readU32Leb();
                const isStore = opcode >= 0x36;
                instructions.push({ opcode, name: isStore ? 'store' : 'load', align, offset: memOffset });
              } else if (opcode === 0x3f) { // memory.size
                readByte();
                instructions.push({ opcode, name: 'memory.size' });
              } else if (opcode === 0x40) { // memory.grow
                readByte();
                instructions.push({ opcode, name: 'memory.grow' });
              } else if (opcode === 0x41) { // i32.const
                const val = readI32Leb();
                instructions.push({ opcode, name: 'i32.const', value: val });
              } else if (opcode === 0x42) { // i64.const
                const val = readI32Leb();
                instructions.push({ opcode, name: 'i64.const', value: val });
              } else if (opcode === 0x20 || opcode === 0x21 || opcode === 0x22) { // local.get / set / tee
                const localIdx = readU32Leb();
                instructions.push({ opcode, name: 'local', index: localIdx });
              } else if (opcode === 0x04) { // if
                const blockType = readByte();
                instructions.push({ opcode, name: 'if', blockType });
              } else {
                instructions.push({ opcode, name: 'op_' + opcode.toString(16) });
              }
            }

            offset = endBodyOffset;
            module.codeBodies.push({ locals, instructions });
          }
          break;
        }
        case 11: { // Data section
          const count = readU32Leb();
          for (let i = 0; i < count; i++) {
            const memoryIndex = 0;
            // Expression ending with 0x0B
            let constOffset = 0;
            const op = readByte();
            if (op === 0x41) { // i32.const
              constOffset = readI32Leb();
            }
            readByte(); // 0x0B end
            const dataLen = readU32Leb();
            const dataBytes = buf.slice(offset, offset + dataLen);
            offset += dataLen;
            module.dataSegments.push({
              memoryIndex,
              offset: constOffset,
              bytes: dataBytes,
              text: dataBytes.toString('utf8'),
            });
          }
          break;
        }
        default:
          // Skip section
          offset = nextSectionOffset;
          break;
      }

      offset = nextSectionOffset;
    }

    return module;
  }

  _parseWat(text, filePath) {
    const lines = text.split(/\r?\n/);
    const module = {
      format: 'wasm-wat',
      filePath,
      memories: [],
      imports: [],
      exports: [],
      functions: [],
      dataSegments: [],
      lines,
    };

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      const lineNum = i + 1;

      // (memory 1) or (memory 1 10)
      const memMatch = line.match(/\(memory\s+(\d+)(?:\s+(\d+))?\)/);
      if (memMatch) {
        module.memories.push({
          initial: parseInt(memMatch[1], 10),
          maximum: memMatch[2] ? parseInt(memMatch[2], 10) : null,
          line: lineNum,
        });
      }

      // (import "env" "system" (func ...))
      const importMatch = line.match(/\(import\s+"([^"]+)"\s+"([^"]+)"\s+\((func|memory|table|global)/);
      if (importMatch) {
        module.imports.push({
          module: importMatch[1],
          field: importMatch[2],
          kind: importMatch[3],
          line: lineNum,
        });
      }

      // (export "main" (func $main))
      const exportMatch = line.match(/\(export\s+"([^"]+)"\s+\((func|memory|table|global)\s+([^\s)]+)\)/);
      if (exportMatch) {
        module.exports.push({
          name: exportMatch[1],
          kind: exportMatch[2],
          symbol: exportMatch[3],
          line: lineNum,
        });
      }

      // (func $name ...)
      const funcMatch = line.match(/\(func\s+(\$[a-zA-Z0-9_.]+)?/);
      if (funcMatch) {
        module.functions.push({
          name: funcMatch[1] ? funcMatch[1].slice(1) : `func_${module.functions.length}`,
          line: lineNum,
        });
      }

      // (data (i32.const 0) "...")
      const dataMatch = line.match(/\(data\s+(?:\(i32\.const\s+(\d+)\)\s+)?"([^"]*)"\)/);
      if (dataMatch) {
        module.dataSegments.push({
          offset: dataMatch[1] ? parseInt(dataMatch[1], 10) : 0,
          text: dataMatch[2],
          line: lineNum,
        });
      }
    }

    return module;
  }
}

/**
 * Audit WebAssembly module for security vulnerabilities & memory flow safety.
 */
export function auditWasm(wasmModule, options = {}) {
  const findings = [];
  const filePath = wasmModule.filePath || 'anonymous.wasm';

  // Rule WASM-SEC-001: Unbounded Linear Memory Growth (no maximum page limit)
  for (let i = 0; i < wasmModule.memories.length; i++) {
    const mem = wasmModule.memories[i];
    if (mem.maximum === null || mem.maximum === undefined) {
      findings.push({
        ruleId: 'WASM-SEC-001',
        title: 'WebAssembly Unbounded Linear Memory Growth',
        file: filePath,
        line: mem.line || 1,
        cwe: 'CWE-400',
        owasp: 'A05:2026-Injection',
        severity: 'HIGH',
        cvss: calculateCvss31({
          attackVector: 'NETWORK',
          attackComplexity: 'LOW',
          privilegesRequired: 'NONE',
          userInteraction: 'NONE',
          scope: 'UNCHANGED',
          confidentiality: 'NONE',
          integrity: 'NONE',
          availability: 'HIGH',
        }),
        message: `WebAssembly linear memory #0 declares initial size of ${mem.initial} page(s) (${mem.initial * 64} KB) without a maximum page limit. An attacker can trigger unbounded memory.grow calls leading to host resource exhaustion.`,
        target: 'WASM',
      });
    }
  }

  // Rule WASM-SEC-003: Dangerous Native C Runtime Host Imports
  const DANGEROUS_IMPORTS = {
    system: { cwe: 'CWE-78', severity: 'HIGH', title: 'Dangerous Host Command Injection Import (system)' },
    popen: { cwe: 'CWE-78', severity: 'HIGH', title: 'Dangerous Host Process Pipe Import (popen)' },
    strcpy: { cwe: 'CWE-120', severity: 'HIGH', title: 'Unbounded Memory Copy Host Import (strcpy)' },
    sprintf: { cwe: 'CWE-120', severity: 'HIGH', title: 'Unbounded Buffer Formatting Host Import (sprintf)' },
    gets: { cwe: 'CWE-120', severity: 'CRITICAL', title: 'Inherently Insecure Buffer Read Host Import (gets)' },
  };

  for (const imp of wasmModule.imports) {
    const field = imp.field.toLowerCase();
    if (DANGEROUS_IMPORTS[field]) {
      const info = DANGEROUS_IMPORTS[field];
      findings.push({
        ruleId: 'WASM-SEC-003',
        title: `WebAssembly ${info.title}`,
        file: filePath,
        line: imp.line || 1,
        cwe: info.cwe,
        owasp: 'A08:2026-Software-Integrity-Failures',
        severity: info.severity,
        cvss: calculateCvss31({
          attackVector: 'NETWORK',
          attackComplexity: 'LOW',
          privilegesRequired: 'NONE',
          userInteraction: 'NONE',
          scope: 'CHANGED',
          confidentiality: 'HIGH',
          integrity: 'HIGH',
          availability: 'HIGH',
        }),
        message: `Wasm module imports dangerous host function '${imp.module}.${imp.field}'. In WebAssembly sandbox environments, host calls bypass Wasm linear memory isolation and can execute arbitrary host commands or cause unconstrained memory corruption.`,
        target: 'WASM',
      });
    }
  }

  // Rule WASM-SEC-002: Out-of-Bounds Linear Memory Constant Access
  // Check code bodies for load/store instructions whose static immediate offset exceeds initial linear memory
  const initialPages = wasmModule.memories.length > 0 ? wasmModule.memories[0].initial : 1;
  const initialMemoryBytes = initialPages * PAGE_SIZE;

  for (let bIdx = 0; bIdx < (wasmModule.codeBodies || []).length; bIdx++) {
    const body = wasmModule.codeBodies[bIdx];
    for (const instr of body.instructions) {
      if ((instr.name === 'load' || instr.name === 'store') && instr.offset) {
        if (instr.offset >= initialMemoryBytes) {
          findings.push({
            ruleId: 'WASM-SEC-002',
            title: `WebAssembly Out-of-Bounds Linear Memory Access (${instr.name.toUpperCase()})`,
            file: filePath,
            line: 1,
            function: `func_${bIdx}`,
            cwe: 'CWE-125',
            owasp: 'A08:2026-Software-Integrity-Failures',
            severity: 'HIGH',
            cvss: calculateCvss31({
              attackVector: 'LOCAL',
              attackComplexity: 'LOW',
              privilegesRequired: 'NONE',
              userInteraction: 'NONE',
              scope: 'UNCHANGED',
              confidentiality: 'HIGH',
              integrity: 'HIGH',
              availability: 'HIGH',
            }),
            message: `Wasm instruction '${instr.name}' specifies static immediate offset 0x${instr.offset.toString(16)} (${instr.offset} bytes) which exceeds initial linear memory boundary (${initialMemoryBytes} bytes). Access will trap or corrupt linear memory.`,
            target: 'WASM',
          });
        }
      }
    }
  }

  // Rule WASM-SEC-004: Hardcoded Secrets in Data Segments
  const SECRET_PATTERNS = [
    /-----BEGIN\s+(?:[A-Z0-9_-]+\s+)*KEY-----/,
    /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}/,
    /AKIA[0-9A-Z]{16}/,
  ];

  for (const seg of wasmModule.dataSegments || []) {
    const text = seg.text || '';
    for (const pat of SECRET_PATTERNS) {
      if (pat.test(text)) {
        findings.push({
          ruleId: 'WASM-SEC-004',
          title: 'WebAssembly Hardcoded Secret in Data Segment',
          file: filePath,
          line: seg.line || 1,
          cwe: 'CWE-798',
          owasp: 'A07:2026-Identification-Failures',
          severity: 'HIGH',
          cvss: calculateCvss31({
            attackVector: 'NETWORK',
            attackComplexity: 'LOW',
            privilegesRequired: 'NONE',
            userInteraction: 'NONE',
            scope: 'UNCHANGED',
            confidentiality: 'HIGH',
            integrity: 'NONE',
            availability: 'NONE',
          }),
          message: 'WebAssembly active data segment contains hardcoded cryptographic credentials or API secrets readable by binary analysis.',
          target: 'WASM',
        });
        break;
      }
    }
  }

  return findings;
}

export function parseWasm(input, filePath) {
  const parser = new WasmParser();
  return parser.parse(input, filePath);
}

// Enterprise In-Memory Coverage-Guided Corpus Synthesizer
// Zero external runtime dependencies - pure Node.js ESM

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Standard integer boundaries for testing signed/unsigned overflow and edge conditions.
 */
export const INTEGER_BOUNDARIES = Object.freeze({
  ZERO: 0,
  MINUS_ONE: -1,
  ONE: 1,
  INT8_MIN: -128,
  INT8_MAX: 127,
  UINT8_MAX: 255,
  INT16_MIN: -32768,
  INT16_MAX: 32767,
  UINT16_MAX: 65535,
  INT32_MIN: -2147483648,
  INT32_MAX: 2147483647,
  UINT32_MAX: 4294967295,
  INT64_MIN: -9223372036854775808n,
  INT64_MAX: 9223372036854775807n,
  UINT64_MAX: 18446744073709551615n,
});

/**
 * Numeric array representation of standard boundary integers.
 */
export const BOUNDARY_INTEGERS = Object.freeze([
  0,
  1,
  -1,
  127,
  -128,
  255,
  256,
  32767,
  -32768,
  65535,
  65536,
  2147483647,
  -2147483648,
  4294967295,
]);

/**
 * Format string payload dictionary for detecting format string injections.
 */
export const FORMAT_SPECIFIERS = Object.freeze([
  '%s%s%s%s%s%s%s%s',
  '%s%s%s%n',
  '%x%x%x%x%x%x%x%x',
  '%x%x',
  '%n%n%n%n',
  '%99999999s',
  '%p%p%p%p',
  '%d%d%d%d',
  '%.2048d',
  '%08x%08x%08x%08x',
  '%.1024s',
  '%1024d',
]);

export const FORMAT_STRING_PAYLOADS = FORMAT_SPECIFIERS;

/**
 * Path and control delimiter payloads.
 */
export const STRING_DELIMITERS = Object.freeze([
  '../',
  '..\\',
  '../../../../etc/passwd',
  '..\\..\\..\\windows\\system32',
  '/dev/null',
  '\r\n\r\n',
  '\r\n',
  '\n',
  '\r',
  '\t',
  '\x00',
  '\0',
  '//',
  '/*',
  '*/',
  '%00',
  '\xff\xfe',
  '\xFF',
  '\x7F',
  ';',
  '&',
  '|',
  '`',
  '\'',
  '"',
]);

export const DELIMITER_PAYLOADS = STRING_DELIMITERS;

/**
 * Boundary byte sequences useful for buffer overflow and memory fuzzing.
 */
export const BOUNDARY_BYTE_SEQUENCES = Object.freeze([
  Buffer.from([0x00, 0x00, 0x00, 0x00]),
  Buffer.from([0xff, 0xff, 0xff, 0xff]),
  Buffer.from([0x7f, 0xff, 0xff, 0xff]),
  Buffer.from([0x80, 0x00, 0x00, 0x00]),
  Buffer.from([0x41, 0x41, 0x41, 0x41]),
  Buffer.from([0xde, 0xad, 0xbe, 0xef]),
  Buffer.from([0xca, 0xfe, 0xba, 0xbe]),
  Buffer.from('\r\n\r\n', 'utf8'),
]);

/**
 * Generates repetitive test string of exact character count.
 */
export function generateStringOfLength(len, char = 'A') {
  if (len <= 0) return '';
  return char.repeat(len);
}

/**
 * Flips bit at bitOffset in buffer or string.
 */
export function bitFlip(input, bitOffset = null) {
  const isStr = typeof input === 'string';
  const isNum = typeof input === 'number';

  if (isNum) {
    const bit = bitOffset != null ? bitOffset % 32 : Math.floor(Math.random() * 32);
    return input ^ (1 << bit);
  }

  const buf = Buffer.isBuffer(input) ? Buffer.from(input) : Buffer.from(String(input), 'utf8');
  if (buf.length === 0) {
    const fresh = Buffer.from([0x01]);
    return isStr ? fresh.toString('utf8') : fresh;
  }

  const totalBits = buf.length * 8;
  const bit = bitOffset != null ? Math.abs(bitOffset) % totalBits : Math.floor(Math.random() * totalBits);
  const byteIdx = Math.floor(bit / 8);
  const bitIdx = bit % 8;

  buf[byteIdx] ^= (1 << bitIdx);

  return isStr ? buf.toString('latin1') : buf;
}

/**
 * Inverts byte at byteOffset in buffer or string.
 */
export function byteFlip(input, byteOffset = null) {
  const isStr = typeof input === 'string';
  const isNum = typeof input === 'number';

  if (isNum) {
    return input ^ 0xff;
  }

  const buf = Buffer.isBuffer(input) ? Buffer.from(input) : Buffer.from(String(input), 'utf8');
  if (buf.length === 0) {
    const fresh = Buffer.from([0xff]);
    return isStr ? fresh.toString('utf8') : fresh;
  }

  const idx = byteOffset != null ? Math.abs(byteOffset) % buf.length : Math.floor(Math.random() * buf.length);
  buf[idx] = (~buf[idx]) & 0xff;

  return isStr ? buf.toString('latin1') : buf;
}

/**
 * Performs arithmetic addition/subtraction on byte or multi-byte integer.
 */
export function arithmeticMutate(input, byteOffset = null, delta = 1, endianness = 'le', width = 1) {
  const isStr = typeof input === 'string';
  const isNum = typeof input === 'number';

  if (isNum) {
    return input + delta;
  }

  const buf = Buffer.isBuffer(input) ? Buffer.from(input) : Buffer.from(String(input), 'utf8');
  if (buf.length === 0) {
    const fresh = Buffer.alloc(width);
    fresh.writeInt8((delta) & 0xff, 0);
    return isStr ? fresh.toString('latin1') : fresh;
  }

  const maxOffset = Math.max(0, buf.length - width);
  const idx = byteOffset != null ? Math.min(maxOffset, Math.abs(byteOffset) % buf.length) : Math.floor(Math.random() * (maxOffset + 1));

  try {
    if (width === 1) {
      const cur = buf.readUInt8(idx);
      buf.writeUInt8((cur + delta) & 0xff, idx);
    } else if (width === 2) {
      if (idx + 2 <= buf.length) {
        const cur = endianness === 'be' ? buf.readUInt16BE(idx) : buf.readUInt16LE(idx);
        const next = (cur + delta) & 0xffff;
        if (endianness === 'be') buf.writeUInt16BE(next, idx);
        else buf.writeUInt16LE(next, idx);
      }
    } else if (width === 4) {
      if (idx + 4 <= buf.length) {
        const cur = endianness === 'be' ? buf.readInt32BE(idx) : buf.readInt32LE(idx);
        const next = (cur + delta) | 0;
        if (endianness === 'be') buf.writeInt32BE(next, idx);
        else buf.writeInt32LE(next, idx);
      }
    }
  } catch {
    buf[idx] = (buf[idx] + delta) & 0xff;
  }

  return isStr ? buf.toString('latin1') : buf;
}

/**
 * Inserts token into buffer or string at offset.
 */
export function insertToken(input, offset = null, token = '') {
  const isStr = typeof input === 'string';
  const isBuf = Buffer.isBuffer(input);

  const tokenBuf = Buffer.isBuffer(token) ? token : Buffer.from(String(token), 'utf8');
  const srcBuf = isBuf ? input : Buffer.from(String(input), 'utf8');

  const pos = offset != null ? Math.min(srcBuf.length, Math.max(0, offset)) : Math.floor(Math.random() * (srcBuf.length + 1));

  const result = Buffer.alloc(srcBuf.length + tokenBuf.length);
  srcBuf.copy(result, 0, 0, pos);
  tokenBuf.copy(result, pos, 0, tokenBuf.length);
  srcBuf.copy(result, pos + tokenBuf.length, pos, srcBuf.length);

  return isStr ? result.toString('latin1') : result;
}

/**
 * General mutation engine applying standard fuzzing mutation strategies.
 */
export function mutateInput(input, options = {}) {
  const strategy = typeof options === 'string' ? options : (options.strategy || 'RANDOM');
  const dict = options.dictionary || STRING_DELIMITERS;

  if (typeof input === 'number') {
    switch (strategy.toUpperCase()) {
      case 'BIT_FLIP':
        return bitFlip(input, options.bitOffset);
      case 'ARITHMETIC_ADD':
        return input + (options.delta || 1);
      case 'ARITHMETIC_SUB':
        return input - (options.delta || 1);
      case 'BOUNDARY':
        return BOUNDARY_INTEGERS[Math.floor(Math.random() * BOUNDARY_INTEGERS.length)];
      default:
        return input === 0 ? 1 : (input > 0 ? -input : input * 2);
    }
  }

  const isStr = typeof input === 'string';
  const str = String(input);
  if (str.length === 0) return isStr ? 'A' : Buffer.from('A');

  const strat = strategy.toUpperCase();

  switch (strat) {
    case 'BIT_FLIP':
      return bitFlip(input, options.bitOffset);

    case 'BYTE_FLIP':
    case 'BYTE_OVERWRITE':
      return byteFlip(input, options.byteOffset);

    case 'ARITHMETIC':
    case 'ARITHMETIC_ADD':
      return arithmeticMutate(input, options.byteOffset, options.delta || 1, options.endianness || 'le', options.width || 1);

    case 'ARITHMETIC_SUB':
      return arithmeticMutate(input, options.byteOffset, -(options.delta || 1), options.endianness || 'le', options.width || 1);

    case 'INSERT_NULL':
      return insertToken(input, options.offset, '\0');

    case 'INSERT_DELIMITER':
    case 'TOKEN_INSERT': {
      const tok = dict[Math.floor(Math.random() * dict.length)] || '../';
      return insertToken(input, options.offset, tok);
    }

    case 'FORMAT_STRING': {
      const fmt = FORMAT_SPECIFIERS[Math.floor(Math.random() * FORMAT_SPECIFIERS.length)];
      return insertToken(input, options.offset, fmt);
    }

    case 'DOUBLE_LENGTH':
    case 'REPEAT':
      return isStr ? str + str : Buffer.concat([input, input]);

    case 'TRUNCATE': {
      const half = Math.max(1, Math.floor(str.length / 2));
      return isStr ? str.slice(0, half) : input.subarray(0, half);
    }

    case 'RANDOM':
    default: {
      const strats = [
        'BIT_FLIP',
        'BYTE_FLIP',
        'ARITHMETIC_ADD',
        'ARITHMETIC_SUB',
        'INSERT_NULL',
        'INSERT_DELIMITER',
        'FORMAT_STRING',
      ];
      const chosen = strats[Math.floor(Math.random() * strats.length)];
      return mutateInput(input, { ...options, strategy: chosen });
    }
  }
}

/**
 * Extracts branch predicates from AST (if conditions, switch cases, loops, comparisons).
 */
export function extractBranchPredicates(ast) {
  const predicates = [];
  if (!ast) return predicates;

  let currentFunc = 'global';
  let counter = 1;

  walk(ast, {
    enter(node) {
      if (node.type === 'FunctionDeclaration') {
        currentFunc = node.name || 'anonymous';
      }

      // 1. If statement branch
      if (node.type === 'IfStatement' && node.test) {
        const test = node.test;
        if (test.type === 'BinaryExpression') {
          let varName = null;
          let targetVal = null;
          let isStringCmp = false;
          let targetString = null;

          if (test.left?.type === 'Identifier') varName = test.left.name;
          else if (test.right?.type === 'Identifier') varName = test.right.name;

          // Check if left/right is strcmp or similar
          if (test.left?.type === 'CallExpression') {
            const callee = test.left.callee?.name;
            if (['strcmp', 'strncmp', 'memcmp'].includes(callee)) {
              isStringCmp = true;
              const arg1 = test.left.args?.[0];
              const arg2 = test.left.args?.[1];
              if (arg1?.type === 'Identifier') varName = arg1.name;
              else if (arg2?.type === 'Identifier') varName = arg2.name;

              if (arg1?.isString) targetString = arg1.value;
              else if (arg2?.isString) targetString = arg2.value;
            }
          }

          if (test.right?.type === 'Literal') {
            if (test.right.isString) targetString = test.right.value;
            else targetVal = parseInt(test.right.value || test.right.raw, 10);
          } else if (test.left?.type === 'Literal') {
            if (test.left.isString) targetString = test.left.value;
            else targetVal = parseInt(test.left.value || test.left.raw, 10);
          }

          const op = test.operator;
          const isNum = typeof targetVal === 'number' && !isNaN(targetVal);

          let trueVals = [];
          let falseVals = [];

          if (isStringCmp && targetString) {
            trueVals = [targetString];
            falseVals = ['', targetString + 'X', targetString.slice(0, -1), 'admin', '\0'];
          } else if (isNum) {
            switch (op) {
              case '<':
                trueVals = [targetVal - 1, targetVal - 10, -1];
                falseVals = [targetVal, targetVal + 1, targetVal + 10];
                break;
              case '<=':
                trueVals = [targetVal, targetVal - 1, -1];
                falseVals = [targetVal + 1, targetVal + 10];
                break;
              case '>':
                trueVals = [targetVal + 1, targetVal + 10];
                falseVals = [targetVal, targetVal - 1, 0];
                break;
              case '>=':
                trueVals = [targetVal, targetVal + 1];
                falseVals = [targetVal - 1, 0, -1];
                break;
              case '==':
                trueVals = [targetVal];
                falseVals = [targetVal - 1, targetVal + 1, 0, -1];
                break;
              case '!=':
                trueVals = [targetVal + 1, targetVal - 1, 0];
                falseVals = [targetVal];
                break;
              default:
                trueVals = [targetVal];
                falseVals = [0];
            }
          } else if (varName) {
            trueVals = [1, 100, 'valid'];
            falseVals = [0, null, ''];
          }

          predicates.push({
            id: `pred_${currentFunc}_${counter++}`,
            function: currentFunc,
            type: isStringCmp ? 'string_cmp' : 'if',
            line: test.line || node.line || 1,
            variable: varName || 'unknown',
            operator: op,
            targetValue: isStringCmp ? targetString : (isNum ? targetVal : null),
            trueConstraint: `${varName || 'var'} ${op} ${targetString || targetVal}`,
            falseConstraint: `!(${varName || 'var'} ${op} ${targetString || targetVal})`,
            flipValues: { true: trueVals, false: falseVals },
            rawCondition: `${varName || 'x'} ${op} ${targetString ?? targetVal ?? 'y'}`,
          });
        } else if (test.type === 'Identifier') {
          predicates.push({
            id: `pred_${currentFunc}_${counter++}`,
            function: currentFunc,
            type: 'if',
            line: test.line || node.line || 1,
            variable: test.name,
            operator: '!=',
            targetValue: 0,
            trueConstraint: `${test.name} != 0`,
            falseConstraint: `${test.name} == 0`,
            flipValues: { true: [1, 10, -1], false: [0, null] },
            rawCondition: test.name,
          });
        }
      }

      // 2. Switch statement cases
      if (node.type === 'SwitchStatement' && node.discriminant) {
        const discVar = node.discriminant.name || 'switch_var';
        const cases = [];

        if (node.body?.body) {
          for (const item of node.body.body) {
            if (item.type === 'SwitchCase') {
              if (item.test?.type === 'Literal') {
                const val = parseInt(item.test.value || item.test.raw, 10);
                if (!isNaN(val)) {
                  cases.push({ value: val, line: item.line });
                }
              }
            }
          }
        }

        for (const c of cases) {
          predicates.push({
            id: `pred_${currentFunc}_${counter++}`,
            function: currentFunc,
            type: 'switch_case',
            line: c.line || node.line,
            variable: discVar,
            operator: '==',
            targetValue: c.value,
            trueConstraint: `${discVar} == ${c.value}`,
            falseConstraint: `${discVar} != ${c.value}`,
            flipValues: {
              true: [c.value],
              false: [c.value - 1, c.value + 1, 0, -1],
            },
            rawCondition: `case ${c.value}`,
          });
        }
      }

      // 3. Loop bounds (While, For, DoWhile)
      if ((node.type === 'WhileStatement' || node.type === 'ForStatement' || node.type === 'DoWhileStatement') && node.test) {
        const test = node.test;
        if (test.type === 'BinaryExpression') {
          let varName = test.left?.name || 'i';
          let boundVal = parseInt(test.right?.value || test.right?.raw, 10);
          if (!isNaN(boundVal)) {
            predicates.push({
              id: `pred_${currentFunc}_${counter++}`,
              function: currentFunc,
              type: node.type === 'ForStatement' ? 'for' : 'while',
              line: test.line || node.line,
              variable: varName,
              operator: test.operator,
              targetValue: boundVal,
              trueConstraint: `${varName} ${test.operator} ${boundVal}`,
              falseConstraint: `!(${varName} ${test.operator} ${boundVal})`,
              flipValues: {
                true: [0, 1, boundVal - 1],
                false: [boundVal, boundVal + 1, -1],
              },
              rawCondition: `${varName} ${test.operator} ${boundVal}`,
            });
          }
        }
      }
    },
    leave(node) {
      if (node.type === 'FunctionDeclaration') {
        currentFunc = 'global';
      }
    },
  });

  return predicates;
}

/**
 * Returns input value and constraint to flip a branch predicate.
 */
export function flipBranchConstraint(predicate, currentTarget = 'true') {
  if (!predicate || !predicate.flipValues) {
    return { target: 'false', value: 0, constraint: 'false' };
  }

  if (currentTarget === 'true') {
    return {
      target: 'false',
      value: predicate.flipValues.false?.[0] ?? 0,
      constraint: predicate.falseConstraint,
    };
  }

  return {
    target: 'true',
    value: predicate.flipValues.true?.[0] ?? 1,
    constraint: predicate.trueConstraint,
  };
}

/**
 * Generates catalog of boundary payloads.
 */
export function generateBoundaryPayloads(options = {}) {
  const customCapacities = options.capacities || [16, 32, 64, 128, 256, 1024];

  const offByOneStrings = [];
  for (const cap of customCapacities) {
    offByOneStrings.push(
      { capacity: cap, length: cap - 1, value: generateStringOfLength(cap - 1, 'A'), type: 'UNDERFLOW_MINUS_ONE' },
      { capacity: cap, length: cap, value: generateStringOfLength(cap, 'A'), type: 'EXACT_CAPACITY' },
      { capacity: cap, length: cap + 1, value: generateStringOfLength(cap + 1, 'A'), type: 'OFF_BY_ONE_OVERFLOW' },
      { capacity: cap, length: cap * 2, value: generateStringOfLength(cap * 2, 'A'), type: 'DOUBLE_CAPACITY_OVERFLOW' }
    );
  }

  return {
    integers: [...BOUNDARY_INTEGERS],
    integerBoundaries: { ...INTEGER_BOUNDARIES },
    formatStrings: [...FORMAT_SPECIFIERS],
    delimiters: [...STRING_DELIMITERS],
    byteSequences: [...BOUNDARY_BYTE_SEQUENCES],
    offByOneStrings,
  };
}

/**
 * Coverage-Guided Corpus Synthesizer.
 * Analyzes C/C++ AST functions and constructs boundary test vectors.
 */
export class CorpusSynthesizer {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Extracts function signatures, parameter types, branch guards, and buffer capacities.
   */
  extractFunctionProfile(funcNode) {
    const profile = {
      name: funcNode.name || 'anonymous',
      line: funcNode.line || 1,
      params: [],
      branches: [],
      buffers: [],
      calls: [],
    };

    if (Array.isArray(funcNode.params)) {
      for (const p of funcNode.params) {
        if (!p) continue;
        const typeStr = (p.type || '').toLowerCase();
        let kind = 'UNKNOWN';
        if (typeStr.includes('char*') || typeStr.includes('char *') || typeStr.includes('const char')) {
          kind = 'STRING';
        } else if (
          typeStr.includes('int') ||
          typeStr.includes('size_t') ||
          typeStr.includes('long') ||
          typeStr.includes('short') ||
          typeStr.includes('uint') ||
          typeStr.includes('int32') ||
          typeStr.includes('int64')
        ) {
          kind = 'INTEGER';
        } else if (p.isPointer || typeStr.includes('*')) {
          kind = 'POINTER';
        }
        profile.params.push({
          name: p.name || 'param',
          rawType: p.type || '',
          kind,
          isPointer: p.isPointer || false,
        });
      }
    }

    if (funcNode.body) {
      walk(funcNode.body, {
        enter(node) {
          // Track stack buffer declarations: char buf[32]
          if (node.type === 'VariableDeclaration') {
            const isChar = (node.dataType || '').toLowerCase().includes('char');
            if (Array.isArray(node.declarators)) {
              for (const decl of node.declarators) {
                if (decl.isArray && Array.isArray(decl.arrayDimensions) && decl.arrayDimensions.length > 0) {
                  const dim = decl.arrayDimensions[0];
                  let cap = null;
                  if (dim?.type === 'Literal') {
                    cap = parseInt(dim.value || dim.raw, 10);
                  }
                  if (cap && !isNaN(cap)) {
                    profile.buffers.push({
                      name: decl.name,
                      capacity: cap,
                      isChar,
                      line: node.line,
                    });
                  }
                }
              }
            }
          }

          // Fallback legacy AST patterns
          if (node.name && node.size) {
            const cap = parseInt(node.size, 10);
            if (!isNaN(cap)) {
              profile.buffers.push({ name: node.name, capacity: cap, line: node.line });
            }
          }

          // Track branch conditions
          if (node.type === 'IfStatement' && node.test) {
            const test = node.test;
            if (test.type === 'BinaryExpression') {
              let varName = null;
              let targetVal = null;
              if (test.left?.type === 'Identifier') varName = test.left.name;
              else if (test.right?.type === 'Identifier') varName = test.right.name;

              if (test.right?.type === 'Literal') {
                targetVal = parseInt(test.right.value || test.right.raw, 10);
              } else if (test.left?.type === 'Literal') {
                targetVal = parseInt(test.left.value || test.left.raw, 10);
              }

              profile.branches.push({
                line: test.line || node.line,
                operator: test.operator,
                variable: varName,
                value: !isNaN(targetVal) ? targetVal : null,
                isRelational: ['<', '<=', '>', '>=', '==', '!='].includes(test.operator),
              });
            }
          }

          // Track function calls (memcpy, strcpy, sprintf, etc.)
          if (node.type === 'CallExpression' && node.callee?.type === 'Identifier') {
            profile.calls.push({
              name: node.callee.name,
              argCount: Array.isArray(node.args) ? node.args.length : 0,
              line: node.line,
            });
          }
        },
      });
    }

    return profile;
  }

  /**
   * Synthesizes targeted test vectors for a single function profile.
   */
  synthesizeFunctionCorpus(funcNode) {
    const profile = this.extractFunctionProfile(funcNode);
    const corpus = [];
    let idCounter = 1;

    // Buffer capacities found in the function
    const capacities = profile.buffers.map((b) => b.capacity);
    if (capacities.length === 0) {
      capacities.push(16, 32, 64);
    }

    // Branch boundary values
    const branchBoundaries = [];
    for (const br of profile.branches) {
      if (typeof br.value === 'number') {
        branchBoundaries.push({
          variable: br.variable,
          value: br.value,
          operator: br.operator,
          line: br.line,
        });
      }
    }

    for (const param of profile.params) {
      if (param.kind === 'INTEGER') {
        // 1. Standard arithmetic boundary inputs
        for (const num of BOUNDARY_INTEGERS) {
          corpus.push({
            id: `seed_${profile.name}_${idCounter++}`,
            function: profile.name,
            paramName: param.name,
            paramKind: 'INTEGER',
            input: num,
            strategy: 'BOUNDARY_INTEGER',
            description: `Standard integer boundary ${num} for parameter '${param.name}'`,
          });
        }

        // 2. Specific branch condition boundary flips
        for (const bb of branchBoundaries) {
          const v = bb.value;
          const candidates = [v - 1, v, v + 1];
          for (const cand of candidates) {
            corpus.push({
              id: `seed_${profile.name}_${idCounter++}`,
              function: profile.name,
              paramName: param.name,
              paramKind: 'INTEGER',
              input: cand,
              strategy: 'BRANCH_BOUNDARY_FLIP',
              targetCondition: `${bb.variable || param.name} ${bb.operator} ${bb.value}`,
              targetLine: bb.line,
              description: `Target branch condition ${bb.operator} ${bb.value} flip value ${cand}`,
            });
          }
        }

        // 3. Buffer capacity boundary flips (e.g. len == capacity, len == capacity + 1)
        for (const cap of capacities) {
          const capCandidates = [cap - 1, cap, cap + 1, cap + 8];
          for (const cand of capCandidates) {
            corpus.push({
              id: `seed_${profile.name}_${idCounter++}`,
              function: profile.name,
              paramName: param.name,
              paramKind: 'INTEGER',
              input: cand,
              strategy: 'BUFFER_CAPACITY_FLIP',
              description: `Buffer capacity boundary test (${cand} vs buffer capacity ${cap})`,
            });
          }
        }
      } else if (param.kind === 'STRING') {
        // 1. Basic empty and single-char seeds
        corpus.push({
          id: `seed_${profile.name}_${idCounter++}`,
          function: profile.name,
          paramName: param.name,
          paramKind: 'STRING',
          input: '',
          length: 0,
          strategy: 'EMPTY_STRING',
          description: `Zero-length string test for '${param.name}'`,
        });

        // 2. Exact capacity, off-by-one, and overflow strings
        for (const cap of capacities) {
          const lengths = [
            Math.max(1, cap - 1),
            cap,
            cap + 1,
            cap + 2,
            cap * 2,
            Math.min(4096, cap * 4),
          ];

          for (const len of lengths) {
            const str = generateStringOfLength(len, 'A');
            const isOverflow = len > cap;
            const isOffByOne = len === cap || len === cap + 1;
            corpus.push({
              id: `seed_${profile.name}_${idCounter++}`,
              function: profile.name,
              paramName: param.name,
              paramKind: 'STRING',
              input: str,
              length: len,
              strategy: isOffByOne ? 'OFF_BY_ONE_OVERFLOW' : (isOverflow ? 'BUFFER_OVERFLOW' : 'EXACT_CAPACITY'),
              description: `Synthesized buffer length ${len} against capacity ${cap}`,
            });
          }
        }

        // 3. Format string injection seeds
        for (const fmt of FORMAT_SPECIFIERS) {
          corpus.push({
            id: `seed_${profile.name}_${idCounter++}`,
            function: profile.name,
            paramName: param.name,
            paramKind: 'STRING',
            input: fmt,
            length: fmt.length,
            strategy: 'FORMAT_STRING_INJECTION',
            description: `Format string injection payload '${fmt}'`,
          });
        }

        // 4. Delimiter and path traversal seeds
        for (const delim of STRING_DELIMITERS) {
          corpus.push({
            id: `seed_${profile.name}_${idCounter++}`,
            function: profile.name,
            paramName: param.name,
            paramKind: 'STRING',
            input: delim,
            length: delim.length,
            strategy: 'DELIMITER_INJECTION',
            description: `Delimiter / escape injection payload`,
          });
        }
      } else if (param.kind === 'POINTER') {
        // Null pointer and misaligned pointer test vectors
        corpus.push({
          id: `seed_${profile.name}_${idCounter++}`,
          function: profile.name,
          paramName: param.name,
          paramKind: 'POINTER',
          input: null,
          strategy: 'NULL_POINTER',
          description: `NULL pointer test vector for parameter '${param.name}'`,
        });
      }
    }

    return corpus;
  }

  /**
   * Synthesizes corpus across all functions in an AST.
   */
  synthesizeCorpus(ast, options = {}) {
    const allCorpus = [];
    if (!ast || !ast.body) return allCorpus;

    const predicates = extractBranchPredicates(ast);

    for (const node of ast.body) {
      if (node.type === 'FunctionDeclaration') {
        const funcCorpus = this.synthesizeFunctionCorpus(node);
        allCorpus.push(...funcCorpus);
      }
    }

    // Attach metadata properties to the returned array
    allCorpus.predicates = predicates;
    allCorpus.summary = {
      totalSeeds: allCorpus.length,
      predicatesCount: predicates.length,
      functionsCount: ast.body.filter((n) => n.type === 'FunctionDeclaration').length,
    };

    if (options.detailed) {
      return {
        seeds: allCorpus,
        predicates,
        summary: allCorpus.summary,
      };
    }

    return allCorpus;
  }
}

export function synthesizeCorpus(ast, options = {}) {
  const synthesizer = new CorpusSynthesizer(options);
  return synthesizer.synthesizeCorpus(ast, options);
}

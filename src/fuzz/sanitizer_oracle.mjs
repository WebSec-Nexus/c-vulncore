// AddressSanitizer (ASan) & UndefinedBehaviorSanitizer (UBSan) Defect Oracle
// Zero external runtime dependencies - pure Node.js ESM

import path from 'node:path';

/**
 * Known AddressSanitizer defect classes and shadow memory markers.
 */
export const ASAN_DEFECT_MAP = {
  'heap-buffer-overflow': {
    category: 'BUFFER_OVERFLOW',
    shadowByte: '0xfa',
    shadowDescription: 'heap left/right redzone',
    cvssScore: 9.8,
    severity: 'CRITICAL',
  },
  'stack-buffer-overflow': {
    category: 'BUFFER_OVERFLOW',
    shadowByte: '0xf2',
    shadowDescription: 'stack mid/right redzone',
    cvssScore: 9.8,
    severity: 'CRITICAL',
  },
  'global-buffer-overflow': {
    category: 'BUFFER_OVERFLOW',
    shadowByte: '0xf9',
    shadowDescription: 'global redzone',
    cvssScore: 8.8,
    severity: 'HIGH',
  },
  'heap-use-after-free': {
    category: 'USE_AFTER_FREE',
    shadowByte: '0xfd',
    shadowDescription: 'freed heap region',
    cvssScore: 8.5,
    severity: 'CRITICAL',
  },
  'double-free': {
    category: 'DOUBLE_FREE',
    shadowByte: '0xfd',
    shadowDescription: 'double free or invalid free',
    cvssScore: 8.5,
    severity: 'CRITICAL',
  },
  'stack-use-after-return': {
    category: 'LIFETIME_ESCAPE',
    shadowByte: '0xf5',
    shadowDescription: 'stack frame already popped',
    cvssScore: 8.0,
    severity: 'HIGH',
  },
  'stack-use-after-scope': {
    category: 'LIFETIME_ESCAPE',
    shadowByte: '0xf8',
    shadowDescription: 'out of lexical scope variable',
    cvssScore: 7.5,
    severity: 'HIGH',
  },
  'null-pointer-dereference': {
    category: 'NULL_DEREFERENCE',
    shadowByte: '0x00',
    shadowDescription: 'null address trap (0x0)',
    cvssScore: 6.5,
    severity: 'MEDIUM',
  },
};

/**
 * Known UndefinedBehaviorSanitizer defect classes.
 */
export const UBSAN_DEFECT_MAP = {
  'signed-integer-overflow': {
    category: 'INTEGER_OVERFLOW',
    cvssScore: 7.8,
    severity: 'HIGH',
    ruleBinding: 'C-SEC-005',
  },
  'pointer-overflow': {
    category: 'INTEGER_OVERFLOW',
    cvssScore: 7.5,
    severity: 'HIGH',
    ruleBinding: 'C-SEC-005',
  },
  'shift-out-of-bounds': {
    category: 'UNDEFINED_BEHAVIOR',
    cvssScore: 6.5,
    severity: 'MEDIUM',
    ruleBinding: 'C-SEC-005',
  },
  'null-pointer-dereference': {
    category: 'NULL_DEREFERENCE',
    cvssScore: 6.5,
    severity: 'MEDIUM',
    ruleBinding: 'C-SEC-010',
  },
  'misaligned-pointer-use': {
    category: 'MEMORY_MISALIGNMENT',
    cvssScore: 5.5,
    severity: 'MEDIUM',
    ruleBinding: 'C-SEC-010',
  },
  'unreachable-code-reached': {
    category: 'CONTROL_FLOW',
    cvssScore: 6.0,
    severity: 'MEDIUM',
    ruleBinding: 'C-SEC-020',
  },
};

/**
 * Parses raw terminal or file output from AddressSanitizer and UndefinedBehaviorSanitizer runs.
 */
export function parseSanitizerLog(logText) {
  const reports = [];
  if (!logText || typeof logText !== 'string') return reports;

  const lines = logText.split(/\r?\n/);
  let currentReport = null;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const line = rawLine.trim();
    if (!line) continue;

    // ASan Header: ==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x...
    const asanMatch = line.match(
      /==\d+==ERROR:\s*AddressSanitizer:\s*([a-zA-Z0-9_-]+)\s*(?:on address\s*(0x[0-9a-fA-F]+))?/i
    );
    if (asanMatch) {
      if (currentReport) reports.push(currentReport);
      currentReport = {
        tool: 'AddressSanitizer',
        defectType: asanMatch[1],
        address: asanMatch[2] || null,
        accessType: 'UNKNOWN',
        accessSize: 0,
        stackFrames: [],
        shadowMemory: [],
        rawOutput: [rawLine],
      };
      continue;
    }

    // UBSan Header: file.c:42:15: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
    const ubsanMatch = line.match(
      /^(?:([a-zA-Z0-9_\-./\\]+):(\d+)(?::\d+)?:\s*)?runtime error:\s*([^:]+)(?::\s*(.*))?$/i
    );
    if (ubsanMatch) {
      if (currentReport) reports.push(currentReport);
      const rawDefect = ubsanMatch[3].trim().toLowerCase().replace(/\s+/g, '-');
      let matchedType = 'undefined-behavior';
      for (const k of Object.keys(UBSAN_DEFECT_MAP)) {
        if (rawDefect.includes(k) || k.includes(rawDefect)) {
          matchedType = k;
          break;
        }
      }

      currentReport = {
        tool: 'UndefinedBehaviorSanitizer',
        defectType: matchedType,
        message: line,
        file: ubsanMatch[1] || null,
        line: ubsanMatch[2] ? parseInt(ubsanMatch[2], 10) : null,
        stackFrames: ubsanMatch[1]
          ? [
              {
                index: 0,
                file: ubsanMatch[1],
                line: parseInt(ubsanMatch[2], 10),
                function: 'main',
              },
            ]
          : [],
        rawOutput: [rawLine],
      };
      continue;
    }

    if (currentReport) {
      currentReport.rawOutput.push(rawLine);

      // Access direction and size: READ of size 4 at 0x... or WRITE of size 1
      const rwMatch = line.match(/(READ|WRITE)\s+of\s+size\s+(\d+)\s+at\s+(0x[0-9a-fA-F]+)/i);
      if (rwMatch) {
        currentReport.accessType = rwMatch[1].toUpperCase();
        currentReport.accessSize = parseInt(rwMatch[2], 10);
        if (!currentReport.address) currentReport.address = rwMatch[3];
      }

      // Stack frame: #0 0x7f4820 in process_packet /path/to/main.c:42:5
      const frameMatch = line.match(
        /#(\d+)\s+(?:0x[0-9a-fA-F]+\s+in\s+)?([a-zA-Z0-9_::~]+)(?:\s+(?:at\s+)?([a-zA-Z0-9_\-./\\]+):(\d+)(?::(\d+))?)?/
      );
      if (frameMatch) {
        currentReport.stackFrames.push({
          index: parseInt(frameMatch[1], 10),
          function: frameMatch[2],
          file: frameMatch[3] || null,
          line: frameMatch[4] ? parseInt(frameMatch[4], 10) : null,
          col: frameMatch[5] ? parseInt(frameMatch[5], 10) : null,
        });
      }

      // Shadow byte markers (e.g. =>0x602000000048: 00 00 [fa] fa fa fa fa ...)
      if (line.includes('=>0x') || line.includes('Shadow bytes around') || line.includes('Shadow byte legend')) {
        const bracketed = line.match(/\[([0-9a-fA-F]{2})\]/);
        if (bracketed) {
          currentReport.shadowMemory.push(`0x${bracketed[1].toLowerCase()}`);
        }
        const hexTokens = line.match(/\b([0-9a-fA-F]{2})\b/g);
        if (hexTokens) {
          for (const ht of hexTokens) {
            currentReport.shadowMemory.push(`0x${ht.toLowerCase()}`);
          }
        }
      }
    }
  }

  if (currentReport) {
    reports.push(currentReport);
  }

  return reports;
}

/**
 * Cross-correlates parsed sanitizer runtime reports against static SAST findings.
 */
export function correlateSanitizerWithFindings(sanitizerReports, sastFindings) {
  if (!Array.isArray(sanitizerReports) || sanitizerReports.length === 0) {
    return sastFindings;
  }

  const updatedFindings = [...sastFindings];

  for (const report of sanitizerReports) {
    for (const finding of updatedFindings) {
      let isMatch = false;
      let confidence = 0;

      // 1. Direct file and line match from stack frames
      for (const frame of report.stackFrames) {
        const frameBase = frame.file ? path.basename(frame.file) : null;
        const findingBase = finding.file ? path.basename(finding.file) : null;

        const fileMatches = frameBase && findingBase && (frameBase === findingBase || frame.file === finding.file);
        const lineMatches = frame.line && finding.line && Math.abs(frame.line - finding.line) <= 5;
        const fnMatches = frame.function && finding.function && frame.function === finding.function;

        if (fileMatches && lineMatches) {
          isMatch = true;
          confidence = 1.0;
          break;
        } else if (fileMatches && fnMatches) {
          isMatch = true;
          confidence = 0.9;
          break;
        } else if (fnMatches) {
          isMatch = true;
          confidence = 0.75;
        }
      }

      // 2. Direct match for UBSan single-line records
      if (!isMatch && report.file && finding.file) {
        const repBase = path.basename(report.file);
        const findBase = path.basename(finding.file);
        if (repBase === findBase && report.line && Math.abs(report.line - (finding.line || 0)) <= 3) {
          isMatch = true;
          confidence = 0.95;
        }
      }

      if (isMatch) {
        finding.sanitizerVerdict =
          report.tool === 'AddressSanitizer' ? 'CONFIRMED_BY_ASAN' : 'CONFIRMED_BY_UBSAN';
        finding.sanitizerConfidence = confidence;
        finding.sanitizerReport = {
          tool: report.tool,
          defectType: report.defectType,
          accessType: report.accessType,
          accessSize: report.accessSize,
          address: report.address,
          topFrame: report.stackFrames[0] || null,
        };
      }
    }
  }

  return updatedFindings;
}

/**
 * In-Memory Crash Oracle: Simulates sanitizer interception on vulnerable AST patterns.
 */
export function predictSanitizerDefect(finding) {
  const ruleId = finding.ruleId || '';

  if (ruleId === 'C-SEC-001' || ruleId === 'C-SEC-011' || ruleId === 'C-SEC-019' || ruleId === 'C-SEC-020') {
    const isStack = (finding.message || '').includes('local_buffer') || (finding.message || '').includes('stack');
    const defectType = isStack ? 'stack-buffer-overflow' : 'heap-buffer-overflow';
    const meta = ASAN_DEFECT_MAP[defectType];
    return {
      tool: 'AddressSanitizer',
      defectType,
      accessType: 'WRITE',
      predictedShadowMarker: meta.shadowByte,
      shadowDescription: meta.shadowDescription,
      severity: meta.severity,
      confidence: 0.95,
      oracleRationale: `Buffer boundary violation triggers AddressSanitizer trap on shadow redzone ${meta.shadowByte} (${defectType})`,
    };
  }

  if (ruleId === 'C-SEC-002' || ruleId === 'C-SEC-014') {
    const meta = ASAN_DEFECT_MAP['heap-use-after-free'];
    return {
      tool: 'AddressSanitizer',
      defectType: 'heap-use-after-free',
      accessType: 'READ',
      predictedShadowMarker: meta.shadowByte,
      shadowDescription: meta.shadowDescription,
      severity: meta.severity,
      confidence: 0.92,
      oracleRationale: `Dereference of freed memory triggers AddressSanitizer trap on freed shadow region 0xfd`,
    };
  }

  if (ruleId === 'C-SEC-003') {
    const meta = ASAN_DEFECT_MAP['double-free'];
    return {
      tool: 'AddressSanitizer',
      defectType: 'double-free',
      accessType: 'WRITE',
      predictedShadowMarker: meta.shadowByte,
      shadowDescription: meta.shadowDescription,
      severity: meta.severity,
      confidence: 0.98,
      oracleRationale: `Duplicate memory deallocation triggers AddressSanitizer allocator abort`,
    };
  }

  if (ruleId === 'C-SEC-005') {
    const meta = UBSAN_DEFECT_MAP['signed-integer-overflow'];
    return {
      tool: 'UndefinedBehaviorSanitizer',
      defectType: 'signed-integer-overflow',
      accessType: 'ARITHMETIC',
      severity: meta.severity,
      confidence: 0.9,
      oracleRationale: `Arithmetic wraparound triggers UndefinedBehaviorSanitizer signed overflow trap`,
    };
  }

  if (ruleId === 'C-SEC-010') {
    const meta = ASAN_DEFECT_MAP['null-pointer-dereference'];
    return {
      tool: 'AddressSanitizer',
      defectType: 'null-pointer-dereference',
      accessType: 'READ',
      predictedShadowMarker: '0x00',
      shadowDescription: 'SEGV on NULL address 0x0',
      severity: meta.severity,
      confidence: 0.88,
      oracleRationale: `Dereferencing unchecked NULL allocation triggers hardware page fault (SEGV on 0x0)`,
    };
  }

  return {
    tool: 'AddressSanitizer',
    defectType: 'generic-crash',
    accessType: 'UNKNOWN',
    severity: 'MEDIUM',
    confidence: 0.5,
    oracleRationale: 'Potential memory or boundary condition defect',
  };
}

export class SanitizerOracle {
  constructor(options = {}) {
    this.options = options;
  }

  parseLog(logText) {
    return parseSanitizerLog(logText);
  }

  correlate(sanitizerReports, sastFindings) {
    return correlateSanitizerWithFindings(sanitizerReports, sastFindings);
  }

  predict(finding) {
    return predictSanitizerDefect(finding);
  }
}

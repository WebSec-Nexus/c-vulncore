// Enterprise C/C++ Preprocessor & Directive Resolver
// Zero external dependencies - pure Node.js ESM

export class CPreprocessor {
  constructor(source, options = {}) {
    this.source = source || '';
    this.options = { preserveLines: true, predefinedMacros: {}, ...options };
    this.macros = new Map();
    this.includes = [];

    // Predefine standard platform macros if provided or detected
    if (this.options.predefinedMacros) {
      for (const [k, v] of Object.entries(this.options.predefinedMacros)) {
        this.macros.set(k, { name: k, params: null, body: String(v), line: 0 });
      }
    }
    if (process.platform === 'win32' && !this.macros.has('_WIN32')) {
      this.macros.set('_WIN32', { name: '_WIN32', params: null, body: '1', line: 0 });
    }
  }

  evaluateCondition(arg) {
    if (!arg) return false;
    let expr = arg.trim();

    // Replace defined(FOO) and defined FOO
    expr = expr.replace(/defined\s*\(\s*([a-zA-Z0-9_]+)\s*\)/g, (_, name) => {
      return this.macros.has(name) ? '1' : '0';
    });
    expr = expr.replace(/defined\s+([a-zA-Z0-9_]+)/g, (_, name) => {
      return this.macros.has(name) ? '1' : '0';
    });

    // Replace known macro identifiers with their numeric bodies
    for (const [name, mac] of this.macros.entries()) {
      if (!mac.params && mac.body && /^-?\d+$/.test(mac.body.trim())) {
        const regex = new RegExp(`\\b${name}\\b`, 'g');
        expr = expr.replace(regex, mac.body.trim());
      }
    }

    // Undefined identifiers in #if evaluate to 0 in C standard (ISO C11 6.10.1p4)
    expr = expr.replace(/\b[a-zA-Z_][a-zA-Z0-9_]*\b/g, '0');

    // Safe mathematical evaluation of integer expressions: +, -, *, /, %, ==, !=, <, <=, >, >=, &&, ||, !
    try {
      if (!/^[\d\s+\-*/%&|^~!=()<>&|]+$/.test(expr)) {
        return false;
      }
      const fn = new Function(`"use strict"; return Boolean(${expr});`);
      return Boolean(fn());
    } catch {
      return false;
    }
  }

  process() {
    const lines = this.source.split(/\r?\n/);
    const outputLines = [];
    // conditionStack holds: { parentActive: boolean, taken: boolean, currentActive: boolean }
    const conditionStack = [];

    const isCurrentBlockActive = () => {
      return conditionStack.length === 0 || conditionStack[conditionStack.length - 1].currentActive;
    };

    for (let i = 0; i < lines.length; i++) {
      const lineNum = i + 1;
      const rawLine = lines[i];
      const trimmed = rawLine.trim();

      // Check conditional compilation
      if (trimmed.startsWith('#')) {
        const m = trimmed.match(/^#\s*([a-zA-Z0-9_]+)(?:\s+(.*))?$/);
        if (m) {
          const directive = m[1];
          const arg = m[2] ? m[2].trim() : '';

          if (directive === 'ifdef') {
            const parentActive = isCurrentBlockActive();
            const isDefined = this.macros.has(arg);
            const currentActive = parentActive && isDefined;
            conditionStack.push({
              parentActive,
              taken: isDefined,
              currentActive,
            });
            outputLines.push('');
            continue;
          } else if (directive === 'ifndef') {
            const parentActive = isCurrentBlockActive();
            const isNotDefined = !this.macros.has(arg);
            const currentActive = parentActive && isNotDefined;
            conditionStack.push({
              parentActive,
              taken: isNotDefined,
              currentActive,
            });
            outputLines.push('');
            continue;
          } else if (directive === 'if') {
            const parentActive = isCurrentBlockActive();
            const isCondTrue = this.evaluateCondition(arg);
            const currentActive = parentActive && isCondTrue;
            conditionStack.push({
              parentActive,
              taken: isCondTrue,
              currentActive,
            });
            outputLines.push('');
            continue;
          } else if (directive === 'elif') {
            const frame = conditionStack[conditionStack.length - 1];
            if (frame) {
              if (frame.taken) {
                frame.currentActive = false;
              } else {
                const isCondTrue = this.evaluateCondition(arg);
                frame.currentActive = frame.parentActive && isCondTrue;
                if (isCondTrue) frame.taken = true;
              }
            }
            outputLines.push('');
            continue;
          } else if (directive === 'else') {
            const frame = conditionStack[conditionStack.length - 1];
            if (frame) {
              frame.currentActive = frame.parentActive && !frame.taken;
              frame.taken = true;
            }
            outputLines.push('');
            continue;
          } else if (directive === 'endif') {
            if (conditionStack.length > 0) {
              conditionStack.pop();
            }
            outputLines.push('');
            continue;
          }

          // If inside inactive branch of conditional, skip line
          if (!isCurrentBlockActive()) {
            outputLines.push('');
            continue;
          }

          if (directive === 'define') {
            const defMatch = arg.match(/^([a-zA-Z0-9_]+)(?:\(([^)]*)\))?(?:\s+(.*))?$/);
            if (defMatch) {
              const macroName = defMatch[1];
              const params = defMatch[2] ? defMatch[2].split(',').map((s) => s.trim()) : null;
              const macroBody = defMatch[3] ? defMatch[3].trim() : '';
              this.macros.set(macroName, {
                name: macroName,
                params,
                body: macroBody,
                line: lineNum,
              });
            }
            outputLines.push('');
            continue;
          } else if (directive === 'undef') {
            this.macros.delete(arg);
            outputLines.push('');
            continue;
          } else if (directive === 'include') {
            const incMatch = arg.match(/^[<"]([^>"]+)[>"]/);
            if (incMatch) {
              this.includes.push({
                path: incMatch[1],
                isSystem: arg.startsWith('<'),
                line: lineNum,
              });
            }
            outputLines.push('');
            continue;
          }
        }
      }

      // Check conditional block activity
      if (!isCurrentBlockActive()) {
        outputLines.push('');
      } else {
        outputLines.push(rawLine);
      }
    }

    return {
      preprocessedSource: outputLines.join('\n'),
      macros: this.macros,
      includes: this.includes,
    };
  }
}

export function preprocess(source, options = {}) {
  const p = new CPreprocessor(source, options);
  return p.process();
}

// Enterprise C/C++ (C11/C23, C++20) Tokenizer & Lexer
// Zero external runtime dependencies - pure Node.js ESM

export const TokenType = Object.freeze({
  DIRECTIVE: 'DIRECTIVE',
  KEYWORD: 'KEYWORD',
  IDENTIFIER: 'IDENTIFIER',
  NUMBER: 'NUMBER',
  STRING: 'STRING',
  CHAR: 'CHAR',
  OPERATOR: 'OPERATOR',
  PUNCTUATOR: 'PUNCTUATOR',
  COMMENT: 'COMMENT',
  EOF: 'EOF',
});

const C_KEYWORDS = new Set([
  // C Primitive types & storage
  'auto', 'break', 'case', 'char', 'const', 'continue', 'default', 'do',
  'double', 'else', 'enum', 'extern', 'float', 'for', 'goto', 'if',
  'inline', 'int', 'long', 'register', 'restrict', 'return', 'short',
  'signed', 'sizeof', 'static', 'struct', 'switch', 'typedef', 'union',
  'unsigned', 'void', 'volatile', 'while', '_Alignas', '_Alignof',
  '_Atomic', '_Bool', '_Complex', '_Generic', '_Imaginary', '_Noreturn',
  '_Static_assert', '_Thread_local', 'bool', 'true', 'false',
  'size_t', 'ssize_t', 'int8_t', 'int16_t', 'int32_t', 'int64_t',
  'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t', 'uintptr_t', 'intptr_t',
  'FILE', 'NULL', 'nullptr',

  // C++ Keywords
  'class', 'namespace', 'template', 'typename', 'public', 'private',
  'protected', 'virtual', 'override', 'constexpr', 'new', 'delete',
  'try', 'catch', 'throw', 'dynamic_cast', 'static_cast', 'reinterpret_cast',
  'const_cast', 'typeid', 'using', 'friend', 'explicit', 'operator',
  'decltype', 'noexcept', 'mutable', 'concept', 'requires',
  'co_await', 'co_yield', 'co_return', 'final',

  // Linux Kernel & eBPF Types
  'spinlock_t', 'raw_spinlock_t', 'mutex_t', 'atomic_t', 'atomic64_t',
  'u8', 'u16', 'u32', 'u64', 's8', 's16', 's32', 's64',
  '__u8', '__u16', '__u32', '__u64', 'gfp_t', 'sk_buff'
]);

export class CLexer {
  constructor(source, options = {}) {
    this.source = source || '';
    this.options = { includeComments: false, ...options };
    this.pos = 0;
    this.line = 1;
    this.col = 1;
    this.length = this.source.length;
  }

  peek(offset = 0) {
    const idx = this.pos + offset;
    return idx < this.length ? this.source[idx] : null;
  }

  advance() {
    if (this.pos >= this.length) return null;
    const ch = this.source[this.pos++];
    if (ch === '\n') {
      this.line++;
      this.col = 1;
    } else {
      this.col++;
    }
    return ch;
  }

  tokenize() {
    const tokens = [];

    while (this.pos < this.length) {
      const startLine = this.line;
      const startCol = this.col;
      const ch = this.peek();

      // Whitespace
      if (/\s/.test(ch)) {
        this.advance();
        continue;
      }

      // Preprocessor directive at start of line / statement
      if (ch === '#') {
        tokens.push(this.readDirective(startLine, startCol));
        continue;
      }

      // Single-line or Multi-line comments
      if (ch === '/' && (this.peek(1) === '/' || this.peek(1) === '*')) {
        const commentTok = this.readComment(startLine, startCol);
        if (this.options.includeComments && commentTok) {
          tokens.push(commentTok);
        }
        continue;
      }

      // String literal: regular "...", wide L"...", raw R"(...)"
      if (ch === '"' || ((ch === 'L' || ch === 'u' || ch === 'U') && this.peek(1) === '"')) {
        tokens.push(this.readString(startLine, startCol));
        continue;
      }

      // C++ Raw String literal R"(...)"
      if (ch === 'R' && this.peek(1) === '"') {
        tokens.push(this.readRawString(startLine, startCol));
        continue;
      }

      // Character literal: 'a', '\0', '\n'
      if (ch === '\'' || ((ch === 'L' || ch === 'u' || ch === 'U') && this.peek(1) === '\'')) {
        tokens.push(this.readChar(startLine, startCol));
        continue;
      }

      // Numeric literal: 123, 0x1A, 0b101, 3.14f, 100ULL
      if (/[0-9]/.test(ch) || (ch === '.' && /[0-9]/.test(this.peek(1) || ''))) {
        tokens.push(this.readNumber(startLine, startCol));
        continue;
      }

      // Identifier or Keyword
      if (/[a-zA-Z_$]/.test(ch)) {
        tokens.push(this.readIdentifierOrKeyword(startLine, startCol));
        continue;
      }

      // Multi-character and single-character operators
      const op = this.readOperatorOrPunctuator(startLine, startCol);
      if (op) {
        tokens.push(op);
        continue;
      }

      // Fallback unknown character
      this.advance();
    }

    tokens.push({
      type: TokenType.EOF,
      value: '',
      raw: '',
      line: this.line,
      column: this.col,
    });

    return tokens;
  }

  readDirective(startLine, startCol) {
    let raw = '';
    while (this.pos < this.length) {
      const ch = this.peek();
      if (ch === '\\' && (this.peek(1) === '\r' || this.peek(1) === '\n')) {
        raw += this.advance();
        if (this.peek() === '\r') raw += this.advance();
        if (this.peek() === '\n') raw += this.advance();
        continue;
      }
      if (ch === '\n') break;
      raw += this.advance();
    }
    const clean = raw.trim();
    const match = clean.match(/^#\s*([a-zA-Z0-9_]+)(?:\s+(.*))?$/s);
    const directiveName = match ? match[1] : '';
    const directiveBody = match && match[2] ? match[2].trim() : '';

    return {
      type: TokenType.DIRECTIVE,
      directive: directiveName,
      body: directiveBody,
      value: clean,
      raw,
      line: startLine,
      column: startCol,
    };
  }

  readComment(startLine, startCol) {
    let raw = this.advance(); // '/'
    const isBlock = this.peek() === '*';
    raw += this.advance(); // '/' or '*'

    if (isBlock) {
      while (this.pos < this.length) {
        if (this.peek() === '*' && this.peek(1) === '/') {
          raw += this.advance();
          raw += this.advance();
          break;
        }
        raw += this.advance();
      }
    } else {
      while (this.pos < this.length && this.peek() !== '\n') {
        raw += this.advance();
      }
    }

    return {
      type: TokenType.COMMENT,
      isBlock,
      value: raw,
      raw,
      line: startLine,
      column: startCol,
    };
  }

  readString(startLine, startCol) {
    let raw = '';
    if (this.peek() !== '"') {
      raw += this.advance(); // prefix L, u, U
    }
    raw += this.advance(); // opening quote
    let value = '';

    while (this.pos < this.length) {
      const ch = this.advance();
      raw += ch;
      if (ch === '\\') {
        if (this.pos < this.length) {
          const nextCh = this.advance();
          raw += nextCh;
          switch (nextCh) {
            case 'n': value += '\n'; break;
            case 't': value += '\t'; break;
            case 'r': value += '\r'; break;
            case '0': value += '\0'; break;
            case '\\': value += '\\'; break;
            case '"': value += '"'; break;
            default: value += nextCh; break;
          }
        }
      } else if (ch === '"') {
        break;
      } else {
        value += ch;
      }
    }

    return {
      type: TokenType.STRING,
      value,
      raw,
      line: startLine,
      column: startCol,
    };
  }

  readRawString(startLine, startCol) {
    let raw = this.advance() + this.advance(); // R"
    let delimiter = '';
    while (this.pos < this.length && this.peek() !== '(') {
      delimiter += this.advance();
    }
    if (this.peek() === '(') {
      this.advance(); // '('
    }
    const endDelim = `)${delimiter}"`;
    let value = '';
    while (this.pos < this.length) {
      if (this.source.startsWith(endDelim, this.pos)) {
        for (let i = 0; i < endDelim.length; i++) this.advance();
        raw += value + endDelim;
        break;
      }
      value += this.advance();
    }

    return {
      type: TokenType.STRING,
      isRaw: true,
      value,
      raw,
      line: startLine,
      column: startCol,
    };
  }

  readChar(startLine, startCol) {
    let raw = '';
    if (this.peek() !== '\'') {
      raw += this.advance(); // L, u, U
    }
    raw += this.advance(); // opening quote
    let value = '';

    while (this.pos < this.length) {
      const ch = this.advance();
      raw += ch;
      if (ch === '\\') {
        if (this.pos < this.length) {
          const nextCh = this.advance();
          raw += nextCh;
          value += '\\' + nextCh;
        }
      } else if (ch === '\'') {
        break;
      } else {
        value += ch;
      }
    }

    return {
      type: TokenType.CHAR,
      value,
      raw,
      line: startLine,
      column: startCol,
    };
  }

  readNumber(startLine, startCol) {
    let raw = '';
    let isHex = false;
    let isBin = false;

    if (this.peek() === '0') {
      raw += this.advance();
      if (this.peek() === 'x' || this.peek() === 'X') {
        isHex = true;
        raw += this.advance();
      } else if (this.peek() === 'b' || this.peek() === 'B') {
        isBin = true;
        raw += this.advance();
      }
    }

    const hexRegex = /[0-9a-fA-F]/;
    const binRegex = /[01]/;
    const decRegex = /[0-9]/;

    while (this.pos < this.length) {
      const ch = this.peek();
      if (isHex && hexRegex.test(ch)) {
        raw += this.advance();
      } else if (isBin && binRegex.test(ch)) {
        raw += this.advance();
      } else if (!isHex && !isBin && (decRegex.test(ch) || ch === '.')) {
        raw += this.advance();
      } else if (ch === '\'') {
        // C++14 digit separator e.g. 1'000'000
        this.advance();
      } else {
        break;
      }
    }

    // Number suffixes: u, l, ll, f, ull, etc.
    while (this.pos < this.length && /[uUlLfF]/.test(this.peek() || '')) {
      raw += this.advance();
    }

    return {
      type: TokenType.NUMBER,
      value: raw,
      raw,
      line: startLine,
      column: startCol,
    };
  }

  readIdentifierOrKeyword(startLine, startCol) {
    let value = '';
    while (this.pos < this.length && /[a-zA-Z0-9_$]/.test(this.peek() || '')) {
      value += this.advance();
    }

    const isKeyword = C_KEYWORDS.has(value);
    return {
      type: isKeyword ? TokenType.KEYWORD : TokenType.IDENTIFIER,
      value,
      raw: value,
      line: startLine,
      column: startCol,
    };
  }

  readOperatorOrPunctuator(startLine, startCol) {
    const twoChars = (this.peek() || '') + (this.peek(1) || '');
    const threeChars = twoChars + (this.peek(2) || '');

    const threeCharOps = ['<<=', '>>=', '...'];
    if (threeCharOps.includes(threeChars)) {
      this.advance();
      this.advance();
      this.advance();
      return {
        type: TokenType.OPERATOR,
        value: threeChars,
        raw: threeChars,
        line: startLine,
        column: startCol,
      };
    }

    const twoCharOps = [
      '->', '::', '++', '--', '<<', '>>', '<=', '>=', '==', '!=',
      '&&', '||', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '##'
    ];
    if (twoCharOps.includes(twoChars)) {
      this.advance();
      this.advance();
      return {
        type: TokenType.OPERATOR,
        value: twoChars,
        raw: twoChars,
        line: startLine,
        column: startCol,
      };
    }

    const singleChar = this.advance();
    const punctuators = new Set(['(', ')', '{', '}', '[', ']', ';', ',', '?', ':']);
    const isPunct = punctuators.has(singleChar);

    return {
      type: isPunct ? TokenType.PUNCTUATOR : TokenType.OPERATOR,
      value: singleChar,
      raw: singleChar,
      line: startLine,
      column: startCol,
    };
  }
}

export function tokenize(source, options = {}) {
  const lexer = new CLexer(source, options);
  return lexer.tokenize();
}

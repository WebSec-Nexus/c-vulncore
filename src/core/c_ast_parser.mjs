// Enterprise C/C++ Pratt Precedence AST Parser
// Zero external runtime dependencies - pure Node.js ESM

import { TokenType, tokenize } from './c_lexer.mjs';

const PRECEDENCE = {
  ASSIGNMENT: 1,
  CONDITIONAL: 2,
  LOGICAL_OR: 3,
  LOGICAL_AND: 4,
  BITWISE_OR: 5,
  BITWISE_XOR: 6,
  BITWISE_AND: 7,
  EQUALITY: 8,
  RELATIONAL: 9,
  SHIFT: 10,
  ADDITIVE: 11,
  MULTIPLICATIVE: 12,
  POSTFIX: 14,
};

const BINARY_PRECEDENCE = {
  '=': PRECEDENCE.ASSIGNMENT,
  '+=': PRECEDENCE.ASSIGNMENT,
  '-=': PRECEDENCE.ASSIGNMENT,
  '*=': PRECEDENCE.ASSIGNMENT,
  '/=': PRECEDENCE.ASSIGNMENT,
  '%=': PRECEDENCE.ASSIGNMENT,
  '&=': PRECEDENCE.ASSIGNMENT,
  '|=': PRECEDENCE.ASSIGNMENT,
  '^=': PRECEDENCE.ASSIGNMENT,
  '<<=': PRECEDENCE.ASSIGNMENT,
  '>>=': PRECEDENCE.ASSIGNMENT,
  '||': PRECEDENCE.LOGICAL_OR,
  '&&': PRECEDENCE.LOGICAL_AND,
  '|': PRECEDENCE.BITWISE_OR,
  '^': PRECEDENCE.BITWISE_XOR,
  '&': PRECEDENCE.BITWISE_AND,
  '==': PRECEDENCE.EQUALITY,
  '!=': PRECEDENCE.EQUALITY,
  '<': PRECEDENCE.RELATIONAL,
  '<=': PRECEDENCE.RELATIONAL,
  '>': PRECEDENCE.RELATIONAL,
  '>=': PRECEDENCE.RELATIONAL,
  '<<': PRECEDENCE.SHIFT,
  '>>': PRECEDENCE.SHIFT,
  '+': PRECEDENCE.ADDITIVE,
  '-': PRECEDENCE.ADDITIVE,
  '*': PRECEDENCE.MULTIPLICATIVE,
  '/': PRECEDENCE.MULTIPLICATIVE,
  '%': PRECEDENCE.MULTIPLICATIVE,
};

export class CASTParser {
  constructor(tokens, source = '') {
    // Filter out comments and preprocessor directives for the AST expression parser,
    // but retain directives in an array for rules that inspect #define or #include
    this.allTokens = tokens;
    this.directives = tokens.filter((t) => t.type === TokenType.DIRECTIVE);
    this.tokens = tokens.filter(
      (t) => t.type !== TokenType.COMMENT && t.type !== TokenType.DIRECTIVE
    );
    this.source = source;
    this.pos = 0;
  }

  peek(offset = 0) {
    const idx = this.pos + offset;
    return idx < this.tokens.length ? this.tokens[idx] : this.tokens[this.tokens.length - 1];
  }

  advance() {
    const tok = this.peek();
    if (this.pos < this.tokens.length - 1) {
      this.pos++;
    }
    return tok;
  }

  match(type, value = null) {
    const tok = this.peek();
    if (tok.type === type && (value === null || tok.value === value)) {
      return this.advance();
    }
    return null;
  }

  expect(type, value = null) {
    const tok = this.match(type, value);
    if (!tok) {
      const cur = this.peek();
      throw new Error(
        `Expected ${type} ${value ? `'${value}'` : ''} at line ${cur.line}, col ${cur.column}, got ${cur.type} '${cur.value}'`
      );
    }
    return tok;
  }

  parse() {
    const body = [];
    while (this.peek().type !== TokenType.EOF) {
      const stmt = this.parseTopLevel();
      if (stmt) body.push(stmt);
      else this.advance(); // recover
    }

    return {
      type: 'TranslationUnit',
      directives: this.directives,
      body,
    };
  }

  parseTopLevel() {
    const tok = this.peek();

    // Struct / Union / Enum declaration
    if (tok.value === 'struct' || tok.value === 'union' || tok.value === 'enum') {
      return this.parseStructOrUnion();
    }

    // Typedef
    if (tok.value === 'typedef') {
      return this.parseTypedef();
    }

    // C++20 Concept Definition
    if (tok.value === 'concept') {
      const start = this.advance();
      const nameTok = this.expect(TokenType.IDENTIFIER);
      this.match(TokenType.OPERATOR, '=');
      const expr = this.parseExpression();
      this.match(TokenType.PUNCTUATOR, ';');
      return {
        type: 'ConceptDeclaration',
        name: nameTok.value,
        expression: expr,
        line: start.line,
      };
    }

    // C++ Template Declaration
    if (tok.value === 'template') {
      const start = this.advance();
      const templateParams = [];
      if (this.peek().value === '<') {
        let depth = 0;
        while (this.peek().type !== TokenType.EOF) {
          const t = this.advance();
          if (t.value === '<') depth++;
          else if (t.value === '>') {
            depth--;
            if (depth <= 0) break;
          } else {
            templateParams.push(t.value);
          }
        }
      }
      if (this.peek().value === 'concept') {
        const c = this.parseTopLevel();
        if (c) c.templateParams = templateParams;
        return c;
      }
      if (this.peek().value === 'requires') {
        this.advance();
        this.parseExpression();
      }
      const decl = this.parseDeclarationOrFunction();
      if (decl) decl.templateParams = templateParams;
      return decl;
    }

    if (tok.value === 'asm' || tok.value === '__asm__' || tok.value === '__asm') {
      return this.parseAsmStatement();
    }

    // Function or Variable declaration/definition
    return this.parseDeclarationOrFunction();
  }

  skipAttributes() {
    let progressed = true;
    while (progressed && this.peek().type !== TokenType.EOF) {
      progressed = false;
      const v = this.peek().value;

      // GCC/Clang attributes: __attribute__((...)), __declspec(...)
      if (
        v === '__attribute__' ||
        v === '__declspec' ||
        v === '__attribute'
      ) {
        this.advance();
        progressed = true;
        if (this.match(TokenType.PUNCTUATOR, '(')) {
          let depth = 1;
          while (depth > 0 && this.peek().type !== TokenType.EOF) {
            const tok = this.advance();
            if (tok.value === '(') depth++;
            else if (tok.value === ')') depth--;
          }
        }
      } else if (v === 'SEC' && this.peek(1)?.value === '(') {
        // eBPF section annotation: SEC("xdp") or SEC("classifier")
        this.advance(); // SEC
        this.advance(); // (
        let depth = 1;
        while (depth > 0 && this.peek().type !== TokenType.EOF) {
          const tok = this.advance();
          if (tok.value === '(') depth++;
          else if (tok.value === ')') depth--;
        }
        progressed = true;
      } else if (
        [
          '__user', '__kernel', '__rcu', '__percpu', '__init', '__exit',
          '__force', '__must_check', 'asmlinkage', 'noinline', '__always_inline',
          'barrier', '__read_mostly'
        ].includes(v)
      ) {
        this.advance();
        progressed = true;
      }
    }
  }

  parseStructOrUnion() {
    const kindTok = this.advance(); // struct or union
    this.skipAttributes();
    let name = null;
    if (this.peek().type === TokenType.IDENTIFIER) {
      name = this.advance().value;
    }
    this.skipAttributes();

    let members = [];
    if (this.match(TokenType.PUNCTUATOR, '{')) {
      while (this.peek().value !== '}' && this.peek().type !== TokenType.EOF) {
        const mem = this.parseDeclarationOrFunction();
        if (mem) members.push(mem);
        else this.advance();
      }
      this.match(TokenType.PUNCTUATOR, '}');
    }
    this.skipAttributes();

    let alias = null;
    if (this.peek().type === TokenType.IDENTIFIER) {
      alias = this.advance().value;
    }
    this.skipAttributes();
    this.match(TokenType.PUNCTUATOR, ';');

    return {
      type: 'StructDeclaration',
      kind: kindTok.value,
      name,
      alias,
      members,
      line: kindTok.line,
    };
  }

  parseTypedef() {
    const typedefTok = this.advance();
    const typeTokens = [];
    while (
      this.peek().value !== ';' &&
      this.peek().value !== '{' &&
      this.peek().type !== TokenType.EOF
    ) {
      typeTokens.push(this.advance());
    }

    let alias = null;
    if (typeTokens.length > 0) {
      alias = typeTokens.pop().value;
    }
    const targetType = typeTokens.map((t) => t.value).join(' ');
    this.match(TokenType.PUNCTUATOR, ';');

    return {
      type: 'TypedefDeclaration',
      targetType,
      alias,
      line: typedefTok.line,
    };
  }

  parseDeclarationOrFunction() {
    this.skipAttributes();
    const startTok = this.peek();
    const typeTokens = [];

    // Collect type specifiers / qualifiers
    while (
      (this.isTypeSpecifier(this.peek()) ||
        this.peek().value === '__attribute__' ||
        this.peek().value === '__declspec' ||
        this.peek().value === '__attribute') &&
      this.peek().type !== TokenType.EOF
    ) {
      if (
        this.peek().value === '__attribute__' ||
        this.peek().value === '__declspec' ||
        this.peek().value === '__attribute'
      ) {
        this.skipAttributes();
      } else {
        typeTokens.push(this.advance());
        // Support C++ scope resolution in type: std::unique_ptr
        if (this.peek().value === '::') {
          typeTokens.push(this.advance());
          if (this.peek().type === TokenType.IDENTIFIER || this.peek().type === TokenType.KEYWORD) {
            typeTokens.push(this.advance());
          }
        }
        // Support C++ template arguments in type: std::unique_ptr<int>
        if (this.peek().value === '<') {
          let depth = 0;
          while (this.peek().type !== TokenType.EOF) {
            const t = this.advance();
            typeTokens.push(t);
            if (t.value === '<') depth++;
            else if (t.value === '>') {
              depth--;
              if (depth <= 0) break;
            }
          }
        }
      }
    }

    // Pointer and reference qualifiers on type: *, &, &&
    while (
      this.peek().value === '*' ||
      this.peek().value === '&' ||
      this.peek().value === '&&'
    ) {
      typeTokens.push(this.advance());
    }

    this.skipAttributes();

    if (typeTokens.length === 0) {
      // Not a declaration - could be an expression statement or block
      if (this.peek().value === '{') {
        return this.parseCompoundStatement();
      }
      return this.parseStatement();
    }

    const typeStr = typeTokens.map((t) => t.value).join(' ');

    // Function pointer declarator: type (*name)(params)
    if (this.peek().value === '(' && this.peek(1).value === '*') {
      this.advance(); // '('
      this.advance(); // '*'
      while (this.peek().value === 'const' || this.peek().value === 'volatile') {
        this.advance();
      }
      const fnPtrName = this.expect(TokenType.IDENTIFIER).value;
      this.expect(TokenType.PUNCTUATOR, ')');

      const params = [];
      if (this.match(TokenType.PUNCTUATOR, '(')) {
        while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
          const param = this.parseParameter();
          if (param) params.push(param);
          if (this.peek().value === ',') {
            this.advance();
          } else {
            break;
          }
        }
        this.expect(TokenType.PUNCTUATOR, ')');
      }

      let init = null;
      if (this.match(TokenType.OPERATOR, '=')) {
        init = this.parseExpression();
      }
      this.match(TokenType.PUNCTUATOR, ';');

      return {
        type: 'FunctionPointerDeclaration',
        returnType: typeStr,
        name: fnPtrName,
        params,
        init,
        line: startTok.line,
      };
    }

    const idTok = this.peek();

    if (idTok.type !== TokenType.IDENTIFIER) {
      // Anonymous struct or trailing semicolon
      this.match(TokenType.PUNCTUATOR, ';');
      return {
        type: 'TypeDeclaration',
        dataType: typeStr,
        line: startTok.line,
      };
    }

    const name = this.advance().value;
    this.skipAttributes();

    // Check if this is a function: name(params)
    if (this.peek().value === '(') {
      return this.parseFunctionDefinitionOrPrototype(typeStr, name, startTok.line);
    }

    // Otherwise, Variable Declaration
    return this.parseVariableDeclarationRest(typeStr, name, startTok.line);
  }

  isTypeSpecifier(tok) {
    if (!tok) return false;
    if (tok.type === TokenType.KEYWORD) {
      const types = new Set([
        'int', 'char', 'void', 'size_t', 'ssize_t', 'float', 'double', 'short', 'long',
        'signed', 'unsigned', 'const', 'static', 'volatile', 'extern', 'inline',
        'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t', 'int8_t', 'int16_t', 'int32_t', 'int64_t',
        'uintptr_t', 'intptr_t', 'FILE', 'bool', 'auto', 'struct', 'union', 'enum',
        // Linux Kernel & eBPF Types
        'spinlock_t', 'raw_spinlock_t', 'mutex_t', 'atomic_t', 'atomic64_t',
        'u8', 'u16', 'u32', 'u64', 's8', 's16', 's32', 's64',
        '__u8', '__u16', '__u32', '__u64', 'gfp_t', 'sk_buff'
      ]);
      return types.has(tok.value);
    }
    if (
      tok.value === '__attribute__' ||
      tok.value === '__declspec' ||
      tok.value === '__attribute'
    ) {
      return true;
    }
    // Typedef identifier treated as type
    if (tok.type === TokenType.IDENTIFIER) {
      if (
        [
          '__shared__', '__local', '__constant__', '__global__', '__device__',
          '__host__', '__kernel', '__managed__'
        ].includes(tok.value)
      ) {
        return true;
      }
      if (tok.value === 'std' && this.peek(1)?.value === '::') {
        const member = this.peek(2)?.value;
        if (['cout', 'cin', 'cerr', 'clog', 'endl', 'move', 'forward'].includes(member)) {
          return false;
        }
        if (
          ['unique_ptr', 'shared_ptr', 'weak_ptr', 'string', 'vector', 'map', 'set', 'array', 'deque', 'list', 'pair', 'tuple', 'function'].includes(member)
        ) {
          return true;
        }
        if (this.peek(3)?.value === '<') {
          return true;
        }
        return false;
      }
      if (
        tok.value === 'unique_ptr' ||
        tok.value === 'shared_ptr' ||
        tok.value === 'weak_ptr' ||
        tok.value === 'string' ||
        tok.value === 'vector'
      ) {
        return true;
      }
      const next = this.peek(1);
      // heuristic: Identifier followed by '*', '&', '&&', '<', or identifier
      if (
        next &&
        (next.value === '*' ||
          next.value === '&' ||
          next.value === '&&' ||
          next.value === '<' ||
          next.type === TokenType.IDENTIFIER ||
          (next.value === '(' && this.peek(2)?.value === '*'))
      ) {
        return true;
      }
    }
    return false;
  }

  parseFunctionDefinitionOrPrototype(returnType, name, line) {
    this.expect(TokenType.PUNCTUATOR, '(');
    const params = [];

    while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
      const param = this.parseParameter();
      if (param) params.push(param);
      if (this.peek().value === ',') {
        this.advance();
      } else {
        break;
      }
    }
    this.expect(TokenType.PUNCTUATOR, ')');

    this.skipAttributes();

    // Prototype if followed by semicolon
    if (this.match(TokenType.PUNCTUATOR, ';')) {
      return {
        type: 'FunctionPrototype',
        returnType,
        name,
        params,
        line,
      };
    }

    // Function Definition if followed by {
    if (this.peek().value === '{') {
      const body = this.parseCompoundStatement();
      return {
        type: 'FunctionDeclaration',
        returnType,
        name,
        params,
        body,
        line,
      };
    }

    return {
      type: 'FunctionPrototype',
      returnType,
      name,
      params,
      line,
    };
  }

  parseParameter() {
    if (this.peek().value === 'void' && this.peek(1).value === ')') {
      this.advance();
      return null;
    }
    if (this.peek().value === '...') {
      this.advance();
      return { type: '...', name: '...', isVarArgs: true };
    }

    const typeTokens = [];
    while (
      this.peek().value !== ',' &&
      this.peek().value !== ')' &&
      this.peek().type !== TokenType.EOF
    ) {
      typeTokens.push(this.advance());
    }

    if (typeTokens.length === 0) return null;

    let paramName = '';
    let isArray = false;
    let isPointer = false;

    // Check if trailing token is an identifier
    const lastTok = typeTokens[typeTokens.length - 1];
    if (lastTok.type === TokenType.IDENTIFIER) {
      paramName = typeTokens.pop().value;
    }

    const typeStr = typeTokens.map((t) => t.value).join(' ');
    if (typeStr.includes('*')) isPointer = true;
    if (typeStr.includes('[')) isArray = true;

    return {
      type: typeStr,
      name: paramName,
      isPointer,
      isArray,
    };
  }

  parseVariableDeclarationRest(typeStr, firstVarName, line) {
    const declarators = [];
    let curName = firstVarName;

    while (true) {
      let isArray = false;
      let arrayDimensions = [];
      let isPointer = typeStr.includes('*');

      while (this.peek().value === '[') {
        isArray = true;
        this.advance(); // '['
        let dimExpr = null;
        if (this.peek().value !== ']') {
          dimExpr = this.parseExpression();
        }
        this.expect(TokenType.PUNCTUATOR, ']');
        arrayDimensions.push(dimExpr);
      }

      let init = null;
      if (this.match(TokenType.OPERATOR, '=')) {
        if (this.peek().value === '{') {
          init = this.parseInitializerList();
        } else {
          init = this.parseExpression();
        }
      }

      declarators.push({
        name: curName,
        isPointer,
        isArray,
        arrayDimensions,
        init,
      });

      if (this.match(TokenType.PUNCTUATOR, ',')) {
        // Next variable in same declaration line
        while (this.peek().value === '*') {
          this.advance();
          isPointer = true;
        }
        if (this.peek().type === TokenType.IDENTIFIER) {
          curName = this.advance().value;
        } else {
          break;
        }
      } else {
        break;
      }
    }

    this.match(TokenType.PUNCTUATOR, ';');

    return {
      type: 'VariableDeclaration',
      dataType: typeStr,
      declarators,
      line,
    };
  }

  parseInitializerList() {
    const start = this.expect(TokenType.PUNCTUATOR, '{');
    const elements = [];
    while (this.peek().value !== '}' && this.peek().type !== TokenType.EOF) {
      if (this.peek().value === '{') {
        elements.push(this.parseInitializerList());
      } else {
        elements.push(this.parseExpression());
      }
      if (this.peek().value === ',') this.advance();
      else break;
    }
    this.expect(TokenType.PUNCTUATOR, '}');
    return {
      type: 'InitializerList',
      elements,
      line: start.line,
    };
  }

  parseCompoundStatement() {
    const start = this.expect(TokenType.PUNCTUATOR, '{');
    const body = [];

    while (this.peek().value !== '}' && this.peek().type !== TokenType.EOF) {
      const stmt = this.parseStatement();
      if (stmt) body.push(stmt);
      else this.advance();
    }

    this.expect(TokenType.PUNCTUATOR, '}');

    return {
      type: 'CompoundStatement',
      body,
      line: start.line,
    };
  }

  parseStatement() {
    const tok = this.peek();

    if (tok.value === '{') {
      return this.parseCompoundStatement();
    }
    if (tok.value === 'if') {
      return this.parseIfStatement();
    }
    if (tok.value === 'while') {
      return this.parseWhileStatement();
    }
    if (tok.value === 'for') {
      return this.parseForStatement();
    }
    if (tok.value === 'do') {
      return this.parseDoWhileStatement();
    }
    if (tok.value === 'return') {
      return this.parseReturnStatement();
    }
    if (tok.value === 'co_return') {
      const start = this.advance();
      let argument = null;
      if (this.peek().value !== ';') {
        argument = this.parseExpression();
      }
      this.match(TokenType.PUNCTUATOR, ';');
      return {
        type: 'CoReturnStatement',
        argument,
        line: start.line,
      };
    }
    if (tok.value === 'co_yield') {
      const start = this.advance();
      const argument = this.parseExpression();
      this.match(TokenType.PUNCTUATOR, ';');
      return {
        type: 'ExpressionStatement',
        expression: {
          type: 'CoYieldExpression',
          argument,
          line: start.line,
        },
        line: start.line,
      };
    }
    if (tok.value === 'switch') {
      return this.parseSwitchStatement();
    }
    if (tok.value === 'case' || tok.value === 'default') {
      return this.parseCaseStatement();
    }
    if (tok.value === 'break' || tok.value === 'continue') {
      this.advance();
      this.match(TokenType.PUNCTUATOR, ';');
      return { type: tok.value === 'break' ? 'BreakStatement' : 'ContinueStatement', line: tok.line };
    }
    if (tok.value === 'asm' || tok.value === '__asm__' || tok.value === '__asm') {
      return this.parseAsmStatement();
    }

    // Check if this is a variable declaration inside a function block
    if (this.isTypeSpecifier(tok)) {
      return this.parseDeclarationOrFunction();
    }

    // Otherwise Expression Statement
    const expr = this.parseExpression();
    this.match(TokenType.PUNCTUATOR, ';');
    return {
      type: 'ExpressionStatement',
      expression: expr,
      line: tok.line,
    };
  }

  parseIfStatement() {
    const start = this.expect(TokenType.KEYWORD, 'if');
    this.expect(TokenType.PUNCTUATOR, '(');
    const test = this.parseExpression();
    this.expect(TokenType.PUNCTUATOR, ')');
    const consequent = this.parseStatement();

    let alternate = null;
    if (this.match(TokenType.KEYWORD, 'else')) {
      alternate = this.parseStatement();
    }

    return {
      type: 'IfStatement',
      test,
      consequent,
      alternate,
      line: start.line,
    };
  }

  parseWhileStatement() {
    const start = this.expect(TokenType.KEYWORD, 'while');
    this.expect(TokenType.PUNCTUATOR, '(');
    const test = this.parseExpression();
    this.expect(TokenType.PUNCTUATOR, ')');
    const body = this.parseStatement();

    return {
      type: 'WhileStatement',
      test,
      body,
      line: start.line,
    };
  }

  parseDoWhileStatement() {
    const start = this.expect(TokenType.KEYWORD, 'do');
    const body = this.parseStatement();
    this.expect(TokenType.KEYWORD, 'while');
    this.expect(TokenType.PUNCTUATOR, '(');
    const test = this.parseExpression();
    this.expect(TokenType.PUNCTUATOR, ')');
    this.match(TokenType.PUNCTUATOR, ';');

    return {
      type: 'DoWhileStatement',
      test,
      body,
      line: start.line,
    };
  }

  parseForStatement() {
    const start = this.expect(TokenType.KEYWORD, 'for');
    this.expect(TokenType.PUNCTUATOR, '(');

    let init = null;
    if (this.peek().value !== ';') {
      if (this.isTypeSpecifier(this.peek())) {
        init = this.parseDeclarationOrFunction();
      } else {
        init = this.parseExpression();
        this.match(TokenType.PUNCTUATOR, ';');
      }
    } else {
      this.advance(); // ';'
    }

    let test = null;
    if (this.peek().value !== ';') {
      test = this.parseExpression();
    }
    this.match(TokenType.PUNCTUATOR, ';');

    let update = null;
    if (this.peek().value !== ')') {
      update = this.parseExpression();
    }
    this.expect(TokenType.PUNCTUATOR, ')');

    const body = this.parseStatement();

    return {
      type: 'ForStatement',
      init,
      test,
      update,
      body,
      line: start.line,
    };
  }

  parseReturnStatement() {
    const start = this.expect(TokenType.KEYWORD, 'return');
    let argument = null;
    if (this.peek().value !== ';') {
      argument = this.parseExpression();
    }
    this.match(TokenType.PUNCTUATOR, ';');

    return {
      type: 'ReturnStatement',
      argument,
      line: start.line,
    };
  }

  parseSwitchStatement() {
    const start = this.expect(TokenType.KEYWORD, 'switch');
    this.expect(TokenType.PUNCTUATOR, '(');
    const discriminant = this.parseExpression();
    this.expect(TokenType.PUNCTUATOR, ')');
    const body = this.parseCompoundStatement();

    return {
      type: 'SwitchStatement',
      discriminant,
      body,
      line: start.line,
    };
  }

  parseCaseStatement() {
    const tok = this.advance();
    let test = null;
    if (tok.value === 'case') {
      test = this.parseExpression();
    }
    this.expect(TokenType.PUNCTUATOR, ':');
    return {
      type: 'SwitchCase',
      test,
      line: tok.line,
    };
  }

  parseAsmStatement() {
    const start = this.advance();
    let isVolatile = false;
    if (
      this.peek().value === 'volatile' ||
      this.peek().value === '__volatile__' ||
      this.peek().value === '__volatile'
    ) {
      this.advance();
      isVolatile = true;
    }
    let asmText = '';
    if (this.match(TokenType.PUNCTUATOR, '(')) {
      let depth = 1;
      while (depth > 0 && this.peek().type !== TokenType.EOF) {
        const next = this.advance();
        if (next.value === '(') {
          depth++;
        } else if (next.value === ')') {
          depth--;
          if (depth === 0) break;
        }
        asmText += (asmText ? ' ' : '') + next.value;
      }
    }
    this.match(TokenType.PUNCTUATOR, ';');
    return {
      type: 'AsmStatement',
      isVolatile,
      asmText,
      line: start.line,
    };
  }

  // --- Pratt Expression Parsing ---

  parseExpression(precedence = 0) {
    let left = this.parsePrefix();

    while (true) {
      const tok = this.peek();
      if (!tok || tok.type === TokenType.EOF || tok.value === ';' || tok.value === ',' || tok.value === ')' || tok.value === ']') {
        break;
      }

      // Function Call
      if (tok.value === '(') {
        if (precedence >= PRECEDENCE.POSTFIX) break;
        left = this.parseCallExpression(left);
        continue;
      }

      // Array Access
      if (tok.value === '[') {
        if (precedence >= PRECEDENCE.POSTFIX) break;
        this.advance(); // '['
        const index = this.parseExpression();
        this.expect(TokenType.PUNCTUATOR, ']');
        left = {
          type: 'ArrayAccessExpression',
          object: left,
          index,
          line: tok.line,
        };
        continue;
      }

      // Scope Resolution: '::'
      if (tok.value === '::') {
        if (precedence >= PRECEDENCE.POSTFIX) break;
        this.advance();
        const propTok = this.expect(TokenType.IDENTIFIER);
        const qualName = left.name || left.value || 'identifier';
        left = {
          type: 'ScopeResolutionExpression',
          qualifier: left,
          member: { type: 'Identifier', name: propTok.value, line: propTok.line },
          name: `${qualName}::${propTok.value}`,
          line: tok.line,
        };
        continue;
      }

      // Member Access: '.' or '->'
      if (tok.value === '.' || tok.value === '->') {
        if (precedence >= PRECEDENCE.POSTFIX) break;
        const op = this.advance().value;
        const propTok = this.expect(TokenType.IDENTIFIER);
        left = {
          type: 'MemberExpression',
          object: left,
          property: { type: 'Identifier', name: propTok.value, line: propTok.line },
          pointerDeref: op === '->',
          line: tok.line,
        };
        continue;
      }

      // Template Arguments on Call: foo<T>(args) or std::make_unique<T>(args)
      if (tok.value === '<' && (left.type === 'Identifier' || left.type === 'ScopeResolutionExpression')) {
        let lookahead = 1;
        let depth = 1;
        let isTemplateCall = false;
        while (this.pos + lookahead < this.tokens.length) {
          const t = this.peek(lookahead);
          if (t.value === '<') depth++;
          else if (t.value === '>') {
            depth--;
            if (depth === 0) {
              if (this.peek(lookahead + 1)?.value === '(') {
                isTemplateCall = true;
              }
              break;
            }
          } else if (t.value === ';' || t.type === TokenType.EOF) {
            break;
          }
          lookahead++;
        }
        if (isTemplateCall) {
          this.advance(); // '<'
          const templateArgs = [];
          while (this.peek().value !== '>' && this.peek().type !== TokenType.EOF) {
            templateArgs.push(this.advance().value);
          }
          if (this.peek().value === '>') this.advance();
          left.templateArguments = templateArgs;
          continue;
        }
      }

      // Postfix ++ / --
      if (tok.value === '++' || tok.value === '--') {
        if (precedence >= PRECEDENCE.POSTFIX) break;
        const op = this.advance().value;
        left = {
          type: 'UpdateExpression',
          operator: op,
          argument: left,
          prefix: false,
          line: tok.line,
        };
        continue;
      }

      // Binary / Assignment Operator
      const nextPrec = BINARY_PRECEDENCE[tok.value];
      if (nextPrec === undefined || nextPrec <= precedence) {
        break;
      }

      const op = this.advance().value;
      const isAssign = op.endsWith('=') && op !== '==' && op !== '<=' && op !== '>=';
      const right = this.parseExpression(isAssign ? nextPrec - 1 : nextPrec);

      if (isAssign) {
        left = {
          type: 'AssignmentExpression',
          operator: op,
          left,
          right,
          line: tok.line,
        };
      } else {
        left = {
          type: 'BinaryExpression',
          operator: op,
          left,
          right,
          line: tok.line,
        };
      }
    }

    return left;
  }

  parsePrefix() {
    const tok = this.peek();

    // Literals
    if (tok.type === TokenType.NUMBER) {
      this.advance();
      return { type: 'Literal', value: tok.value, raw: tok.raw, line: tok.line };
    }
    if (tok.type === TokenType.STRING) {
      this.advance();
      return { type: 'Literal', value: tok.value, raw: tok.raw, isString: true, line: tok.line };
    }
    if (tok.type === TokenType.CHAR) {
      this.advance();
      return { type: 'Literal', value: tok.value, raw: tok.raw, isChar: true, line: tok.line };
    }

    // C++20 Requires Expression
    if (tok.value === 'requires') {
      const start = this.advance();
      const params = [];
      if (this.match(TokenType.PUNCTUATOR, '(')) {
        while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
          params.push(this.advance().value);
        }
        this.expect(TokenType.PUNCTUATOR, ')');
      }
      const body = [];
      if (this.match(TokenType.PUNCTUATOR, '{')) {
        let depth = 1;
        while (depth > 0 && this.peek().type !== TokenType.EOF) {
          const t = this.advance();
          if (t.value === '{') depth++;
          else if (t.value === '}') {
            depth--;
            if (depth <= 0) break;
          } else {
            body.push(t.value);
          }
        }
      }
      return {
        type: 'RequiresExpression',
        params,
        body,
        line: start.line,
      };
    }

    // Identifiers & Keywords (NULL, nullptr, true, false)
    if (tok.type === TokenType.IDENTIFIER || tok.value === 'NULL' || tok.value === 'nullptr') {
      this.advance();
      return { type: 'Identifier', name: tok.value, line: tok.line };
    }

    // Sizeof operator
    if (tok.value === 'sizeof') {
      this.advance();
      let arg = null;
      if (this.match(TokenType.PUNCTUATOR, '(')) {
        if (this.isTypeSpecifier(this.peek())) {
          const typeTokens = [];
          while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
            typeTokens.push(this.advance().value);
          }
          this.expect(TokenType.PUNCTUATOR, ')');
          return {
            type: 'SizeofExpression',
            argument: { type: 'TypeName', value: typeTokens.join(' '), line: tok.line },
            line: tok.line,
          };
        }
        arg = this.parseExpression();
        this.expect(TokenType.PUNCTUATOR, ')');
      } else {
        arg = this.parseExpression(PRECEDENCE.MULTIPLICATIVE);
      }
      return {
        type: 'SizeofExpression',
        argument: arg,
        line: tok.line,
      };
    }

    // Unary Operators: *, &, !, ~, +, -, ++, --, co_await
    if (['*', '&', '!', '~', '+', '-', '++', '--', 'co_await'].includes(tok.value)) {
      const op = this.advance().value;
      const arg = this.parseExpression(PRECEDENCE.POSTFIX);
      return {
        type: op === 'co_await' ? 'CoAwaitExpression' : (op === '++' || op === '--' ? 'UpdateExpression' : 'UnaryExpression'),
        operator: op,
        argument: arg,
        prefix: true,
        line: tok.line,
      };
    }

    // Parenthesized expression or Cast: (type)expr
    if (tok.value === '(') {
      this.advance(); // '('
      // Check if this is a type cast: (char *), (int), etc.
      if (this.isTypeSpecifier(this.peek())) {
        const typeToks = [];
        while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
          typeToks.push(this.advance());
        }
        this.expect(TokenType.PUNCTUATOR, ')');
        const castType = typeToks.map((t) => t.value).join(' ');
        const expr = this.parseExpression(PRECEDENCE.POSTFIX);
        return {
          type: 'CastExpression',
          targetType: castType,
          expression: expr,
          line: tok.line,
        };
      }

      const inner = this.parseExpression();
      this.expect(TokenType.PUNCTUATOR, ')');
      return inner;
    }

    // Fallback unknown token
    this.advance();
    return { type: 'Identifier', name: tok.value, line: tok.line };
  }

  parseCallExpression(callee) {
    const start = this.expect(TokenType.PUNCTUATOR, '(');
    const args = [];

    while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
      args.push(this.parseExpression());
      if (this.peek().value === ',') {
        this.advance();
      } else {
        break;
      }
    }

    this.expect(TokenType.PUNCTUATOR, ')');

    return {
      type: 'CallExpression',
      callee,
      args,
      line: start.line,
    };
  }
}

export function parse(source) {
  const tokens = tokenize(source);
  const parser = new CASTParser(tokens, source);
  return parser.parse();
}

export function walk(node, visitor, parent = null) {
  if (!node || typeof node !== 'object') return;

  if (visitor.enter) {
    visitor.enter(node, parent);
  }

  for (const key of Object.keys(node)) {
    if (key === 'loc' || key === 'directives') continue;
    const child = node[key];
    if (Array.isArray(child)) {
      for (const item of child) {
        if (item && typeof item === 'object') {
          walk(item, visitor, node);
        }
      }
    } else if (child && typeof child === 'object' && child.type) {
      walk(child, visitor, node);
    }
  }

  if (visitor.leave) {
    visitor.leave(node, parent);
  }
}

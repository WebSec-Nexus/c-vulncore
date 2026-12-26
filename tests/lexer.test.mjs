import test from 'node:test';
import assert from 'node:assert/strict';
import { CLexer, TokenType, tokenize } from '../src/core/c_lexer.mjs';
import { CPreprocessor, preprocess } from '../src/core/c_preprocessor.mjs';

test('CLexer - tokenizes basic C code keywords, identifiers, and literals', () => {
  const code = `
    #include <stdio.h>
    int main(void) {
        const char *msg = "hello world";
        int val = 0x2A;
        return 0;
    }
  `;
  const tokens = tokenize(code);
  assert.ok(tokens.length > 0);

  const directive = tokens.find((t) => t.type === TokenType.DIRECTIVE);
  assert.ok(directive);
  assert.equal(directive.directive, 'include');

  const strTok = tokens.find((t) => t.type === TokenType.STRING);
  assert.ok(strTok);
  assert.equal(strTok.value, 'hello world');

  const hexTok = tokens.find((t) => t.type === TokenType.NUMBER);
  assert.ok(hexTok);
  assert.equal(hexTok.value, '0x2A');
});

test('CLexer - tokenizes operators and punctuators correctly', () => {
  const code = `ptr->field += *val++; if (a && b || c == d) { ... }`;
  const tokens = tokenize(code);
  const ops = tokens.filter((t) => t.type === TokenType.OPERATOR).map((t) => t.value);

  assert.ok(ops.includes('->'));
  assert.ok(ops.includes('+='));
  assert.ok(ops.includes('*'));
  assert.ok(ops.includes('++'));
  assert.ok(ops.includes('&&'));
  assert.ok(ops.includes('||'));
  assert.ok(ops.includes('=='));
  assert.ok(ops.includes('...'));
});

test('CPreprocessor - resolves #define, #ifdef, #ifndef, and conditional blocks', () => {
  const source = `
    #define FEATURE_ENABLED 1
    #ifdef FEATURE_ENABLED
    int feature_active = 1;
    #else
    int feature_active = 0;
    #endif

    #ifndef MISSING_MACRO
    int missing_handled = 1;
    #endif
  `;

  const result = preprocess(source);
  assert.ok(result.macros.has('FEATURE_ENABLED'));
  assert.ok(result.preprocessedSource.includes('int feature_active = 1;'));
  assert.ok(!result.preprocessedSource.includes('int feature_active = 0;'));
  assert.ok(result.preprocessedSource.includes('int missing_handled = 1;'));
});

test('CPreprocessor - correctly handles #if, #elif, #else exclusivity and defined() expressions', () => {
  const source = `
    #if 1
    int branch_1 = 1;
    #elif 1
    int branch_2 = 2;
    #else
    int branch_3 = 3;
    #endif

    #if defined(NON_EXISTENT_MACRO)
    int bad_branch = 999;
    #endif

    #define VALUE 2
    #if VALUE == 2
    int good_value = 42;
    #elif VALUE == 3
    int other_value = 84;
    #endif
  `;

  const result = preprocess(source);
  assert.ok(result.preprocessedSource.includes('int branch_1 = 1;'));
  assert.ok(!result.preprocessedSource.includes('int branch_2 = 2;'));
  assert.ok(!result.preprocessedSource.includes('int branch_3 = 3;'));
  assert.ok(!result.preprocessedSource.includes('int bad_branch = 999;'));
  assert.ok(result.preprocessedSource.includes('int good_value = 42;'));
  assert.ok(!result.preprocessedSource.includes('int other_value = 84;'));
});


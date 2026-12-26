import test from 'node:test';
import assert from 'node:assert/strict';
import { parse } from '../src/core/c_ast_parser.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';

const manager = new RuleManager();

test('C++20 - parses concept declarations and template constraints', () => {
  const code = `
    template <typename T>
    concept Hashable = requires(T a) {
        { std::hash<T>{}(a) } -> std::convertible_to<std::size_t>;
    };
  `;
  const ast = parse(code);
  assert.equal(ast.type, 'TranslationUnit');
  const conceptNode = ast.body.find((n) => n.type === 'ConceptDeclaration');
  assert.ok(conceptNode);
  assert.equal(conceptNode.name, 'Hashable');
});

test('C++20 - parses coroutine keywords (co_await, co_yield, co_return)', () => {
  const code = `
    Task<int> async_compute() {
        co_await some_task();
        co_yield 42;
        co_return 100;
    }
  `;
  const ast = parse(code);
  assert.equal(ast.type, 'TranslationUnit');
  const fn = ast.body.find((n) => n.type === 'FunctionDeclaration');
  assert.ok(fn);

  const stmts = fn.body.body;
  const hasAwait = JSON.stringify(stmts).includes('CoAwaitExpression');
  const hasYield = JSON.stringify(stmts).includes('CoYieldExpression');
  const hasReturn = stmts.some((s) => s.type === 'CoReturnStatement');

  assert.ok(hasAwait, 'Expected CoAwaitExpression in AST');
  assert.ok(hasYield, 'Expected CoYieldExpression in AST');
  assert.ok(hasReturn, 'Expected CoReturnStatement in AST');
});

test('C-SEC-013 - detects dangling raw pointer after smart pointer reset', () => {
  const code = `
    #include <memory>
    void test_escape() {
        std::unique_ptr<int> p = std::make_unique<int>(10);
        int* raw = p.get();
        p.reset();
        *raw = 20;
    }
  `;
  const findings = manager.auditSource(code, 'test_escape.cpp');
  const match = findings.find((f) => f.ruleId === 'C-SEC-013');
  assert.ok(match, 'Expected C-SEC-013 finding');
  assert.ok(match.message.includes('reset'));
});

test('C-SEC-013 - detects uncaptured smart pointer release leak', () => {
  const code = `
    #include <memory>
    void leak_test() {
        std::unique_ptr<char> buf = std::make_unique<char>(256);
        buf.release();
    }
  `;
  const findings = manager.auditSource(code, 'leak_test.cpp');
  const match = findings.find((f) => f.ruleId === 'C-SEC-013');
  assert.ok(match, 'Expected C-SEC-013 finding');
  assert.ok(match.message.includes('release() without capturing'));
});

test('C-SEC-014 - detects use-after-move on member access and method calls', () => {
  const code = `
    #include <utility>
    #include <string>
    void test_move() {
        std::string s = "critical payload";
        std::string target = std::move(s);
        s.clear();
    }
  `;
  const findings = manager.auditSource(code, 'test_move.cpp');
  const match = findings.find((f) => f.ruleId === 'C-SEC-014');
  assert.ok(match, 'Expected C-SEC-014 finding');
  assert.ok(match.message.includes('std::move'));
});

test('C-SEC-014 - detects self-move assignment defect', () => {
  const code = `
    #include <utility>
    void test_self_move() {
        int x = 10;
        x = std::move(x);
    }
  `;
  const findings = manager.auditSource(code, 'test_self_move.cpp');
  const match = findings.find((f) => f.ruleId === 'C-SEC-014');
  assert.ok(match, 'Expected C-SEC-014 finding');
  assert.ok(match.title.includes('Self-Move'));
});

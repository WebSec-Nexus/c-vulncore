import test from 'node:test';
import assert from 'node:assert/strict';
import { parse, walk } from '../src/core/c_ast_parser.mjs';
import { MemoryTracker, PointerState } from '../src/core/memory_tracker.mjs';

test('CASTParser - parses function declarations and statements', () => {
  const code = `
    int add(int a, int b) {
        return a + b;
    }
  `;
  const ast = parse(code);
  assert.equal(ast.type, 'TranslationUnit');
  assert.equal(ast.body.length, 1);

  const fn = ast.body[0];
  assert.equal(fn.type, 'FunctionDeclaration');
  assert.equal(fn.name, 'add');
  assert.equal(fn.returnType, 'int');
  assert.equal(fn.params.length, 2);
  assert.equal(fn.params[0].name, 'a');
  assert.equal(fn.params[1].name, 'b');

  assert.equal(fn.body.type, 'CompoundStatement');
  assert.equal(fn.body.body.length, 1);
  assert.equal(fn.body.body[0].type, 'ReturnStatement');
});

test('CASTParser - parses struct definitions and member access', () => {
  const code = `
    struct User {
        int id;
        char name[64];
    };
    int main(void) {
        struct User u;
        u.id = 10;
        return 0;
    }
  `;
  const ast = parse(code);
  assert.equal(ast.body[0].type, 'StructDeclaration');
  assert.equal(ast.body[0].name, 'User');
});

test('MemoryTracker - tracks pointer allocation, free, and double free states', () => {
  const tracker = new MemoryTracker();
  tracker.declareVariable('p', 'char *');
  assert.equal(tracker.getState('p'), PointerState.UNINITIALIZED);

  tracker.markAllocated('p', { line: 10, size: 64 });
  assert.equal(tracker.getState('p'), PointerState.ALLOCATED);

  tracker.markFreed('p', 20);
  assert.equal(tracker.getState('p'), PointerState.FREED);

  // Second free should trigger DOUBLE_FREE finding
  tracker.markFreed('p', 25);
  assert.equal(tracker.findings.length, 1);
  assert.equal(tracker.findings[0].type, 'DOUBLE_FREE');
});

test('MemoryTracker - detects use-after-free on dereference', () => {
  const tracker = new MemoryTracker();
  tracker.markAllocated('session', { line: 5 });
  tracker.markFreed('session', 12);
  tracker.checkDereference('session', 15, 'member');

  assert.equal(tracker.findings.length, 1);
  assert.equal(tracker.findings[0].type, 'USE_AFTER_FREE');
});

test('CASTParser - parses function pointer declarations and ignores compiler attributes', () => {
  const code = `
    void (*handler)(int, void *);
    void __attribute__((noreturn)) fatal_abort(const char *msg);
    void __declspec(dllexport) api_export(void);
    struct __attribute__((packed)) NetHeader {
        uint16_t id;
    };
  `;
  const ast = parse(code);
  assert.equal(ast.type, 'TranslationUnit');
  const fnPtr = ast.body.find((n) => n.type === 'FunctionPointerDeclaration');
  assert.ok(fnPtr, 'Expected FunctionPointerDeclaration');
  assert.equal(fnPtr.name, 'handler');
  assert.equal(fnPtr.params.length, 2);

  const fatalFn = ast.body.find((n) => n.name === 'fatal_abort');
  assert.ok(fatalFn, 'Expected fatal_abort function prototype');

  const structNode = ast.body.find((n) => n.type === 'StructDeclaration');
  assert.ok(structNode, 'Expected NetHeader struct');
  assert.equal(structNode.name, 'NetHeader');
});

test('TaintEngine - propagates taint across assignments, binary ops, and casts', async () => {
  const { TaintEngine } = await import('../src/core/taint_engine.mjs');
  const engine = new TaintEngine();

  engine.markTainted('user_input', 'gets', 5);
  assert.ok(engine.isTainted('user_input'));
  assert.ok(!engine.isTainted('clean_var'));

  // Propagate to assignment
  engine.propagateAssignment('cmd_buf', {
    type: 'BinaryExpression',
    left: { type: 'Identifier', name: 'user_input' },
    right: { type: 'Literal', value: ' extra' },
  });
  assert.ok(engine.isTainted('cmd_buf'));

  // Sanitize
  engine.markSanitized('cmd_buf', 'realpath');
  assert.ok(!engine.isTainted('cmd_buf'));
});


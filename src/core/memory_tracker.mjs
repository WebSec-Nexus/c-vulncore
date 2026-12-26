// Enterprise C/C++ Pointer Lifecycle State Machine & Memory Flow Engine
// Zero external runtime dependencies - pure Node.js ESM

export const PointerState = Object.freeze({
  UNINITIALIZED: 'UNINITIALIZED',
  ALLOCATED: 'ALLOCATED',
  NULL_CHECKED: 'NULL_CHECKED',
  FREED: 'FREED',
  SAFE_NULL: 'SAFE_NULL',
  TAINTED_LENGTH: 'TAINTED_LENGTH',
  MOVED: 'MOVED',
  ESCAPED_RAW: 'ESCAPED_RAW',
});

export class MemoryTracker {
  constructor() {
    this.variables = new Map(); // varName -> { state, type, size, allocLine, freeLine, nullCheckedLine, reassignLine }
    this.events = []; // sequence of memory events
    this.findings = []; // memory flow defects detected
  }

  reset() {
    this.variables.clear();
    this.events = [];
    this.findings = [];
  }

  declareVariable(name, type, options = {}) {
    this.variables.set(name, {
      name,
      type,
      state: options.state || PointerState.UNINITIALIZED,
      size: options.size || null,
      allocLine: options.line || null,
      freeLine: null,
      nullCheckedLine: null,
      reassignLine: null,
      ...options,
    });
  }

  markAllocated(name, options = {}) {
    const existing = this.variables.get(name) || { name };
    existing.state = PointerState.ALLOCATED;
    existing.size = options.size || null;
    existing.allocLine = options.line || null;
    existing.freeLine = null;
    this.variables.set(name, existing);

    this.events.push({
      action: 'ALLOCATE',
      variable: name,
      line: options.line,
      details: options,
    });
  }

  markNullChecked(name, line) {
    const existing = this.variables.get(name);
    if (existing) {
      existing.nullCheckedLine = line;
      if (existing.state === PointerState.ALLOCATED) {
        existing.state = PointerState.NULL_CHECKED;
      }
    }
  }

  markFreed(name, line) {
    const existing = this.variables.get(name) || { name };

    if (existing.state === PointerState.FREED) {
      // Double Free detected!
      this.findings.push({
        type: 'DOUBLE_FREE',
        variable: name,
        line,
        prevFreeLine: existing.freeLine,
        message: `Pointer '${name}' was freed multiple times without reassignment (previously freed at line ${existing.freeLine}).`,
      });
    }

    existing.state = PointerState.FREED;
    existing.freeLine = line;
    this.variables.set(name, existing);

    this.events.push({
      action: 'FREE',
      variable: name,
      line,
    });
  }

  markReassigned(name, line, isNull = false) {
    const existing = this.variables.get(name) || { name };
    existing.state = isNull ? PointerState.SAFE_NULL : PointerState.ALLOCATED;
    existing.reassignLine = line;
    this.variables.set(name, existing);

    this.events.push({
      action: 'REASSIGN',
      variable: name,
      isNull,
      line,
    });
  }

  checkDereference(name, line, context = 'dereference') {
    const existing = this.variables.get(name);
    if (!existing) return;

    if (existing.state === PointerState.FREED) {
      // Use-After-Free detected!
      this.findings.push({
        type: 'USE_AFTER_FREE',
        variable: name,
        line,
        freeLine: existing.freeLine,
        context,
        message: `Use-After-Free: Pointer '${name}' was dereferenced at line ${line} after being freed at line ${existing.freeLine}.`,
      });
    } else if (
      existing.state === PointerState.ALLOCATED &&
      !existing.nullCheckedLine &&
      existing.allocLine &&
      line > existing.allocLine
    ) {
      // Null Pointer Dereference potential
      this.findings.push({
        type: 'NULL_DEREFERENCE',
        variable: name,
        line,
        allocLine: existing.allocLine,
        context,
        message: `Null Pointer Dereference: Pointer '${name}' allocated at line ${existing.allocLine} dereferenced without NULL check.`,
      });
    }
  }

  markMoved(name, line) {
    const existing = this.variables.get(name) || { name };
    existing.state = PointerState.MOVED;
    existing.movedLine = line;
    this.variables.set(name, existing);

    this.events.push({
      action: 'MOVE',
      variable: name,
      line,
    });
  }

  checkUseAfterMove(name, line, context = 'access') {
    const existing = this.variables.get(name);
    if (!existing) return;

    if (existing.state === PointerState.MOVED) {
      this.findings.push({
        type: 'USE_AFTER_MOVE',
        variable: name,
        line,
        movedLine: existing.movedLine,
        context,
        message: `Use-After-Move: Object '${name}' was accessed at line ${line} after being moved at line ${existing.movedLine}.`,
      });
    }
  }

  markRawEscaped(smartPtrName, rawPtrName, line) {
    const smart = this.variables.get(smartPtrName) || { name: smartPtrName };
    const raw = this.variables.get(rawPtrName) || { name: rawPtrName };

    raw.state = PointerState.ESCAPED_RAW;
    raw.ownerSmartPtr = smartPtrName;
    raw.escapedLine = line;
    this.variables.set(rawPtrName, raw);

    smart.escapedRaws = smart.escapedRaws || [];
    smart.escapedRaws.push(rawPtrName);
    this.variables.set(smartPtrName, smart);

    this.events.push({
      action: 'ESCAPE_RAW',
      smartPtr: smartPtrName,
      rawPtr: rawPtrName,
      line,
    });
  }

  markSmartPtrReset(smartPtrName, line) {
    const smart = this.variables.get(smartPtrName);
    if (smart) {
      smart.state = PointerState.SAFE_NULL;
      smart.resetLine = line;

      // Invalidate all raw pointers extracted from this smart pointer
      if (Array.isArray(smart.escapedRaws)) {
        for (const rawName of smart.escapedRaws) {
          const raw = this.variables.get(rawName);
          if (raw && raw.state === PointerState.ESCAPED_RAW) {
            raw.state = PointerState.FREED;
            raw.freeLine = line;
            raw.invalidatedByReset = true;
          }
        }
      }
    }

    this.events.push({
      action: 'SMART_PTR_RESET',
      variable: smartPtrName,
      line,
    });
  }

  getVariable(name) {
    return this.variables.get(name);
  }

  getState(name) {
    const v = this.variables.get(name);
    return v ? v.state : null;
  }
}

// Enterprise Inter-Procedural Call Graph & Reachability Engine
// Zero external runtime dependencies - pure Node.js ESM

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Standard entry point patterns for C/C++ applications, kernels, and daemons.
 */
const ENTRYPOINT_PATTERNS = {
  MAIN: /^(main|wmain|WinMain|wWinMain|DllMain)$/,
  KERNEL: /^(module_init|init_module|cleanup_module|__init|DriverEntry|sys_[a-zA-Z0-9_]+|__do_sys_[a-zA-Z0-9_]+)$/,
  NETWORK: /^(handle_client|process_request|on_message|on_packet|on_read|request_handler|server_loop|dispatch_connection)$/,
};

/**
 * Call site representation connecting a caller function to a callee function.
 */
export class CallSite {
  constructor({ caller, callee, line = 1, column = 1, file = 'anonymous.c', args = [] }) {
    this.caller = caller;
    this.callee = callee;
    this.line = line;
    this.column = column;
    this.file = file;
    this.args = args;
  }
}

/**
 * Call graph node representing a function definition or prototype.
 */
export class CallGraphNode {
  constructor({
    name,
    file = 'anonymous.c',
    line = 1,
    endLine = 1,
    returnType = 'void',
    params = [],
    isEntryPoint = false,
    entryPointType = null,
    isExported = true,
  }) {
    this.name = name;
    this.file = file;
    this.line = line;
    this.endLine = endLine;
    this.returnType = returnType;
    this.params = params;
    this.isEntryPoint = isEntryPoint;
    this.entryPointType = entryPointType;
    this.isExported = isExported;
    this.callees = []; // Outgoing CallSite objects
    this.callers = []; // Incoming CallSite objects
  }
}

/**
 * Inter-procedural Call Graph for C/C++ ASTs.
 */
export class CallGraph {
  constructor() {
    this.nodes = new Map(); // name -> CallGraphNode
    this.edges = []; // CallSite[]
    this.entryPoints = new Set(); // Set<string>
  }

  /**
   * Register a function node in the call graph.
   * @param {object} nodeData
   * @returns {CallGraphNode}
   */
  addFunction(nodeData) {
    const existing = this.nodes.get(nodeData.name);
    if (existing) {
      // Update metadata if existing was just a forward declaration / prototype
      if (nodeData.endLine > existing.endLine) {
        existing.endLine = nodeData.endLine;
      }
      if (nodeData.file && existing.file === 'anonymous.c') {
        existing.file = nodeData.file;
      }
      if (nodeData.isEntryPoint) {
        existing.isEntryPoint = true;
        existing.entryPointType = nodeData.entryPointType;
        this.entryPoints.add(existing.name);
      }
      return existing;
    }

    const node = new CallGraphNode(nodeData);
    this.nodes.set(node.name, node);
    if (node.isEntryPoint) {
      this.entryPoints.add(node.name);
    }
    return node;
  }

  /**
   * Register a call edge from caller to callee.
   * @param {string} caller
   * @param {string} callee
   * @param {object} siteData
   */
  addCall(caller, callee, siteData = {}) {
    const site = new CallSite({
      caller,
      callee,
      line: siteData.line || 1,
      column: siteData.column || 1,
      file: siteData.file || 'anonymous.c',
      args: siteData.args || [],
    });

    this.edges.push(site);

    let callerNode = this.nodes.get(caller);
    if (!callerNode) {
      callerNode = this.addFunction({ name: caller, file: site.file });
    }

    let calleeNode = this.nodes.get(callee);
    if (!calleeNode) {
      calleeNode = this.addFunction({ name: callee, file: site.file });
    }

    callerNode.callees.push(site);
    calleeNode.callers.push(site);
  }

  /**
   * Retrieve node by function name.
   * @param {string} name
   * @returns {CallGraphNode|undefined}
   */
  getNode(name) {
    return this.nodes.get(name);
  }

  /**
   * Find function enclosing a specific file and line number.
   * @param {string} file
   * @param {number} line
   * @returns {CallGraphNode|null}
   */
  getFunctionAt(file, line) {
    let bestMatch = null;
    let minSpan = Infinity;

    for (const node of this.nodes.values()) {
      const matchFile = !file || node.file === file || node.file.endsWith(file) || file.endsWith(node.file);
      if (matchFile && line >= node.line && line <= node.endLine) {
        const span = node.endLine - node.line;
        if (span < minSpan) {
          minSpan = span;
          bestMatch = node;
        }
      }
    }

    return bestMatch;
  }

  /**
   * Build call graph from a single C/C++ AST.
   * @param {object} ast
   * @param {string} filePath
   * @param {string} source
   */
  buildFromAST(ast, filePath = 'anonymous.c', source = '') {
    if (!ast) return;

    const functions = [];

    // Step 1: Collect all function definitions and calculate line spans
    walk(ast, {
      enter(node) {
        if (node.type === 'FunctionDeclaration') {
          let maxLine = node.line;
          walk(node, {
            enter(child) {
              if (child.line && child.line > maxLine) {
                maxLine = child.line;
              }
            },
          });

          // Detect entry points
          let isEntryPoint = false;
          let entryPointType = null;

          if (ENTRYPOINT_PATTERNS.MAIN.test(node.name)) {
            isEntryPoint = true;
            entryPointType = 'MAIN';
          } else if (ENTRYPOINT_PATTERNS.KERNEL.test(node.name) || /SEC\s*\(/i.test(source)) {
            isEntryPoint = true;
            entryPointType = 'KERNEL';
          } else if (ENTRYPOINT_PATTERNS.NETWORK.test(node.name)) {
            isEntryPoint = true;
            entryPointType = 'NETWORK';
          }

          functions.push({
            name: node.name,
            file: filePath,
            line: node.line,
            endLine: Math.max(maxLine, node.line + 1),
            returnType: node.returnType || 'void',
            params: node.params || [],
            isEntryPoint,
            entryPointType,
            isExported: true,
            astNode: node,
          });
        }
      },
    });

    // Step 2: Register function nodes
    for (const fn of functions) {
      this.addFunction(fn);
    }

    // Step 3: Extract call expressions within each function body
    for (const fn of functions) {
      walk(fn.astNode.body, {
        enter: (node) => {
          if (node.type === 'CallExpression') {
            let calleeName = null;
            if (node.callee.type === 'Identifier') {
              calleeName = node.callee.name;
            } else if (node.callee.type === 'MemberExpression' && node.callee.property) {
              calleeName = node.callee.property.name || String(node.callee.property);
            }

            if (calleeName) {
              this.addCall(fn.name, calleeName, {
                line: node.line,
                file: filePath,
                args: node.args || [],
              });
            }
          }
        },
      });
    }

    // Step 4: Fallback entry points (any function with 0 callers if no main exists)
    if (this.entryPoints.size === 0 && functions.length > 0) {
      for (const fn of functions) {
        const node = this.nodes.get(fn.name);
        if (node && node.callers.length === 0) {
          node.isEntryPoint = true;
          node.entryPointType = 'ROOT';
          this.entryPoints.add(fn.name);
        }
      }
    }
  }

  /**
   * Compute reachability and shortest call path from entry points to a target function.
   * Uses Breadth-First Search (BFS) backward through the caller graph to find the shortest path.
   * @param {string} targetFuncName
   * @param {number} maxDepth
   * @returns {object} Reachability report
   */
  computeReachability(targetFuncName, maxDepth = 20) {
    const targetNode = this.nodes.get(targetFuncName);

    if (!targetNode) {
      return {
        target: targetFuncName,
        status: 'UNKNOWN_SYMBOL',
        reachable: false,
        depth: -1,
        path: [],
        entryPoint: null,
        entryPointType: null,
        callChainsCount: 0,
      };
    }

    // Direct entry point check
    if (targetNode.isEntryPoint || this.entryPoints.has(targetFuncName)) {
      return {
        target: targetFuncName,
        status: 'DIRECT_ENTRYPOINT',
        reachable: true,
        depth: 0,
        path: [{ function: targetFuncName, file: targetNode.file, line: targetNode.line }],
        entryPoint: targetFuncName,
        entryPointType: targetNode.entryPointType || 'MAIN',
        callChainsCount: 1,
      };
    }

    // If zero callers and not an entry point, it is dead code
    if (targetNode.callers.length === 0) {
      return {
        target: targetFuncName,
        status: 'UNREACHABLE_DEAD_CODE',
        reachable: false,
        depth: -1,
        path: [],
        entryPoint: null,
        entryPointType: null,
        callChainsCount: 0,
      };
    }

    // BFS Queue to find shortest reachability path from any entry point
    // Queue stores: { currentName: string, path: Array<{function, file, line}>, visited: Set<string> }
    const queue = [];
    const visitedGlobal = new Set([targetFuncName]);

    for (const callSite of targetNode.callers) {
      const hop = { function: targetFuncName, file: callSite.file, line: callSite.line };
      queue.push({
        currentName: callSite.caller,
        path: [hop],
        visited: new Set([targetFuncName, callSite.caller]),
      });
    }

    let shortestPath = null;
    let reachingEntryPoint = null;
    let reachingType = null;
    let totalChains = 0;

    while (queue.length > 0) {
      const { currentName, path: curPath, visited } = queue.shift();
      const currentNode = this.nodes.get(currentName);

      if (!currentNode) continue;

      // Check if current node is an entry point
      if (currentNode.isEntryPoint || this.entryPoints.has(currentName)) {
        totalChains++;
        if (!shortestPath || curPath.length + 1 < shortestPath.length) {
          shortestPath = [
            { function: currentName, file: currentNode.file, line: currentNode.line },
            ...curPath,
          ];
          reachingEntryPoint = currentName;
          reachingType = currentNode.entryPointType || 'ROOT';
        }
        continue;
      }

      if (curPath.length >= maxDepth) continue;

      for (const callSite of currentNode.callers) {
        if (!visited.has(callSite.caller)) {
          const nextVisited = new Set(visited);
          nextVisited.add(callSite.caller);
          const nextHop = { function: currentName, file: callSite.file, line: callSite.line };
          queue.push({
            currentName: callSite.caller,
            path: [nextHop, ...curPath],
            visited: nextVisited,
          });
        }
      }
    }

    if (shortestPath) {
      const depth = shortestPath.length - 1;
      const status = reachingType === 'ROOT' ? 'TRANSITIVE_REACHABLE' : 'ENTRYPOINT_REACHABLE';

      return {
        target: targetFuncName,
        status,
        reachable: true,
        depth,
        path: shortestPath,
        entryPoint: reachingEntryPoint,
        entryPointType: reachingType,
        callChainsCount: totalChains,
      };
    }

    // If callers exist but no path leads back to any entry point (isolated subgraph)
    return {
      target: targetFuncName,
      status: 'LOCAL_ONLY',
      reachable: false,
      depth: -1,
      path: [],
      entryPoint: null,
      entryPointType: null,
      callChainsCount: 0,
    };
  }

  /**
   * Format call graph as ASCII text representation.
   * @returns {string}
   */
  toAsciiGraph() {
    const lines = [];
    lines.push('=== [Call Graph & Entry Point Hierarchy] ===');

    if (this.entryPoints.size === 0) {
      lines.push('  (No entry points detected)');
      return lines.join('\n');
    }

    for (const ep of this.entryPoints) {
      const node = this.nodes.get(ep);
      const epType = node?.entryPointType || 'ENTRY';
      lines.push(`  [${epType}] ${ep} (${node?.file || '?'}:${node?.line || 1})`);
      this._printCalleeSubtree(ep, '    ', lines, new Set([ep]), 0, 4);
    }

    return lines.join('\n');
  }

  _printCalleeSubtree(funcName, indent, lines, visited, depth, maxDepth) {
    if (depth >= maxDepth) return;
    const node = this.nodes.get(funcName);
    if (!node || node.callees.length === 0) return;

    for (let i = 0; i < node.callees.length; i++) {
      const site = node.callees[i];
      const isLast = i === node.callees.length - 1;
      const branch = isLast ? '└── ' : '├── ';
      const nextIndent = indent + (isLast ? '    ' : '│   ');

      if (visited.has(site.callee)) {
        lines.push(`${indent}${branch}${site.callee} [cycle/recurse]`);
      } else {
        lines.push(`${indent}${branch}${site.callee} (line ${site.line})`);
        const nextVisited = new Set(visited);
        nextVisited.add(site.callee);
        this._printCalleeSubtree(site.callee, nextIndent, lines, nextVisited, depth + 1, maxDepth);
      }
    }
  }

  /**
   * Serialize call graph to JSON structure.
   * @returns {object}
   */
  toJSON() {
    const nodes = [];
    for (const n of this.nodes.values()) {
      nodes.push({
        name: n.name,
        file: n.file,
        line: n.line,
        endLine: n.endLine,
        returnType: n.returnType,
        isEntryPoint: n.isEntryPoint,
        entryPointType: n.entryPointType,
        calleesCount: n.callees.length,
        callersCount: n.callers.length,
      });
    }

    return {
      totalFunctions: this.nodes.size,
      totalCalls: this.edges.length,
      entryPoints: Array.from(this.entryPoints),
      nodes,
      edges: this.edges.map((e) => ({
        caller: e.caller,
        callee: e.callee,
        line: e.line,
        file: e.file,
      })),
    };
  }
}

/**
 * Convenience helper to build a CallGraph from an AST.
 * @param {object} ast
 * @param {string} filePath
 * @param {string} source
 * @returns {CallGraph}
 */
export function buildCallGraphFromAST(ast, filePath = 'anonymous.c', source = '') {
  const cg = new CallGraph();
  cg.buildFromAST(ast, filePath, source);
  return cg;
}

/**
 * Convenience helper to build a project-wide CallGraph from multiple files.
 * @param {Array<{ast: object, filePath: string, source: string}>} files
 * @returns {CallGraph}
 */
export function buildProjectCallGraph(files = []) {
  const cg = new CallGraph();
  for (const f of files) {
    cg.buildFromAST(f.ast, f.filePath, f.source);
  }
  return cg;
}

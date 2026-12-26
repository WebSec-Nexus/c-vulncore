// Clang / CMake compile_commands.json Compilation Database Parser & Runner
// Zero external runtime dependencies - pure Node.js ESM

import fs from 'node:fs';
import path from 'node:path';

export function parseCompileCommands(filePathOrContent) {
  let rawJson = '';
  if (typeof filePathOrContent === 'string') {
    if (fs.existsSync(filePathOrContent)) {
      rawJson = fs.readFileSync(filePathOrContent, 'utf8');
    } else {
      rawJson = filePathOrContent;
    }
  } else if (Buffer.isBuffer(filePathOrContent)) {
    rawJson = filePathOrContent.toString('utf8');
  } else if (Array.isArray(filePathOrContent)) {
    return filePathOrContent;
  }

  try {
    const data = JSON.parse(rawJson);
    if (!Array.isArray(data)) {
      throw new Error('compile_commands.json must be a JSON array of compilation commands.');
    }
    return data;
  } catch (err) {
    throw new Error(`Failed to parse compile_commands.json: ${err.message}`);
  }
}

export function tokenizeCommand(cmdStr) {
  const tokens = [];
  let cur = '';
  let inQuotes = false;
  let quoteChar = '';

  for (let i = 0; i < cmdStr.length; i++) {
    const ch = cmdStr[i];

    if (inQuotes) {
      if (ch === quoteChar) {
        inQuotes = false;
      } else if (ch === '\\' && i + 1 < cmdStr.length) {
        cur += cmdStr[++i];
      } else {
        cur += ch;
      }
    } else {
      if (ch === '"' || ch === "'") {
        inQuotes = true;
        quoteChar = ch;
      } else if (/\s/.test(ch)) {
        if (cur.length > 0) {
          tokens.push(cur);
          cur = '';
        }
      } else {
        cur += ch;
      }
    }
  }
  if (cur.length > 0) {
    tokens.push(cur);
  }
  return tokens;
}

export function extractCompilerFlags(entry) {
  let args = [];
  if (Array.isArray(entry.arguments)) {
    args = entry.arguments;
  } else if (typeof entry.command === 'string') {
    args = tokenizeCommand(entry.command);
  }

  const baseDir = entry.directory || process.cwd();
  const defines = new Map();
  const undefines = new Set();
  const includeDirs = [];
  const flags = [];
  let standard = null;
  const sources = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];

    // Skip compiler binary
    if (i === 0 && !arg.startsWith('-') && !arg.startsWith('/')) {
      continue;
    }

    // Macro Definition: -DNAME=VAL, -DNAME, /DNAME
    if (arg.startsWith('-D') || arg.startsWith('/D')) {
      let rest = arg.slice(2);
      if (!rest && i + 1 < args.length && !args[i + 1].startsWith('-')) {
        rest = args[++i];
      }
      if (rest) {
        const eqIdx = rest.indexOf('=');
        if (eqIdx !== -1) {
          defines.set(rest.slice(0, eqIdx), rest.slice(eqIdx + 1));
        } else {
          defines.set(rest, '1');
        }
      }
      continue;
    }

    // Macro Undefinition: -UNAME
    if (arg.startsWith('-U')) {
      let rest = arg.slice(2);
      if (!rest && i + 1 < args.length) {
        rest = args[++i];
      }
      if (rest) undefines.add(rest);
      continue;
    }

    // Include directories: -I<dir>, -I <dir>, -isystem <dir>, /I<dir>
    if (arg === '-I' || arg === '/I' || arg === '-isystem' || arg === '-iquote') {
      if (i + 1 < args.length) {
        const inc = args[++i];
        includeDirs.push(path.isAbsolute(inc) ? inc : path.resolve(baseDir, inc));
      }
      continue;
    }
    if (arg.startsWith('-I') || arg.startsWith('/I')) {
      const inc = arg.slice(2);
      includeDirs.push(path.isAbsolute(inc) ? inc : path.resolve(baseDir, inc));
      continue;
    }

    // C/C++ Standard: -std=c11, -std=c++20
    if (arg.startsWith('-std=')) {
      standard = arg.slice(5);
      continue;
    }

    // Source files (.c, .cpp, .cc, .cxx)
    if (!arg.startsWith('-') && !arg.startsWith('/')) {
      const ext = path.extname(arg).toLowerCase();
      if (['.c', '.cpp', '.cc', '.cxx', '.h', '.hpp'].includes(ext)) {
        sources.push(path.isAbsolute(arg) ? arg : path.resolve(baseDir, arg));
      }
    } else {
      flags.push(arg);
    }
  }

  // Resolve target file from entry
  let targetFile = entry.file || null;
  if (targetFile && !path.isAbsolute(targetFile)) {
    targetFile = path.resolve(baseDir, targetFile);
  }

  return {
    directory: baseDir,
    file: targetFile,
    defines,
    undefines,
    includeDirs,
    standard,
    flags,
    sources,
    output: entry.output || null,
  };
}

export function auditCompileCommands(compileCommandsPath, ruleManager, options = {}) {
  const entries = parseCompileCommands(compileCommandsPath);
  const allFindings = [];
  const processedFiles = new Set();
  const ccDir = path.dirname(path.resolve(compileCommandsPath));

  for (const entry of entries) {
    const parsed = extractCompilerFlags(entry);
    let target = parsed.file;

    if (!target || !fs.existsSync(target)) {
      if (entry.file && fs.existsSync(path.resolve(ccDir, entry.file))) {
        target = path.resolve(ccDir, entry.file);
      } else if (entry.file && fs.existsSync(path.resolve(process.cwd(), entry.file))) {
        target = path.resolve(process.cwd(), entry.file);
      }
    }

    if (!target || !fs.existsSync(target) || processedFiles.has(target)) {
      continue;
    }
    processedFiles.add(target);

    try {
      const source = fs.readFileSync(target, 'utf8');
      const findings = ruleManager.auditSource(source, target);
      for (const finding of findings) {
        allFindings.push({
          ...finding,
          compilationDirectory: parsed.directory,
          compilerStandard: parsed.standard,
        });
      }
    } catch (err) {
      if (options.verbose) {
        console.error(`[Warning] Could not audit ${target}: ${err.message}`);
      }
    }
  }

  return {
    totalUnits: entries.length,
    auditedFiles: processedFiles.size,
    findings: allFindings,
  };
}

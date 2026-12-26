// Enterprise CMake Manifest Parser (CMakeLists.txt, *.cmake)
// Zero external runtime dependencies - pure Node.js ESM

export function parseCMake(content, filePath = 'CMakeLists.txt') {
  const dependencies = [];
  const variables = new Map();

  // Extract set(VAR "VAL") or set(VAR VAL)
  const setMatches = content.matchAll(/set\s*\(\s*([a-zA-Z0-9_]+)\s+["']?([^"')\s]+)["']?\s*\)/gi);
  for (const m of setMatches) {
    variables.set(m[1], m[2]);
  }

  function resolveVal(val) {
    if (!val) return '';
    const clean = val.replace(/^["']|["']$/g, '').trim();
    const varMatch = clean.match(/^\$\{([a-zA-Z0-9_]+)\}$/);
    if (varMatch && variables.has(varMatch[1])) {
      return variables.get(varMatch[1]);
    }
    return clean;
  }

  // Match FetchContent_Declare(pkg ... GIT_TAG ...) bounded within parentheses
  const fetchMatches = content.matchAll(
    /FetchContent_Declare\s*\(\s*([a-zA-Z0-9_\-]+)[^)]*?GIT_TAG\s+["']?([vV0-9._a-zA-Z${}-]+)["']?/gi
  );
  for (const match of fetchMatches) {
    const rawTag = resolveVal(match[2]);
    const version = rawTag.replace(/^[vV]/, '');
    dependencies.push({
      name: match[1].toLowerCase(),
      version,
      rawVersion: rawTag,
      manifest: filePath,
      method: 'FetchContent',
    });
  }

  // Match find_package(pkg X.Y.Z ...) with optional quotes or variables
  const findMatches = content.matchAll(
    /find_package\s*\(\s*([a-zA-Z0-9_\-]+)\s+["']?([0-9.]+|\$\{[a-zA-Z0-9_]+\})["']?/gi
  );
  for (const match of findMatches) {
    const ver = resolveVal(match[2]);
    dependencies.push({
      name: match[1].toLowerCase(),
      version: ver,
      rawVersion: ver,
      manifest: filePath,
      method: 'find_package',
    });
  }

  return dependencies;
}

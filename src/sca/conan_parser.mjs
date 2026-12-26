// Enterprise Conan Manifest & Lockfile Parser (conanfile.txt, conan.lock)
// Zero external runtime dependencies - pure Node.js ESM

export function parseConanFile(content, filePath = 'conanfile.txt') {
  const dependencies = [];
  const lines = content.split(/\r?\n/);
  let inRequires = false;

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const line = lines[i].trim();

    if (line.startsWith('#') || !line) continue;

    if (line.startsWith('[') && line.endsWith(']')) {
      inRequires = line.toLowerCase() === '[requires]';
      continue;
    }

    if (inRequires) {
      // Format: name/version or name/version@user/channel
      const match = line.match(/^([a-zA-Z0-9_\-]+)\/([^\s@#]+)/);
      if (match) {
        dependencies.push({
          name: match[1].toLowerCase(),
          version: match[2],
          rawVersion: match[2],
          line: lineNum,
          manifest: filePath,
        });
      }
    }
  }

  return dependencies;
}

export function parseConanLock(content, filePath = 'conan.lock') {
  const dependencies = [];
  try {
    const json = typeof content === 'string' ? JSON.parse(content) : content;

    // Conan 2.0 graph_lock format
    if (json.graph_lock && Array.isArray(json.graph_lock.nodes)) {
      for (const node of json.graph_lock.nodes) {
        if (node.ref) {
          const match = node.ref.match(/^([a-zA-Z0-9_\-]+)\/([^\s@#]+)/);
          if (match) {
            dependencies.push({
              name: match[1].toLowerCase(),
              version: match[2],
              rawVersion: match[2],
              manifest: filePath,
            });
          }
        }
      }
    }

    // Conan 1.x format
    if (Array.isArray(json.requires)) {
      for (const req of json.requires) {
        const match = String(req).match(/^([a-zA-Z0-9_\-]+)\/([^\s@#]+)/);
        if (match) {
          dependencies.push({
            name: match[1].toLowerCase(),
            version: match[2],
            rawVersion: match[2],
            manifest: filePath,
          });
        }
      }
    }
  } catch {}

  return dependencies;
}

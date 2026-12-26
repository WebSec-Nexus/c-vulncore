// Enterprise vcpkg.json Manifest Parser
// Zero external runtime dependencies - pure Node.js ESM

export function parseVcpkg(content, filePath = 'vcpkg.json') {
  const dependencies = [];
  try {
    const json = typeof content === 'string' ? JSON.parse(content) : content;

    // Direct dependencies
    if (Array.isArray(json.dependencies)) {
      for (const dep of json.dependencies) {
        if (typeof dep === 'string') {
          dependencies.push({
            name: dep.toLowerCase(),
            version: '*',
            rawVersion: '*',
            manifest: filePath,
          });
        } else if (dep && typeof dep === 'object' && dep.name) {
          const ver = dep['version>='] || dep.version || '*';
          dependencies.push({
            name: String(dep.name).toLowerCase(),
            version: ver,
            rawVersion: ver,
            manifest: filePath,
          });
        }
      }
    }

    // Version overrides
    if (Array.isArray(json.overrides)) {
      for (const ov of json.overrides) {
        if (ov && ov.name && ov.version) {
          const idx = dependencies.findIndex((d) => d.name === String(ov.name).toLowerCase());
          if (idx >= 0) {
            dependencies[idx].version = ov.version;
            dependencies[idx].isOverridden = true;
          } else {
            dependencies.push({
              name: String(ov.name).toLowerCase(),
              version: ov.version,
              rawVersion: ov.version,
              isOverridden: true,
              manifest: filePath,
            });
          }
        }
      }
    }
  } catch (err) {
    // Malformed JSON fallback
  }

  return dependencies;
}

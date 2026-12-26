// Enterprise C/C++ Supply Chain (SCA) Engine
// Zero external runtime dependencies - pure Node.js ESM

import fs from 'node:fs';
import path from 'node:path';
import { parseVcpkg } from './vcpkg_parser.mjs';
import { parseConanFile, parseConanLock } from './conan_parser.mjs';
import { parseCMake } from './cmake_parser.mjs';
import { satisfies } from './c_semver.mjs';
import { CVE_CATALOG } from './cve_catalog.mjs';

export class ScaEngine {
  constructor(options = {}) {
    this.options = options;
    this.catalog = options.catalog || CVE_CATALOG;
  }

  scanManifestFile(filePath) {
    const baseName = path.basename(filePath).toLowerCase();
    const content = fs.readFileSync(filePath, 'utf8');

    if (baseName === 'vcpkg.json') {
      return this.auditDependencies(parseVcpkg(content, filePath));
    }
    if (baseName === 'conanfile.txt') {
      return this.auditDependencies(parseConanFile(content, filePath));
    }
    if (baseName === 'conan.lock') {
      return this.auditDependencies(parseConanLock(content, filePath));
    }
    if (baseName === 'cmakelists.txt' || baseName.endsWith('.cmake')) {
      return this.auditDependencies(parseCMake(content, filePath));
    }

    return [];
  }

  auditDependencies(deps) {
    const findings = [];

    for (const dep of deps) {
      const cves = this.catalog.filter(
        (entry) => entry.package.toLowerCase() === dep.name.toLowerCase()
      );

      for (const entry of cves) {
        const isVuln = entry.vulnerableRanges.some((range) =>
          satisfies(dep.version, range)
        );

        if (isVuln) {
          findings.push({
            ruleId: 'C-SCA-001',
            type: 'VulnerableDependency',
            cve: entry.cve,
            package: dep.name,
            installedVersion: dep.version,
            fixedVersion: entry.fixedVersion,
            title: entry.title,
            description: entry.description,
            cwe: entry.cwe,
            cvss: entry.cvss,
            manifest: dep.manifest,
            line: dep.line || 1,
            owasp: 'A03:2026 - Software Supply Chain Failures',
          });
        }
      }
    }

    return findings;
  }

  scanDirectory(dirPath) {
    const manifestFiles = [];
    const walk = (d) => {
      for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
        if (ent.isDirectory()) {
          if (ent.name !== 'node_modules' && ent.name !== '.git' && ent.name !== 'build') {
            walk(path.join(d, ent.name));
          }
        } else if (ent.isFile()) {
          const lower = ent.name.toLowerCase();
          if (
            lower === 'vcpkg.json' ||
            lower === 'conanfile.txt' ||
            lower === 'conan.lock' ||
            lower === 'cmakelists.txt'
          ) {
            manifestFiles.push(path.join(d, ent.name));
          }
        }
      }
    };

    if (fs.existsSync(dirPath)) {
      walk(dirPath);
    }

    const allFindings = [];
    for (const mf of manifestFiles) {
      allFindings.push(...this.scanManifestFile(mf));
    }
    return allFindings;
  }
}

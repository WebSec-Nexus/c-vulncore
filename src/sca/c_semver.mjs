// Enterprise SemVer 2.0.0 Evaluator for C/C++ Package Manifests
// Zero external runtime dependencies - pure Node.js ESM

export class CSemVer {
  constructor(versionString) {
    this.raw = String(versionString || '').trim();
    this.parsed = this.parseVersion(this.raw);
  }

  parseVersion(v) {
    const clean = v.replace(/^[vV]/, '').trim();
    const m = clean.match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?([a-zA-Z]+)?(?:[.\-]([a-zA-Z0-9]+))?(?:[+\-]([a-zA-Z0-9.\-_]+))?$/);
    if (!m) {
      const digits = clean.match(/\d+/g) || ['0'];
      return {
        major: parseInt(digits[0] || '0', 10),
        minor: parseInt(digits[1] || '0', 10),
        patch: parseInt(digits[2] || '0', 10),
        letter: '',
        prerelease: '',
        build: '',
      };
    }

    return {
      major: parseInt(m[1] || '0', 10),
      minor: parseInt(m[2] || '0', 10),
      patch: parseInt(m[3] || '0', 10),
      letter: m[4] || '',
      prerelease: m[5] || '',
      build: m[6] || '',
    };
  }

  compare(other) {
    const o = other instanceof CSemVer ? other : new CSemVer(other);
    if (this.parsed.major !== o.parsed.major) {
      return this.parsed.major > o.parsed.major ? 1 : -1;
    }
    if (this.parsed.minor !== o.parsed.minor) {
      return this.parsed.minor > o.parsed.minor ? 1 : -1;
    }
    if (this.parsed.patch !== o.parsed.patch) {
      return this.parsed.patch > o.parsed.patch ? 1 : -1;
    }
    if (this.parsed.letter !== o.parsed.letter) {
      return this.parsed.letter > o.parsed.letter ? 1 : -1;
    }
    if (this.parsed.prerelease !== o.parsed.prerelease) {
      return this.parsed.prerelease > o.parsed.prerelease ? 1 : -1;
    }
    return 0;
  }

  satisfies(rangeString) {
    const clauses = rangeString.trim().split(/\s+/);
    return clauses.every((clause) => this.evalClause(clause));
  }

  evalClause(clause) {
    if (!clause || clause === '*') return true;

    if (clause.startsWith('<=')) {
      const target = new CSemVer(clause.slice(2));
      return this.compare(target) <= 0;
    }
    if (clause.startsWith('>=')) {
      const target = new CSemVer(clause.slice(2));
      return this.compare(target) >= 0;
    }
    if (clause.startsWith('<')) {
      const target = new CSemVer(clause.slice(1));
      return this.compare(target) < 0;
    }
    if (clause.startsWith('>')) {
      const target = new CSemVer(clause.slice(1));
      return this.compare(target) > 0;
    }
    if (clause.startsWith('=')) {
      const target = new CSemVer(clause.slice(1));
      return this.compare(target) === 0;
    }
    if (clause.startsWith('^')) {
      const target = new CSemVer(clause.slice(1));
      if (this.compare(target) < 0) return false;
      return this.parsed.major === target.parsed.major;
    }
    if (clause.startsWith('~')) {
      const target = new CSemVer(clause.slice(1));
      if (this.compare(target) < 0) return false;
      return (
        this.parsed.major === target.parsed.major &&
        this.parsed.minor === target.parsed.minor
      );
    }

    const target = new CSemVer(clause);
    return this.compare(target) === 0;
  }
}

export function satisfies(version, range) {
  const v = new CSemVer(version);
  return v.satisfies(range);
}

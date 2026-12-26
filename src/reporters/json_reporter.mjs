// Machine-Readable JSON Security Reporter
// Zero external runtime dependencies - pure Node.js ESM

export function formatJsonReport(findings, metadata = {}) {
  const severities = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };

  for (const f of findings) {
    const sev = f.cvss?.severity || f.severity || 'MEDIUM';
    if (severities[sev] !== undefined) severities[sev]++;
  }

  const output = {
    schemaVersion: '1.0.0',
    engine: 'c-vulncore',
    version: '1.0.0',
    generatedAt: new Date().toISOString(),
    summary: {
      total: findings.length,
      critical: severities.CRITICAL,
      high: severities.HIGH,
      medium: severities.MEDIUM,
      low: severities.LOW,
      ...metadata,
    },
    findings,
  };

  return JSON.stringify(output, null, 2);
}

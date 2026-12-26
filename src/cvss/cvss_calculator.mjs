// Enterprise FIRST.org CVSS v3.1 Exact Mathematical Scoring Engine
// Zero external runtime dependencies - pure Node.js ESM

export const AV_METRICS = { N: 0.85, A: 0.62, L: 0.55, P: 0.20 };
export const AC_METRICS = { L: 0.77, H: 0.44 };
export const PR_METRICS_U = { N: 0.85, L: 0.62, H: 0.27 };
export const PR_METRICS_C = { N: 0.85, L: 0.68, H: 0.50 };
export const UI_METRICS = { N: 0.85, R: 0.62 };
export const CIA_METRICS = { H: 0.56, L: 0.22, N: 0.0 };

export function cvssRoundUp(input) {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function calculateCvss31(metrics) {
  const {
    av = 'N',
    ac = 'L',
    pr = 'N',
    ui = 'N',
    s = 'U',
    c = 'H',
    i = 'H',
    a = 'H',
  } = metrics;

  const avVal = AV_METRICS[av.toUpperCase()] ?? 0.85;
  const acVal = AC_METRICS[ac.toUpperCase()] ?? 0.77;
  const isScopeChanged = s.toUpperCase() === 'C';
  const prVal = isScopeChanged
    ? (PR_METRICS_C[pr.toUpperCase()] ?? 0.85)
    : (PR_METRICS_U[pr.toUpperCase()] ?? 0.85);
  const uiVal = UI_METRICS[ui.toUpperCase()] ?? 0.85;

  const cVal = CIA_METRICS[c.toUpperCase()] ?? 0.0;
  const iVal = CIA_METRICS[i.toUpperCase()] ?? 0.0;
  const aVal = CIA_METRICS[a.toUpperCase()] ?? 0.0;

  const iss = 1 - (1 - cVal) * (1 - iVal) * (1 - aVal);
  let impact = 0;

  if (isScopeChanged) {
    impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  } else {
    impact = 6.42 * iss;
  }

  const exploitability = 8.22 * avVal * acVal * prVal * uiVal;

  let baseScore = 0;
  if (impact <= 0) {
    baseScore = 0.0;
  } else if (!isScopeChanged) {
    baseScore = cvssRoundUp(Math.min(impact + exploitability, 10));
  } else {
    baseScore = cvssRoundUp(Math.min(1.08 * (impact + exploitability), 10));
  }

  // Exact clamp to 1 decimal place
  baseScore = Math.max(0.0, Math.min(10.0, Math.round(baseScore * 10) / 10));

  let severity = 'NONE';
  if (baseScore >= 9.0) severity = 'CRITICAL';
  else if (baseScore >= 7.0) severity = 'HIGH';
  else if (baseScore >= 4.0) severity = 'MEDIUM';
  else if (baseScore >= 0.1) severity = 'LOW';

  const vectorString = `CVSS:3.1/AV:${av}/AC:${ac}/PR:${pr}/UI:${ui}/S:${s}/C:${c}/I:${i}/A:${a}`;

  return {
    score: baseScore,
    severity,
    vectorString,
    iss: Math.round(iss * 1000) / 1000,
    impact: Math.round(impact * 1000) / 1000,
    exploitability: Math.round(exploitability * 1000) / 1000,
  };
}

export function parseVectorString(vectorStr) {
  const parts = vectorStr.replace(/^CVSS:3\.1\//, '').split('/');
  const metrics = {};
  for (const part of parts) {
    const [key, val] = part.split(':');
    if (key && val) {
      metrics[key.toLowerCase()] = val;
    }
  }
  return calculateCvss31(metrics);
}

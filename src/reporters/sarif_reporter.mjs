// OASIS SARIF 2.1.0 Security Reporter (GitHub Code Scanning Compliant)
// Zero external runtime dependencies - pure Node.js ESM

export function formatSarifReport(findings) {
  const rulesMap = new Map();
  const results = [];

  for (const f of findings) {
    const ruleId = f.ruleId || f.cve;
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: (f.title || ruleId).replace(/[^a-zA-Z0-9_-]/g, ''),
        shortDescription: {
          text: f.title || ruleId,
        },
        fullDescription: {
          text: f.message || f.description || f.title || ruleId,
        },
        defaultConfiguration: {
          level: mapSeverityToSarifLevel(f.cvss?.severity || f.severity),
        },
        properties: {
          cwe: f.cwe ? [f.cwe] : [],
          owasp: f.owasp || '',
          cvssScore: f.cvss?.score || null,
        },
      });
    }

    const filePath = (f.file || 'main.c').replace(/\\/g, '/');
    const lineNum = Math.max(1, f.line || 1);

    const resultObj = {
      ruleId,
      level: mapSeverityToSarifLevel(f.cvss?.severity || f.severity),
      message: {
        text: f.message || f.description || f.title,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: filePath,
              uriBaseId: '%SRCROOT%',
            },
            region: {
              startLine: lineNum,
              startColumn: 1,
            },
          },
        },
      ],
    };

    // Attach SARIF codeFlows when reachability call path is available
    if (f.reachability?.path && f.reachability.path.length > 0) {
      const threadFlowLocations = f.reachability.path.map((hop, idx) => ({
        location: {
          physicalLocation: {
            artifactLocation: {
              uri: (hop.file || filePath).replace(/\\/g, '/'),
              uriBaseId: '%SRCROOT%',
            },
            region: {
              startLine: Math.max(1, hop.line || 1),
              startColumn: 1,
            },
          },
          message: {
            text: `Step ${idx + 1}: Call through '${hop.function}()'`,
          },
        },
        nestingLevel: idx,
        executionOrder: idx + 1,
      }));

      resultObj.codeFlows = [
        {
          message: {
            text: `Inter-procedural reachability chain from entry point '${f.reachability.entryPoint || 'root'}' to vulnerability sink`,
          },
          threadFlows: [
            {
              locations: threadFlowLocations,
            },
          ],
        },
      ];
    }

    // Attach exploitability & triage & cross-verification & formal & fuzzing metadata to SARIF properties
    if (f.triage || f.exploitability || f.crossVerification || f.formalVerification || f.sanitizerVerdict || f.fuzzCorpus || f.findingType) {
      resultObj.properties = {
        triagePriority: f.triage?.priority || null,
        triageBadge: f.triage?.badge || null,
        exploitabilityScore: f.exploitability?.score || null,
        exploitabilityRating: f.exploitability?.rating || null,
        reachabilityStatus: f.reachability?.status || null,
        crossVerificationStatus: f.crossVerification?.status || null,
        crossVerificationTarget: f.crossVerification?.target || null,
        crossVerificationConfidence: f.crossVerification?.confidence || null,
        formalVerificationStatus: f.formalVerification?.status || null,
        formalViolation: f.formalVerification?.violation || null,
        formalCounterexample: f.formalVerification?.counterexample || null,
        formalSolver: f.formalVerification?.solver || null,
        sanitizerVerdict: f.sanitizerVerdict || null,
        sanitizerDefectType: f.sanitizerReport?.defectType || null,
        sanitizerShadowMarker: f.sanitizerReport?.predictedShadowMarker || null,
        differentialDivergence: f.differentialDivergence || null,
        findingType: f.findingType || null,
        hasPocHarness: Boolean(f.pocHarness),
      };
    }

    results.push(resultObj);
  }

  const sarifLog = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'c-vulncore',
            version: '4.1.0',
            informationUri: 'https://github.com/WebSec-Nexus/c-vulncore',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarifLog, null, 2);
}

function mapSeverityToSarifLevel(sev) {
  switch (String(sev).toUpperCase()) {
    case 'CRITICAL':
    case 'HIGH':
      return 'error';
    case 'MEDIUM':
      return 'warning';
    case 'LOW':
    default:
      return 'note';
  }
}

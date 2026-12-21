export function toSarif(report, toolVersion = '0.1.0') {
  const results = (report.findings || []).map((f) => ({
    ruleId: f.ruleId,
    level: f.severity === 'error' ? 'error' : 'warning',
    message: { text: `${f.ruleId} triggered in ${f.file}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file },
          region: { startLine: f.line || 1 }
        }
      }
    ]
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'agent-sentinel',
            version: toolVersion,
            informationUri: 'https://github.com/sugata100/diff-veto'
          }
        },
        results
      }
    ]
  };
}

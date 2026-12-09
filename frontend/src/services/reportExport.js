export function downloadTextFile(filename, content, mimeType = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function escapeCsvCell(value) {
  const text = String(value ?? '');
  return `"${text.replace(/"/g, '""')}"`;
}

export function exportFindingsCsv(findings = [], filename = 'threatflow-findings.csv') {
  const headers = [
    'ID',
    'Severity',
    'Title',
    'Type',
    'File',
    'Line',
    'Route',
    'Method',
    'Confidence',
    'CWE',
    'Source',
    'Sink',
  ];

  const rows = findings.map((f) => [
    f.id,
    f.severity,
    f.title,
    f.type,
    f.file,
    f.line,
    f.route || '',
    f.detectionMethod || '',
    f.confidence || '',
    (f.cweIds || []).join('; '),
    f.source || '',
    f.sink || '',
  ]);

  const csv = [headers, ...rows]
    .map((row) => row.map(escapeCsvCell).join(','))
    .join('\n');

  downloadTextFile(filename, csv, 'text/csv;charset=utf-8');
}

export function buildSecurityAuditMarkdown({ projectName, scanData, aiOutput }) {
  const analyzer = scanData?.analyzer;
  const graph = scanData?.graph;
  const findings = analyzer?.findings || [];
  const risk = graph?.riskSummary || {};
  const counts = risk.severityCounts || {};
  const attackPaths = graph?.attackPaths || [];
  const diagnostics = analyzer?.diagnostics || [];

  const lines = [
    '# ThreatFlow AI — Security Audit Report',
    '',
    `- **Project**: ${projectName || 'Workspace Scan'}`,
    `- **Scan ID**: \`${scanData?.id || 'N/A'}\``,
    `- **Generated**: ${new Date().toISOString()}`,
    `- **Engine Coverage**: ${analyzer?.coverage?.status || 'UNKNOWN'} (${analyzer?.summary?.filesAnalyzed ?? 0} files analyzed, ${analyzer?.coverage?.enabledRuleIds?.length ?? 0} active rules)`,
    `- **Overall Risk**: ${risk.overallSeverity || 'None'}`,
    '',
    '## Severity Summary',
    '',
    `| Critical | High | Medium | Low | Total Findings | Attack Paths |`,
    `| --- | --- | --- | --- | --- | --- |`,
    `| ${counts.CRITICAL || 0} | ${counts.HIGH || 0} | ${counts.MEDIUM || 0} | ${counts.LOW || 0} | ${findings.length} | ${attackPaths.length} |`,
    '',
  ];

  if (diagnostics.length > 0) {
    lines.push('## Coverage Diagnostics', '');
    for (const d of diagnostics) {
      lines.push(`- \`${d.file}\` (${d.code}): ${d.message}`);
    }
    lines.push('');
  }

  if (findings.length > 0) {
    lines.push('## Security Findings', '');
    findings.forEach((f, idx) => {
      lines.push(`### ${idx + 1}. [${f.severity}] ${f.title}`);
      lines.push(`- **Location**: \`${f.file}:${f.line}\`${f.route ? ` | **Route**: \`${f.route}\`` : ''}`);
      lines.push(`- **Rule / Method**: \`${f.type}\` (${f.detectionMethod || 'N/A'}, Confidence: ${f.confidence || 'N/A'})`);
      if (f.cweIds?.length > 0) {
        lines.push(`- **CWE**: ${f.cweIds.join(', ')}`);
      }
      if (f.evidence) {
        lines.push('', '```', String(f.evidence), '```');
      }
      lines.push('');
    });
  } else {
    lines.push('## Security Findings', '', 'No security findings were detected.', '');
  }

  if (aiOutput?.status === 'COMPLETED' && aiOutput.report) {
    lines.push('## Advisory AI Remediation Notes', '');
    lines.push(aiOutput.report.executiveSummary || '');
    if (aiOutput.report.limitations?.length > 0) {
      lines.push('', `> **Limitations**: ${aiOutput.report.limitations.join(' ')}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

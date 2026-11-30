const LEGACY_CWE_MAP = {
  SQL_INJECTION: ['CWE-89'],
  COMMAND_INJECTION: ['CWE-78'],
  CODE_EXECUTION: ['CWE-94'],
};

const NODE_TYPE_MAP = {
  ROUTE: 'route',
  ROUTENODE: 'route',
  FUNCTION: 'function',
  FUNCTIONNODE: 'function',
  SOURCE: 'source',
  SOURCENODE: 'source',
  VARIABLE: 'variable',
  VARIABLENODE: 'variable',
  SINK: 'sink',
  SINKNODE: 'sink',
  FINDING: 'finding',
  FINDINGNODE: 'finding',
};

const SEVERITY_ORDER = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

function normalizeSeverity(sev) {
  const upper = String(sev || 'HIGH').toUpperCase();
  return SEVERITY_ORDER.includes(upper) ? upper : 'HIGH';
}

function normalizeNodeType(v1Node) {
  const raw = String(v1Node?.data?.category || v1Node?.type || 'function').toUpperCase();
  return NODE_TYPE_MAP[raw] || 'function';
}

export function adaptLegacyScanResponse(v1Payload, { projectName = 'project' } = {}) {
  const scanId = v1Payload.id || v1Payload.scanId || `scan_${Date.now()}`;
  const rawNodes = v1Payload.graph?.nodes || [];
  const rawEdges = v1Payload.graph?.edges || [];
  const rawPaths = v1Payload.attackPaths || [];
  const rawFindings = v1Payload.findings || [];

  const routes = [];
  const functions = [];
  const sources = [];
  const sinks = [];
  const variables = [];
  const seenEntities = new Set();

  const v2Nodes = rawNodes.map((n) => {
    const v2Type = normalizeNodeType(n);
    const entity = n.data?.entity || {};
    const entityId = entity.id || n.id;

    if (!seenEntities.has(entityId)) {
      seenEntities.add(entityId);
      const file = entity.file || n.data?.file || 'unknown';
      const line = Number(entity.line || n.data?.line || 1) || 1;

      if (v2Type === 'route') {
        routes.push({
          id: entityId,
          method: entity.method || 'GET',
          path: entity.path ?? n.data?.label ?? null,
          file,
          line,
          handler: entity.handler ?? null,
        });
      } else if (v2Type === 'function') {
        functions.push({
          id: entityId,
          name: entity.name ?? n.data?.label ?? null,
          file,
          line,
        });
      } else if (v2Type === 'source') {
        sources.push({
          id: entityId,
          type: entity.type || 'HTTP_INPUT',
          expression: entity.expression || n.data?.label || entityId,
          file,
          line,
          functionId: entity.functionId ?? null,
        });
      } else if (v2Type === 'sink') {
        sinks.push({
          id: entityId,
          type: entity.type || 'SINK',
          name: entity.name || n.data?.label || entityId,
          file,
          line,
          functionId: entity.functionId ?? null,
        });
      } else if (v2Type === 'variable') {
        variables.push({
          id: entityId,
          name: entity.name || n.data?.label || entityId,
          file,
          line,
        });
      }
    }

    return {
      id: n.id,
      type: v2Type,
      data: {
        label: n.data?.label || entity.expression || entity.name || n.id,
        entityId,
        severity: v2Type === 'finding' ? normalizeSeverity(n.data?.severity) : null,
      },
      position: n.position || { x: 0, y: 0 },
    };
  });

  const v2Edges = rawEdges.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    type: 'default',
    data: {
      relationshipType: e.data?.relationshipType || 'DATA_FLOW',
    },
  }));

  const pathByFindingId = new Map();
  const v2Paths = rawPaths.map((p, idx) => {
    const pathId = p.id || `PATH-${idx + 1}`;
    const nodeIds = Array.isArray(p.nodeIds) ? p.nodeIds : [];
    const edgeIds = [];

    for (let i = 0; i < nodeIds.length - 1; i += 1) {
      const from = nodeIds[i];
      const to = nodeIds[i + 1];
      const match = v2Edges.find((e) => e.source === from && e.target === to);
      if (match) edgeIds.push(match.id);
    }
    if (edgeIds.length === 0) {
      for (const rawE of rawEdges) {
        if (rawE.data?.pathIds?.includes(pathId)) {
          edgeIds.push(rawE.id);
        }
      }
    }

    const findingId = p.findingId || `finding_${idx + 1}`;
    const routeId = p.route?.id || (nodeIds[0] && routes.some((r) => r.id === nodeIds[0]) ? nodeIds[0] : null);
    const severity = normalizeSeverity(p.riskLevel || p.analyzerSeverity);

    const adapted = {
      id: pathId,
      findingId,
      routeId,
      nodeIds,
      edgeIds,
      severity,
    };
    pathByFindingId.set(findingId, adapted);
    return adapted;
  });

  const severityCounts = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  const standaloneFindingIds = [];
  const unresolvedFindingIds = [];

  const v2Findings = rawFindings.map((f, idx) => {
    const fId = f.id || `finding_${idx + 1}`;
    const sev = normalizeSeverity(f.severity);
    severityCounts[sev] += 1;
    const matchedPath = pathByFindingId.get(fId);
    const routeStr = f.route || (matchedPath?.routeId ? routes.find((r) => r.id === matchedPath.routeId)?.path : null) || null;

    if (!matchedPath) {
      if (f.source || f.sink) {
        unresolvedFindingIds.push(fId);
      } else {
        standaloneFindingIds.push(fId);
      }
    }

    return {
      id: fId,
      type: f.type || 'SQL_INJECTION',
      title: f.title || `${(f.type || 'Vulnerability').replace(/_/g, ' ')}`,
      severity: sev,
      confidence: 'HIGH',
      cweIds: LEGACY_CWE_MAP[f.type] || [],
      detectionMethod: 'TAINT',
      file: f.file || 'unknown',
      line: Number(f.line || 1) || 1,
      source: f.source || null,
      sink: f.sink || null,
      route: routeStr,
      routeIds: matchedPath?.routeId ? [matchedPath.routeId] : [],
      flow: matchedPath
        ? {
            sourceId: matchedPath.nodeIds.find((nid) => sources.some((s) => s.id === nid)) || matchedPath.nodeIds[0],
            sinkId: matchedPath.nodeIds.find((nid) => sinks.some((sk) => sk.id === nid)) || matchedPath.nodeIds[matchedPath.nodeIds.length - 1],
            nodeIds: matchedPath.nodeIds,
          }
        : null,
      evidence: f.evidence || `Detected ${f.type || 'issue'} at ${f.file || 'file'}:${f.line || 1}`,
    };
  });

  let overallSeverity = null;
  for (let i = SEVERITY_ORDER.length - 1; i >= 0; i -= 1) {
    if (severityCounts[SEVERITY_ORDER[i]] > 0) {
      overallSeverity = SEVERITY_ORDER[i];
      break;
    }
  }

  const rawCandidates = v1Payload.chokepoints?.candidates || [];
  const v2Chokepoints = rawCandidates
    .filter((c) => (c.pathsCovered || c.pathIds?.length || 0) >= 2)
    .map((c) => ({
      nodeId: c.nodeId,
      attackPathIds: c.pathIds || [],
      pathCount: c.pathsCovered || c.pathIds?.length || 0,
    }));

  const rawDiagnostics = Array.isArray(v1Payload.diagnostics) ? v1Payload.diagnostics : [];
  const enabledRuleIds = ['SQL_INJECTION', 'COMMAND_INJECTION', 'CODE_EXECUTION'];
  const fileSet = new Set(v2Findings.map((f) => f.file).filter((x) => x && x !== 'unknown'));

  return {
    id: scanId,
    status: 'COMPLETED',
    createdAt: v1Payload.createdAt || new Date().toISOString(),
    completedAt: new Date().toISOString(),
    analyzer: {
      schemaVersion: '2.0',
      project: { name: v1Payload.projectName || projectName },
      files: Array.from(fileSet).map((p) => ({ path: p, language: 'JavaScript', status: 'PARSED' })),
      routes,
      functions,
      sources,
      sinks,
      variables,
      relationships: v2Edges.map((e) => ({
        from: e.source,
        to: e.target,
        type: e.data.relationshipType,
      })),
      findings: v2Findings,
      diagnostics: rawDiagnostics,
      coverage: {
        status: rawDiagnostics.length > 0 ? 'PARTIAL' : 'COMPLETE',
        enabledRuleIds,
      },
      summary: {
        filesAnalyzed: fileSet.size,
        routesFound: routes.length,
        functionsFound: functions.length,
        sourcesFound: sources.length,
        sinksFound: sinks.length,
        variablesFound: variables.length,
        relationshipsFound: v2Edges.length,
        findingsFound: v2Findings.length,
      },
    },
    graph: {
      schemaVersion: '2.0',
      nodes: v2Nodes,
      edges: v2Edges,
      attackPaths: v2Paths,
      standaloneFindingIds,
      unresolvedFindingIds,
      riskSummary: {
        severityCounts,
        overallSeverity,
        findingCount: v2Findings.length,
        attackPathCount: v2Paths.length,
      },
      chokepoints: v2Chokepoints,
    },
    error: null,
    _legacyMode: true,
  };
}

export const METHOD_LABELS = {
  TAINT: {
    short: 'Data Flow Trace',
    hint: 'Follows untrusted user input step-by-step until it reaches a sensitive action.',
  },
  PATTERN: {
    short: 'Unsafe Code Pattern',
    hint: 'Detected a risky coding pattern directly inside a file.',
  },
  CONFIGURATION: {
    short: 'Unsafe Setting',
    hint: 'A security setting or option is turned off or misconfigured.',
  },
  ADVANCED: {
    short: 'Complex Code Risk',
    hint: 'Detected an advanced structural or logic-level security weakness.',
  },
};

export const NODE_ROLE_INFO = {
  ROUTE: {
    title: 'Public Web URL',
    plain: 'Anyone on the internet or network can send a request to this endpoint.',
  },
  FUNCTION: {
    title: 'Code Handler',
    plain: 'The function in your app that handles the incoming request.',
  },
  SOURCE: {
    title: 'User Input',
    plain: 'Data coming from a user (URL query, form, or request body) that cannot be trusted yet.',
  },
  VARIABLE: {
    title: 'Data Passing Through',
    plain: 'A variable carrying that user input from one line of code to the next.',
  },
  SINK: {
    title: 'Sensitive Action',
    plain: 'A critical operation (like running a database query or shell command) that should never receive unchecked input.',
  },
  FINDING: {
    title: 'Security Issue',
    plain: 'The flagged security problem reported by the scanner.',
  },
};

export const RULE_PLAIN_SUMMARIES = {
  SQL_INJECTION: 'User input is placed directly into a database query, which could let someone read or alter database data.',
  COMMAND_INJECTION: 'User input reaches a system command runner, which could let an attacker run commands on the server.',
  CODE_EXECUTION: 'Untrusted input reaches a code evaluator, which could allow arbitrary JavaScript execution.',
  NOSQL_INJECTION: 'User input is passed directly into a NoSQL database query without proper filtering.',
  XSS: 'User input is rendered back to a web page without escaping, which could run scripts in another user’s browser.',
  PATH_TRAVERSAL: 'User input controls a file path, which could allow reading or writing unintended files on the server.',
  SSRF: 'User input controls a server-side web request URL, which could access internal services.',
  OPEN_REDIRECT: 'User input controls a redirect URL, which could send users to a malicious site.',
  HARDCODED_CREDENTIALS: 'A secret, password, or API token appears to be written directly inside the source code.',
  WEAK_CRYPTOGRAPHY: 'An outdated or weak encryption/hashing algorithm is used.',
  INSECURE_COOKIE_CONFIGURATION: 'Cookies are missing protective browser flags (like HttpOnly, Secure, or SameSite).',
  INSECURE_JWT_VERIFICATION: 'Login tokens (JWT) are accepted without properly verifying their signature.',
  ERROR_INFORMATION_EXPOSURE: 'Detailed internal error messages or stack traces may be exposed to users.',
  INSECURE_RANDOMNESS: 'Predictable random values are used where security-grade randomness is needed.',
  DISABLED_TLS_VERIFICATION: 'Encrypted connection (HTTPS/TLS) certificate checks are turned off, making traffic vulnerable to interception.',
  PROTOTYPE_POLLUTION: 'Untrusted input can modify JavaScript object prototypes and alter app behavior.',
  REDOS: 'A regular expression pattern could freeze the server on specially crafted text.',
  MASS_ASSIGNMENT: 'All request fields are copied straight into a data model without choosing allowed fields.',
  UNSAFE_DESERIALIZATION: 'Untrusted data is parsed/deserialized in a way that could trigger unsafe behavior.',
  UNRESTRICTED_FILE_UPLOAD: 'Uploaded files lack type, size, or safe-storage checks.',
};

export function getPlainMethodLabel(method) {
  return METHOD_LABELS[method] || { short: method || 'Check', hint: '' };
}

export function getPlainRuleSummary(ruleType) {
  return RULE_PLAIN_SUMMARIES[ruleType] || null;
}

export function buildEntityLookup(analyzer) {
  const entities = new Map();
  if (!analyzer) return entities;

  for (const r of analyzer.routes || []) {
    entities.set(r.id, { ...r, entityType: 'route' });
  }
  for (const fn of analyzer.functions || []) {
    entities.set(fn.id, { ...fn, entityType: 'function' });
  }
  for (const s of analyzer.sources || []) {
    entities.set(s.id, { ...s, entityType: 'source' });
  }
  for (const sk of analyzer.sinks || []) {
    entities.set(sk.id, { ...sk, entityType: 'sink' });
  }
  for (const v of analyzer.variables || []) {
    entities.set(v.id, { ...v, entityType: 'variable' });
  }
  for (const f of analyzer.findings || []) {
    entities.set(f.id, { ...f, entityType: 'finding' });
  }

  return entities;
}

export function enrichAttackPaths(graph, analyzer) {
  const paths = graph?.attackPaths || [];
  const nodeById = new Map((graph?.nodes || []).map((n) => [n.id, n]));
  const entityById = buildEntityLookup(analyzer);
  const findingById = new Map((analyzer?.findings || []).map((f) => [f.id, f]));
  const routeById = new Map((analyzer?.routes || []).map((r) => [r.id, r]));

  return paths.map((path) => {
    const finding = findingById.get(path.findingId) || null;
    const route = path.routeId ? routeById.get(path.routeId) || null : null;

    const steps = (path.nodeIds || []).map((nodeId, idx) => {
      const graphNode = nodeById.get(nodeId);
      const entity = entityById.get(graphNode?.data?.entityId || nodeId);
      const category = (graphNode?.type || entity?.entityType || 'function').toUpperCase();
      const location = entity?.file ? `${entity.file}${entity.line ? `:${entity.line}` : ''}` : null;

      return {
        stepNumber: idx + 1,
        nodeId,
        category,
        label: graphNode?.data?.label || entity?.expression || entity?.name || entity?.title || nodeId,
        location,
        entity,
      };
    });

    return {
      ...path,
      finding,
      route,
      title: finding?.title || finding?.type || path.id,
      vulnerabilityType: finding?.type || 'VULNERABILITY',
      cweIds: finding?.cweIds || [],
      confidence: finding?.confidence || null,
      detectionMethod: finding?.detectionMethod || null,
      evidence: finding?.evidence || null,
      steps,
    };
  });
}

export function buildGraphHighlights(graph, analyzer) {
  const attackPaths = graph?.attackPaths || [];
  const chokepoints = graph?.chokepoints || [];
  const standaloneSet = new Set(graph?.standaloneFindingIds || []);
  const unresolvedSet = new Set(graph?.unresolvedFindingIds || []);
  const entityById = buildEntityLookup(analyzer);

  const nodePathIds = new Map();
  const edgePathIds = new Map();

  for (const path of attackPaths) {
    for (const nId of path.nodeIds || []) {
      if (!nodePathIds.has(nId)) nodePathIds.set(nId, []);
      nodePathIds.get(nId).push(path.id);
    }
    for (const eId of path.edgeIds || []) {
      if (!edgePathIds.has(eId)) edgePathIds.set(eId, []);
      edgePathIds.get(eId).push(path.id);
    }
  }

  const chokepointByNode = new Map(chokepoints.map((cp) => [cp.nodeId, cp]));

  return {
    nodePathIds,
    edgePathIds,
    chokepointByNode,
    standaloneSet,
    unresolvedSet,
    entityById,
  };
}

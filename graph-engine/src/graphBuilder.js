/**
 * @file graphBuilder.js
 * @description Builds the attack-graph model from ThreatFlow analyzer output (schema 2.0).
 *
 * Contract rules followed:
 * - Entities are joined strictly by their IDs, never by display names or file/line proximity.
 * - Null values from the analyzer (e.g. a dynamic route path) are preserved, never invented.
 * - Nodes and edges strictly conform to graph.schema.json (no extra properties).
 *
 * @author Ravish Gupta <ravishgupta071@gmail.com>
 */

'use strict';

const SUPPORTED_SCHEMA_VERSION = '2.0';

/** Analyzer collections that become graph nodes, with their entity category. */
const ENTITY_COLLECTIONS = [
  ['routes', 'ROUTE'],
  ['functions', 'FUNCTION'],
  ['sources', 'SOURCE'],
  ['variables', 'VARIABLE'],
  ['sinks', 'SINK']
];

/** React Flow node `type` per entity category (schema 2.0). */
const NODE_TYPES = {
  ROUTE: 'route',
  FUNCTION: 'function',
  SOURCE: 'source',
  VARIABLE: 'variable',
  SINK: 'sink',
  FINDING: 'finding'
};

/** Relationship types that carry tainted data from a source towards a sink. */
const DATA_FLOW_TYPES = new Set(['ASSIGNMENT', 'VARIABLE_TO_VARIABLE', 'DATA_FLOW']);

/**
 * Validates analyzer output against the schema 2.0 shape this engine relies on.
 * @param {Object} analyzerOutput
 * @returns {true}
 * @throws {Error} when the input cannot be safely consumed
 */
function validateSchema(analyzerOutput) {
  if (!analyzerOutput || typeof analyzerOutput !== 'object' || Array.isArray(analyzerOutput)) {
    throw new Error('Invalid analyzer output: expected a JSON object.');
  }

  if (analyzerOutput.schemaVersion !== SUPPORTED_SCHEMA_VERSION) {
    throw new Error(
      `Unsupported schema version: ${analyzerOutput.schemaVersion}. Expected "${SUPPORTED_SCHEMA_VERSION}".`
    );
  }

  const requiredArrays = [...ENTITY_COLLECTIONS.map(([field]) => field), 'relationships', 'findings'];
  for (const field of requiredArrays) {
    if (!Array.isArray(analyzerOutput[field])) {
      throw new Error(`Invalid schema: missing required array field "${field}".`);
    }
  }

  return true;
}

/**
 * Builds an ID -> entity map. Each entity gets an `entityCategory` field.
 * Also validates finding IDs do not duplicate or collide with entity IDs.
 * @param {Object} analyzerOutput
 * @returns {Map<string, Object>}
 * @throws {Error} on a missing or duplicate ID
 */
function buildEntityMap(analyzerOutput) {
  const entityMap = new Map();

  for (const [field, category] of ENTITY_COLLECTIONS) {
    for (const entity of analyzerOutput[field]) {
      if (!entity || typeof entity.id !== 'string' || entity.id.length === 0) {
        throw new Error(`Invalid "${field}" entry: every entity needs a non-empty string "id".`);
      }
      if (entityMap.has(entity.id)) {
        throw new Error(`Duplicate entity id "${entity.id}" in analyzer output.`);
      }
      entityMap.set(entity.id, { ...entity, entityCategory: category });
    }
  }

  const seenFindings = new Set();
  for (const finding of analyzerOutput.findings) {
    if (!finding || typeof finding.id !== 'string' || finding.id.length === 0) {
      throw new Error('Invalid "findings" entry: every finding needs a non-empty string "id".');
    }
    if (seenFindings.has(finding.id) || entityMap.has(finding.id)) {
      throw new Error(`Duplicate finding id "${finding.id}" in analyzer output.`);
    }
    seenFindings.add(finding.id);
  }

  return entityMap;
}

/**
 * Builds forward/reverse adjacency lists and an edge lookup map from analyzer relationships.
 * Relationships whose endpoints do not exist are dropped and reported.
 * @param {Map<string, Object>} entityMap
 * @param {Array<Object>} relationships
 */
function buildAdjacency(entityMap, relationships) {
  const forward = new Map();
  const reverse = new Map();
  const validRelationships = [];
  const droppedRelationships = [];
  const seen = new Set();

  for (const id of entityMap.keys()) {
    forward.set(id, []);
    reverse.set(id, []);
  }

  for (const rel of relationships) {
    if (!rel || !entityMap.has(rel.from) || !entityMap.has(rel.to)) {
      droppedRelationships.push(rel);
      continue;
    }

    const key = `${rel.from}|${rel.to}|${rel.type}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const edgeId = `edge_${rel.from}_${rel.to}_${rel.type}`;
    forward.get(rel.from).push({ id: rel.to, type: rel.type, edgeId });
    reverse.get(rel.to).push({ id: rel.from, type: rel.type, edgeId });
    validRelationships.push({ id: edgeId, from: rel.from, to: rel.to, type: rel.type });
  }

  return { forward, reverse, validRelationships, droppedRelationships };
}

/**
 * Human-readable label for an entity. Uses analyzer values as-is.
 * @param {Object} entity
 * @returns {{ label: string, badge: string }}
 */
function describeEntity(entity) {
  switch (entity.entityCategory) {
    case 'ROUTE':
      return {
        label: `${entity.method} ${entity.path === null ? '(dynamic path)' : entity.path}`,
        badge: 'ROUTE'
      };
    case 'FUNCTION':
      return { label: entity.name ? `${entity.name}()` : 'Anonymous handler', badge: 'FUNCTION' };
    case 'SOURCE':
      return { label: entity.expression, badge: entity.type };
    case 'VARIABLE':
      return { label: entity.name, badge: 'VARIABLE' };
    case 'SINK':
      return { label: entity.name, badge: entity.type };
    default:
      return { label: entity.id, badge: entity.entityCategory };
  }
}

/**
 * Formats a `file:line` location, or null when the analyzer gave no location.
 * @param {Object} entity
 * @returns {string|null}
 */
function formatLocation(entity) {
  if (!entity || !entity.file) return null;
  return entity.line ? `${entity.file}:${entity.line}` : entity.file;
}

/**
 * Builds React Flow entity nodes (schema 2.0).
 * Strictly contains: id, type, data { label, entityId, severity }, position.
 * @param {Map<string, Object>} entityMap
 * @returns {Array<Object>}
 */
function buildNodes(entityMap) {
  const nodes = [];

  for (const entity of entityMap.values()) {
    const { label } = describeEntity(entity);

    nodes.push({
      id: entity.id,
      type: NODE_TYPES[entity.entityCategory],
      data: {
        label,
        entityId: entity.id,
        severity: null
      },
      position: { x: 0, y: 0 }
    });
  }

  return nodes;
}

/**
 * Builds Finding nodes — one per finding — for schema 2.0.
 * @param {Array<Object>} findings
 * @returns {Array<Object>}
 */
function buildFindingNodes(findings) {
  return findings.map((finding) => ({
    id: finding.id,
    type: NODE_TYPES.FINDING,
    data: {
      label: finding.title || finding.type,
      entityId: finding.id,
      severity: finding.severity ?? null
    },
    position: { x: 0, y: 0 }
  }));
}

/**
 * Builds React Flow edges from validated analyzer relationships (schema 2.0).
 * Strictly contains: id, source, target, type: "default", data: { relationshipType }.
 * @param {Array<Object>} validRelationships
 * @returns {Array<Object>}
 */
function buildEdges(validRelationships) {
  return validRelationships.map((rel) => ({
    id: rel.id,
    source: rel.from,
    target: rel.to,
    type: 'default',
    data: {
      relationshipType: rel.type
    }
  }));
}

/**
 * Builds SINK_TO_FINDING edges using explicit finding.flow.sinkId only.
 * Never guesses sink links by file/line proximity.
 * @param {Array<Object>} findings
 * @param {Map<string, Object>} entityMap
 * @returns {Array<Object>}
 */
function buildFindingEdges(findings, entityMap) {
  const edges = [];
  for (const finding of findings) {
    const sinkId = finding.flow && typeof finding.flow === 'object' ? finding.flow.sinkId : null;
    if (typeof sinkId === 'string' && entityMap.has(sinkId)) {
      const sinkEntity = entityMap.get(sinkId);
      if (sinkEntity.entityCategory === 'SINK') {
        edges.push({
          id: `edge_${sinkId}_${finding.id}_SINK_TO_FINDING`,
          source: sinkId,
          target: finding.id,
          type: 'default',
          data: { relationshipType: 'SINK_TO_FINDING' }
        });
      }
    }
  }
  return edges;
}

/**
 * Builds the base graph model used by the rest of the engine (schema 2.0).
 * @param {Object} analyzerOutput
 */
function buildGraphModel(analyzerOutput) {
  validateSchema(analyzerOutput);

  const entityMap = buildEntityMap(analyzerOutput);
  const adjacency = buildAdjacency(entityMap, analyzerOutput.relationships);

  const entityNodes = buildNodes(entityMap);
  const findingNodes = buildFindingNodes(analyzerOutput.findings);
  const entityEdges = buildEdges(adjacency.validRelationships);
  const findingEdges = buildFindingEdges(analyzerOutput.findings, entityMap);

  const allEdges = [...entityEdges, ...findingEdges];
  const edgeIndex = new Map();
  for (const edge of allEdges) {
    const key = `${edge.source}|${edge.target}|${edge.data.relationshipType}`;
    edgeIndex.set(key, edge.id);
  }

  return {
    analyzerSchemaVersion: analyzerOutput.schemaVersion,
    entityMap,
    adjacency,
    edgeIndex,
    nodes: [...entityNodes, ...findingNodes],
    edges: allEdges,
    findings: analyzerOutput.findings,
    diagnostics: {
      droppedRelationships: adjacency.droppedRelationships.length
    }
  };
}

module.exports = {
  SUPPORTED_SCHEMA_VERSION,
  NODE_TYPES,
  DATA_FLOW_TYPES,
  validateSchema,
  buildEntityMap,
  buildAdjacency,
  buildNodes,
  buildFindingNodes,
  buildEdges,
  buildFindingEdges,
  buildGraphModel,
  describeEntity,
  formatLocation
};

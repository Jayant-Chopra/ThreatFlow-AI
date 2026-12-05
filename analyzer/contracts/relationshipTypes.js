const RELATIONSHIP_ENDPOINTS = {
  ASSIGNMENT: [['sources'], 'variables'],
  VARIABLE_TO_VARIABLE: [['variables'], 'variables'],
  DATA_FLOW: [['sources', 'variables'], 'sinks'],
  ROUTE_TO_FUNCTION: [['routes'], 'functions'],
  FUNCTION_TO_SOURCE: [['functions'], 'sources'],
  FUNCTION_TO_SINK: [['functions'], 'sinks']
};

const FLOW_RELATIONSHIP_TYPES = new Set(['ASSIGNMENT', 'VARIABLE_TO_VARIABLE', 'DATA_FLOW']);
const FUNCTION_OWNERSHIP_TYPES = { sources: 'FUNCTION_TO_SOURCE', sinks: 'FUNCTION_TO_SINK' };

module.exports = { RELATIONSHIP_ENDPOINTS, FLOW_RELATIONSHIP_TYPES, FUNCTION_OWNERSHIP_TYPES };

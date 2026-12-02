// Editorial scope only. Identity, CWE, strategy, severity and confidence come
// from the validated finding and its registry-backed rule implementation.
const ruleKnowledge = {
  SQL_INJECTION: ['Untrusted input can affect SQL statement text.', 'Models the statement role and selected drivers, with bounded legacy compatibility.', 'Driver and database behavior affect runtime impact.', 'Query execution and access to records.'],
  COMMAND_INJECTION: ['Untrusted input reaches an executable or shell-relevant input.', 'Models verified process APIs and supported shell modes.', 'Process invocation and runtime privileges affect impact.', 'Command execution and its effects.'],
  CODE_EXECUTION: ['Untrusted input reaches a modeled dynamic code evaluation input.', 'Models selected global and Node VM evaluation calls.', 'Runtime reachability and evaluation context affect impact.', 'Executed code and runtime effects.'],
  OPEN_REDIRECT: ['Untrusted input reaches a verified Express redirect destination.', 'Models supported redirect signatures and destination guards.', 'Client handling and deployment routing affect impact.', 'An actual redirect or user navigation.'],
  PATH_TRAVERSAL: ['Untrusted input reaches a modeled filesystem path or root.', 'Models selected filesystem and Express file APIs and limited lexical guards.', 'Filesystem permissions and symlink state affect impact.', 'An actual read, write, or containment escape.'],
  SSRF: ['Untrusted input reaches a modeled outbound request destination.', 'Models supported HTTP APIs and destination-affecting arguments or properties.', 'Network policy, DNS, redirects and client behavior affect reachability.', 'A sent request or access to an internal service.'],
  XSS: ['Untrusted input reaches a supported HTML response context.', 'Models explicit Express HTML responses and selected encoding contexts.', 'Browser interpretation and deployed response policy affect impact.', 'Browser execution, stored XSS, or client-side data flow.'],
  NOSQL_INJECTION: ['Untrusted input affects a modeled document query filter.', 'Separates query filter structure and selected scalar handling from write payloads.', 'Driver behavior and runtime query shape affect impact.', 'A changed query result or authentication bypass.'],
  HARDCODED_CREDENTIALS: ['A supported credential-like literal occurs in a recognized context.', 'Models selected declarations, credential roles and connection strings.', 'Deployment and credential validity affect impact.', 'An active credential or successful use.'],
  WEAK_CRYPTOGRAPHY: ['A statically resolved weak algorithm is used in a modeled security context.', 'Models selected Node crypto APIs and algorithm selections.', 'Protocol and application usage affect impact.', 'Compromise of cryptographic material or data.'],
  INSECURE_COOKIE_CONFIGURATION: ['A supported sensitive cookie has an insecure option or default.', 'Models selected Express and session cookie configurations.', 'Cookie use, browser behavior and deployment affect impact.', 'Cookie interception or session compromise.'],
  INSECURE_JWT_VERIFICATION: ['A verified JWT API appears in supported unverified-claim trust or insecure verification logic.', 'Models selected jsonwebtoken calls, options and Express trust contexts.', 'Runtime keys, versions and authorization policy affect impact.', 'Successful authentication bypass or arbitrary token acceptance.'],
  ERROR_INFORMATION_EXPOSURE: ['Modeled internal error details reach a verified Express response.', 'Models selected error bindings and response patterns.', 'Runtime error content and response visibility affect impact.', 'Disclosure of a particular secret or stack trace at runtime.'],
  INSECURE_RANDOMNESS: ['A global Math.random-derived value reaches a supported security-sensitive use.', 'Models selected token or identity uses and bounded local flows.', 'Runtime entropy requirements and token handling affect impact.', 'Prediction or compromise of a real token.'],
  DISABLED_TLS_VERIFICATION: ['A supported client configuration disables certificate verification.', 'Models selected Node TLS, HTTPS agent and process-wide configurations.', 'Deployment and network conditions affect impact.', 'Traffic interception or exposure.'],
  PROTOTYPE_POLLUTION: ['A tainted key reaches a supported write to a shared prototype.', 'Models explicit shared Object prototype targets and a bounded merge form.', 'Runtime target state and later property use affect impact.', 'A runtime prototype mutation or downstream security effect.'],
  REDOS: ['Untrusted input reaches evaluation of a regex with a supported overlapping structure.', 'Models a bounded regex grammar, direct evaluation APIs and supported length guards.', 'Engine behavior and runtime input lengths affect cost.', 'Observed resource exhaustion or a complexity bound.'],
  MASS_ASSIGNMENT: ['Untrusted input can select fields in a modeled Mongoose write.', 'Separates write field selection from filter or ordinary field-value taint.', 'Schema, middleware and authorization affect actual writable fields.', 'A privileged field write or authorization bypass.'],
  UNSAFE_DESERIALIZATION: ['Untrusted input reaches a verified loader configured for function reconstruction.', 'Models the explicit supported js-yaml schema extension.', 'Installed library behavior and subsequent use affect impact.', 'Runtime reconstruction or code execution.'],
  UNRESTRICTED_FILE_UPLOAD: ['A verified route registers permissive Multer disk storage.', 'Models supported route registrations, acceptance callbacks and storage configuration.', 'Deployment, downstream handling and storage policy affect impact.', 'An actual upload, public access, or executable handling.']
};

function getRuleKnowledge(type) {
  const entry = Object.hasOwn(ruleKnowledge, type) ? ruleKnowledge[type] : null;
  if (!entry) throw new Error('Missing analyzer rule context knowledge.');
  const [supportedCondition, supportedScope, runtimeConditions, notEstablished] = entry;
  return { supportedCondition, supportedScope, runtimeConditions, notEstablished };
}

module.exports = { getRuleKnowledge };

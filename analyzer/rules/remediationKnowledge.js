// General guidance. Registry metadata and finding evidence remain authoritative.
const guidance = {
  SQL_INJECTION: [
    'Untrusted statement text can change query semantics.',
    'Bind untrusted data as values using the driver’s parameter API. Select identifiers and other query structure from fixed allowlists.',
    'Confirm the driver and statement form before selecting placeholder syntax.',
    'Escaping, concatenation, or adding a parameter array to a dynamically built statement can leave query structure exposed.',
    'Review statement construction and test that variable data is passed separately from a fixed statement.'
  ],
  COMMAND_INJECTION: [
    'Untrusted process inputs can change the command, its arguments, or shell interpretation.',
    'Use a fixed trusted executable with structured arguments and no shell where possible. Validate security-sensitive arguments per operation.',
    'Even without a shell, executable selection and utility-specific flags may alter behavior.',
    'Shell quoting alone or switching APIs while allowing untrusted executable names can leave the issue open.',
    'Assert the executable, arguments, and shell setting at the process boundary and reject unsupported operations.'
  ],
  CODE_EXECUTION: [
    'Dynamic evaluation can interpret attacker-controlled data as code.',
    'Use data-only parsing for data and dispatch supported operations through an explicit allowlist.',
    'Validate the parsed data shape and keep evaluation out of the data path.',
    'String conversion or a generic sanitizer does not establish safe evaluation.',
    'Test rejection of unknown operations and verify no untrusted value reaches an evaluator.'
  ],
  OPEN_REDIRECT: [
    'An untrusted destination can send clients to an unintended site.',
    'Select destinations from fixed local routes or validate canonical URLs against an explicit destination allowlist.',
    'Check protocol, origin and path against the intended policy using the application’s actual URL parser.',
    'A string prefix or hostname substring check can accept unintended destinations.',
    'Test allowed destinations and reject alternate origins and other unexpected URL forms.'
  ],
  PATH_TRAVERSAL: [
    'Untrusted paths can access resources outside the intended directory.',
    'Prefer trusted identifiers mapped to fixed files. If paths are required, enforce containment on canonical paths and account for symlinks.',
    'Use a trusted base and component-aware containment. Consider permissions and filesystem changes between checks and use.',
    'Normalization or a string prefix check alone does not establish containment.',
    'Test sibling directories and symlinks in an isolated fixture and verify actual filesystem permissions.'
  ],
  SSRF: [
    'Untrusted destinations can reach services accessible from the server.',
    'Map inputs to trusted destinations or enforce a protocol and destination allowlist. Recheck redirects and enforce outbound network policy.',
    'Account for DNS resolution, address changes, proxy settings and the client’s redirect behavior.',
    'URL parsing or a hostname check alone does not control the actual connection.',
    'Test with a controlled request stub that rejected destinations and redirect targets cannot be reached.'
  ],
  XSS: [
    'Untrusted data in browser-interpreted HTML can change document behavior.',
    'Use context-appropriate encoding and trusted templating. Sanitize intentionally allowed rich HTML with a suitable policy.',
    'HTML text, attributes, URLs and JavaScript require distinct handling. Prefer avoiding executable contexts.',
    'Generic sanitizing, HTML text escaping in every context, or assuming all template modes escape is insufficient.',
    'Review output contexts and test that controlled input renders as data in each supported view.'
  ],
  NOSQL_INJECTION: [
    'Untrusted structured input can change the meaning of a document query.',
    'Build an explicit filter, validate field types and shape, and use applicable driver-specific protections.',
    'Confirm operator handling for the actual driver and model. Keep filter protection separate from write-payload authorization.',
    'Forwarding request objects or relying on generic string conversion can leave operator interpretation uncontrolled.',
    'Verify the actual filter shape and reject unexpected objects, operators and field names.'
  ],
  HARDCODED_CREDENTIALS: [
    'Credentials stored in code can be copied into repositories, builds or logs.',
    'Use managed secrets or deployment-provided environment values. Rotate credentials if exposure is suspected and review logs and source history.',
    'Follow the deployment’s secret-access policy. Credential validity and exposure are separate investigations.',
    'Removing a literal from the current file alone leaves existing exposure possible. Never quote a detected secret in guidance.',
    'Check that the application uses the intended secret source with no hardcoded fallback and that exposed values are revoked as appropriate.'
  ],
  WEAK_CRYPTOGRAPHY: [
    'Obsolete algorithms can provide insufficient protection for the observed security purpose.',
    'Migrate to current primitives suitable for the purpose and use a password hashing scheme for password storage.',
    'Review compatibility, key management and migration of existing material. Ordinary hashing differs from password hashing.',
    'Replacing an obsolete hash with a fast general-purpose hash does not make it suitable for password storage.',
    'Verify algorithm choices and migration through code review and protocol or data compatibility tests.'
  ],
  INSECURE_COOKIE_CONFIGURATION: [
    'Cookie options can permit unintended transport, script access or cross-site use.',
    'Set Secure, HttpOnly and SameSite according to the cookie’s sensitivity and application requirements.',
    'Identify the cookie’s actual purpose. Review HTTPS termination and recognized proxy configuration for the deployment.',
    'One flag or one SameSite value does not fit every cookie or deployment.',
    'Inspect Set-Cookie headers and test intended browser behavior under the deployed HTTPS and cross-site flows.'
  ],
  INSECURE_JWT_VERIFICATION: [
    'Trusting unverified claims can undermine identity or authorization decisions.',
    'Verify signatures before using claims. Use trusted keys and allowed algorithms and enforce applicable issuer, audience, expiry and claim policies.',
    'Key selection and accepted claims depend on the trusted issuer and token purpose.',
    'Decoding, checking expiry alone, or trusting a token-supplied key does not verify authenticity.',
    'Use nonproduction test tokens to verify rejection of unverifiable signatures and unacceptable claims.'
  ],
  ERROR_INFORMATION_EXPOSURE: [
    'Client responses can expose internal details from error objects or messages.',
    'Return generic client errors and send necessary redacted diagnostics to access-controlled internal logs.',
    'Separate intentionally public validation messages from internal stack traces and infrastructure details.',
    'Changing only the status code or logging an entire secret-bearing object can leave exposure elsewhere.',
    'Exercise error paths and review both public responses and internal logs for unnecessary detail.'
  ],
  INSECURE_RANDOMNESS: [
    'Predictable values can undermine tokens and other security-sensitive uses.',
    'Use cryptographically secure randomness with appropriate entropy, expiration, rotation and replay controls.',
    'Size and lifetime depend on the use. Test lifecycle controls in addition to verifying the generator.',
    'Hashing a noncryptographic random value or merely increasing its length does not add trusted entropy.',
    'Review the generation API, encoded entropy and token lifecycle behavior.'
  ],
  DISABLED_TLS_VERIFICATION: [
    'Disabling certificate verification can allow connections to unauthenticated peers.',
    'Keep verification enabled and configure the appropriate trusted CA and hostname for the service.',
    'Check client, agent and process configuration in each environment and correct certificate deployment issues.',
    'A permanent verification bypass or broadly expanded trust store is an unsafe response to a certificate error.',
    'Use a controlled TLS fixture to verify intended trust and rejection of untrusted or mismatched certificates.'
  ],
  PROTOTYPE_POLLUTION: [
    'Uncontrolled property writes on shared objects can affect unrelated object behavior.',
    'Select allowed properties explicitly and use safe record updates. Reject prototype-related keys at every supported dynamic path level.',
    'Review nested merges and aliases. Null-prototype records are useful only where their protection actually applies.',
    'A shallow filter alone does not protect nested dynamic writes.',
    'Test that unapproved keys and nested paths are rejected and shared prototypes stay unchanged.'
  ],
  REDOS: [
    'Ambiguous repeated regex structures can consume excessive resources on some inputs.',
    'Prefer nonambiguous patterns or an appropriate bounded matching mechanism. Enforce an input bound before evaluation.',
    'Verify semantics, engine behavior and the effective limit. A replacement pattern requires its own review.',
    'A guard on a different input or in a branch that does not dominate evaluation does not enforce the bound.',
    'Review pattern structure and verify the input-length guard with bounded tests.'
  ],
  MASS_ASSIGNMENT: [
    'Uncontrolled field selection can write attributes the caller was not meant to change.',
    'Project only permitted fields into a validated payload and enforce authorization for the operation and fields.',
    'Consider different permissions for create and update, nested attributes and model-specific behavior.',
    'Schema strictness or validating that a payload is an object does not enforce field authorization.',
    'Test permitted and unpermitted field selections at the write boundary without changing real records.'
  ],
  UNSAFE_DESERIALIZATION: [
    'Object reconstruction features can interpret untrusted data as more than plain data.',
    'Use data-only parsing with a restrictive schema and validate the resulting data shape. Disable unnecessary reconstruction features.',
    'Check the installed parser version, schema and custom options before relying on specific behavior.',
    'Authenticating a request or using a generic input sanitizer does not establish safe deserialization.',
    'Verify that supported plain data parses and that unsupported reconstruction features are rejected in a controlled fixture.'
  ],
  UNRESTRICTED_FILE_UPLOAD: [
    'Permissive uploads can persist unexpected content or reach unsafe downstream handling.',
    'Restrict file types and validate content before trust. Store uploads in isolated locations and serve them with an explicit safe policy.',
    'Use size and count caps as complementary controls. Review access, names, storage and later processing.',
    'Client-supplied MIME types and extensions alone do not validate content. Size limits alone do not restrict file types.',
    'Use inert fixtures to check rejection, size and count limits, storage isolation and safe serving.'
  ]
};

const sqlDrivers = {
  pg: {
    guidance: 'For node-postgres, pass a fixed query with positional value placeholders such as $1 and a separate values array.',
    reference: 'https://node-postgres.com/features/queries'
  },
  mysql2: {
    guidance: 'For mysql2, use execute with a fixed statement containing ? value placeholders and a separate values array.',
    reference: 'https://sidorares.github.io/node-mysql2/docs/examples/queries/prepared-statements/select'
  }
};

function getRemediationKnowledge(type, signature) {
  if (!Object.hasOwn(guidance, type)) throw new Error('Unknown analyzer remediation rule.');
  const [risk, principles, considerations, incorrectFixes, verification] = guidance[type];
  const api = signature?.api;
  const driver = api?.module === 'mysql2/promise' ? 'mysql2' : api?.module;
  const variant = type === 'SQL_INJECTION' && signature?.categories?.includes(type) &&
    api?.kind === 'package' && api.instance === 'sql-client' && Object.hasOwn(sqlDrivers, driver)
    ? { driver, ...sqlDrivers[driver] } : null;
  return { risk, principles, considerations, incorrectFixes, verification, variant };
}

module.exports = { getRemediationKnowledge, remediationRuleIds: Object.freeze(Object.keys(guidance)) };

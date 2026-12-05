// Reviewed labels. The shared harness supplies a verified POST /login route.
module.exports = {
  HARDCODED_CREDENTIALS: {
    setup: "const jwt = require('jsonwebtoken'); const { Client } = require('pg');",
    cases: [
      ['declaration', true, "const password = 'fixture-only-value-11';", 'A password is stored in a literal.'],
      ['property', true, "const settings = { apiKey: 'fixture-only-value-12' };", 'The literal is in a recognized credential property.'],
      ['assignment', true, "let authToken; authToken = 'fixture-only-value-13';", 'A static assignment supplies an authentication token.'],
      ['fallback', true, "const clientSecret = process.env.FIXTURE ?? 'fixture-only-value-14';", 'The fallback reintroduces a literal credential.'],
      ['connection', true, "new Client('postgresql://fixture:fixture-only-value-15@example.invalid/demo');", 'The connection URI contains a literal password.'],
      ['environment', false, 'const password = process.env.FIXTURE;', 'The code contains no literal credential value.'],
      ['provider', false, "const apiKey = externalProvider.get('fixture/path');", 'Only the lookup name is hardcoded.'],
      ['placeholder', false, "const apiKey = 'placeholder';", 'The literal is a documented placeholder.'],
      ['public-id', false, "const clientId = 'fixture-only-public-id';", 'A client identifier is not a secret value.'],
      ['verification-key', false, "jwt.verify(request.query.token, process.env.FIXTURE_KEY);", 'The verification key is resolved externally.'],
      ['dynamic', null, 'const password = buildCredential();', 'The dynamic return value cannot be classified as a hardcoded literal.']
    ]
  },
  WEAK_CRYPTOGRAPHY: {
    setup: "const crypto = require('node:crypto'); const {createHash: hash} = crypto;",
    cases: [
      ['md5-password', true, "hash('md5').update(request.body.password);", 'The verified weak digest consumes a password.'],
      ['sha1-password', true, "crypto.hash('sha1', request.body.password);", 'The one-shot weak digest consumes a password.'],
      ['hmac', true, "crypto.createHmac('md5', process.env.FIXTURE_KEY);", 'The MAC chooses a discouraged digest.'],
      ['signature', true, "const algorithm = 'RSA-SHA1'; crypto.createSign(algorithm);", 'The signature chooses SHA-1 through a constant alias.'],
      ['cipher', true, "crypto.createCipheriv('des-cbc', process.env.FIXTURE_KEY, iv);", 'The call configures withdrawn DES encryption.'],
      ['checksum', false, "crypto.createHash('md5').update(request.body.content);", 'Only the fixture checksum input is hashed.'],
      ['hmac-modern', false, "crypto.createHmac('sha256', process.env.FIXTURE_KEY);", 'The selected algorithm is outside the weak set.'],
      ['cipher-modern', false, "crypto.createCipheriv('aes-256-gcm', process.env.FIXTURE_KEY, iv);", 'The selected algorithm is outside the weak set.'],
      ['sign-modern', false, "crypto.createSign('RSA-SHA256');", 'The signature selector is outside the weak set.'],
      ['shadowed', false, "{ const crypto = {createSign(name) { return name; }}; crypto.createSign('RSA-SHA1'); }", 'The shadowed method does not sign anything.'],
      ['dynamic', null, 'crypto.createSign(selectAlgorithm());', 'The runtime selector is unknown.']
    ]
  },
  INSECURE_COOKIE_CONFIGURATION: {
    setup: "const session = require('express-session');",
    cases: [
      ['omitted-response', true, "response.cookie('sessionId', request.query.value);", 'Both relevant response-cookie flags are omitted.'],
      ['explicit-secure-off', true, "response.cookie('access_token', request.query.value, {secure:false,httpOnly:true});", 'The sensitive cookie explicitly disables Secure.'],
      ['explicit-http-only-off', true, "response.cookie('refreshToken', request.query.value, {secure:true,httpOnly:false});", 'The sensitive cookie explicitly disables HttpOnly.'],
      ['middleware-default', true, 'session({secret: process.env.FIXTURE});', 'The supported middleware default leaves Secure off.'],
      ['middleware-alias', true, "const cookie = {secure:false,sameSite:'none'}; session({cookie,secret:process.env.FIXTURE});", 'The nested options explicitly leave Secure off.'],
      ['same-site-none', false, "response.cookie('session', request.query.value, {secure:true,httpOnly:true,sameSite:'none'});", 'The explicit Secure flag accompanies SameSite=None.'],
      ['default-http-only', false, 'session({cookie:{secure:true},secret:process.env.FIXTURE});', 'The middleware defaults HttpOnly on.'],
      ['preference', false, "response.cookie('theme', 'dark');", 'This known fixture preference carries no authentication data.'],
      ['hardened', false, "response.cookie('sid', request.query.value, {secure:true,httpOnly:true,sameSite:'strict'});", 'Both tested flags are enabled.'],
      ['local', false, "const logger = {cookie(name,value) { return value; }}; logger.cookie('sid', request.query.value);", 'The local method cannot issue an Express cookie.'],
      ['unknown', null, "response.cookie('sid', request.query.value, runtimeOptions());", 'The runtime flag values are unavailable.']
    ]
  },
  INSECURE_JWT_VERIFICATION: {
    setup: "const jwt = require('jsonwebtoken'); const {decode: inspect, verify: check} = require('jsonwebtoken');",
    cases: [
      ['identity', true, 'request.user = jwt.decode(request.query.token);', 'Decoded claims populate an Express identity field.'],
      ['alias', true, 'const claims = inspect(request.query.token); const identity = claims; request.auth = identity;', 'A constant alias carries decoded claims into authentication.'],
      ['principal', true, 'request.principal = inspect(request.headers.authorization);', 'Decoded claims are used as the Express principal.'],
      ['unsigned-inline', true, "check(request.query.token, null, {algorithms:['none']});", 'The explicit unsigned setting has a statically absent key.'],
      ['unsigned-options', true, "const algorithms = ['none']; const options = {algorithms}; jwt.verify(request.query.token, undefined, options);", 'A resolved options alias opts in to unsigned verification.'],
      ['informational', false, 'response.json({preview:inspect(request.query.token)});', 'The decode result is displayed and does not populate identity.'],
      ['verified', false, "request.auth = check(request.query.token, process.env.FIXTURE_KEY, {algorithms:['RS256']});", 'The identity comes from the verification call.'],
      ['default-algorithms', false, 'jwt.verify(request.query.token, process.env.FIXTURE_KEY);', 'The omitted list alone does not establish unsigned verification.'],
      ['signing', false, 'jwt.sign({scope:"fixture"}, process.env.FIXTURE_KEY);', 'This is a signing operation.'],
      ['unrelated', false, 'const local = {decode(value){return value;}}; request.user = local.decode(request.query.token);', 'The local method is unrelated to JWT decoding.'],
      ['unknown-key', null, "check(request.query.token, runtimeKey(), {algorithms:['none']});", 'The key absence required for this case is unknown.']
    ]
  },
  ERROR_INFORMATION_EXPOSURE: {
    setup: '',
    cases: [
      ['stack', true, 'try { operation(); } catch (err) { response.send(err.stack); }', 'A client response includes a catch binding’s stack.'],
      ['object-message', true, 'try { operation(); } catch (err) { response.json({message:err.message}); }', 'The response explicitly serializes the error message.'],
      ['alias-db-detail', true, 'try { operation(); } catch (err) { const alias = err; response.status(500).json({detail:alias.sqlMessage}); }', 'Aliased SQL error detail is selected in a client body.'],
      ['assigned-code', true, 'try { operation(); } catch (err) { let value; value = err.code; response.send(value); }', 'A same-block assignment forwards the internal error code.'],
      ['interpolated-path', true, 'try { operation(); } catch (err) { response.send(`Operation at ${err.path}`); }', 'The response interpolates the internal error path.'],
      ['generic', false, 'try { operation(); } catch (err) { response.status(500).json({message:"Operation failed"}); }', 'The client receives a fixed generic message.'],
      ['logging', false, 'try { operation(); } catch (err) { console.error(err.stack); }', 'The stack goes to server logging only.'],
      ['public-validation', false, 'const validation = {message:"Provide a display name"}; response.status(400).json(validation);', 'The explicitly public message is constructed locally.'],
      ['development', false, 'try { operation(); } catch (err) { if (process.env.NODE_ENV === "development") response.send(err.stack); }', 'The production-relevant matcher excludes this exact development-only branch.'],
      ['unrelated', false, 'try { operation(); } catch (err) { const local = {send(value){return value;}}; local.send(err.message); }', 'The local method is not a client response.'],
      ['raw', null, 'try { operation(); } catch (err) { response.json(err); }', 'Enumerable properties and serializers are not established.']
    ]
  },
  INSECURE_RANDOMNESS: {
    setup: "const {randomBytes,randomUUID,randomInt,createCipheriv} = require('node:crypto'); const jwt = require('jsonwebtoken');",
    cases: [
      ['session-cookie', true, "response.cookie('sid', String(Math.random()), {secure:true,httpOnly:true});", 'A supported session cookie consumes the weak generator.'],
      ['login-json', true, 'response.json({authToken:Math.random().toString(36)});', 'The recognized login field consumes the weak value.'],
      ['helper', true, 'const generate = () => String(Math.random()); response.json({token:generate()});', 'The recognized token field receives a helper return.'],
      ['jwt-key', true, 'jwt.sign({scope:"fixture"}, String(Math.random()));', 'The signing key is derived from Math.random.'],
      ['iv', true, 'createCipheriv("aes-256-ctr", process.env.FIXTURE_KEY, Buffer.from(String(Math.random()).padEnd(16,"0")));', 'The IV is derived from the weak generator.'],
      ['secure-bytes', false, 'response.json({authToken:randomBytes(32).toString("hex")});', 'The generator is outside the weak source set.'],
      ['secure-uuid', false, "response.cookie('sid', randomUUID(), {secure:true,httpOnly:true});", 'The cookie value comes from the recognized crypto API.'],
      ['secure-int', false, 'response.json({sessionId:randomInt(1000000)});', 'No noncryptographic source reaches the modeled field.'],
      ['decoration', false, 'response.json({animationOffset:Math.random()});', 'The response field serves a non-security purpose.'],
      ['lexical-shadow', false, '{ const Math = {random:()=>1}; response.json({label:Math.random()}); }', 'The local object is neither the global generator nor a token source.'],
      ['opaque', null, 'response.json({authToken:opaqueGenerator()});', 'The generator provenance is unavailable.']
    ]
  },
  DISABLED_TLS_VERIFICATION: {
    setup: "const https = require('node:https'); const tls = require('node:tls'); const axios = require('axios');",
    cases: [
      ['https-options', true, "https.get({hostname:'example.invalid',rejectUnauthorized:false});", 'The HTTPS options explicitly disable rejection.'],
      ['https-url-alias', true, "const off=false; const options={rejectUnauthorized:off}; https.request('https://example.invalid',options);", 'A static options alias disables client verification.'],
      ['tls-positional', true, "tls.connect(443,'example.invalid',{rejectUnauthorized:false});", 'The verified client receives an explicit false option.'],
      ['axios-agent', true, "axios.get('https://example.invalid',{httpsAgent:new https.Agent({rejectUnauthorized:false})});", 'An insecure agent is configured for a verified client.'],
      ['process', true, 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";', 'The inert source includes the documented process setting.'],
      ['explicit-on', false, "https.get({hostname:'example.invalid',rejectUnauthorized:true});", 'Verification is explicitly enforced.'],
      ['default', false, "https.get('https://example.invalid');", 'The fixture contains no override of the default.'],
      ['ca', false, "tls.connect({host:'example.invalid',ca:process.env.FIXTURE_CA});", 'Trust material alone does not disable certificate checks.'],
      ['server', false, 'tls.createServer({rejectUnauthorized:false});', 'This is server-side configuration outside the client rule.'],
      ['lookalike', false, 'const local = {get(value){return value;}}; local.get({rejectUnauthorized:false});', 'The local method performs no TLS connection.'],
      ['runtime', null, "tls.connect({host:'example.invalid',rejectUnauthorized:readRuntimeFlag()});", 'No static disabled setting is established.']
    ]
  }
};

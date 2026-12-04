import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  "go-jwt-alg-confusion-01": {
    title: "Go (golang-jwt/jwt/v5): Algorithm substitution from RS256 to HS256 in Keyfunc",
    hints: [
      "Which signing algorithms are allowed in the switch t.Method.(type)?",
      "For SigningMethodHMAC the public RSA key a.rawPubKeyPEM is returned!",
      "The attacker changes alg to HS256 and signs the token with the service's public key.",
    ],
    explanation: {
      rootCause: "Supporting both algorithm families (RSA and HMAC) while returning the public key a.rawPubKeyPEM in the HMAC branch enables Algorithm Confusion (RS256 -> HS256).",
      exploitation: "The attacker takes the service's public key, changes alg in the JWT header to HS256, and signs arbitrary claims via HMAC-SHA256(key = rawPubKeyPEM).",
      fixNotes: "Pin the expected algorithm strictly via jwt.WithValidMethods([]string{\"RS256\"}) and never use the public key to verify HMAC.",
      interviewChecklist: [
        "Recognize Algorithm Confusion (RS256 -> HS256)",
        "Remove the SigningMethodHMAC branch and add jwt.WithValidMethods([]string{\"RS256\"})",
      ],
    },
  },
  "go-jwt-without-claims-validation-02": {
    title: "Go (golang-jwt/jwt/v5): Disabling exp validation via WithoutClaimsValidation",
    hints: [
      "Look at the options passed to jwt.NewParser(...).",
      "What does the jwt.WithoutClaimsValidation() option disable?",
      "Expired (exp) and not-yet-valid (nbf) tokens are accepted indefinitely.",
    ],
    explanation: {
      rootCause: "The jwt.WithoutClaimsValidation() option completely disables validation of the time claims exp and nbf, making compromised tokens valid forever.",
      exploitation: "A leaked or expired access token remains valid indefinitely.",
      fixNotes: "Remove jwt.WithoutClaimsValidation(); to compensate for clock skew use jwt.WithLeeway(...) and add aud/iss checks.",
      interviewChecklist: [
        "Find jwt.WithoutClaimsValidation()",
        "Propose jwt.WithLeeway() + aud/iss validation",
      ],
    },
  },
  "go-jwt-parse-unverified-03": {
    title: "Go (golang-jwt/jwt/v5): Extracting data via ParseUnverified without signature verification",
    hints: [
      "Is the cryptographic JWT signature verified here?",
      "Pay attention to the method name: parser.ParseUnverified(...).",
      "Any client can put {\"sub\":\"1\",\"is_admin\":true} into the Base64 token string.",
    ],
    explanation: {
      rootCause: "The ParseUnverified method decodes the JWT payload without verifying the signature or expiration.",
      exploitation: "The attacker builds an arbitrary JSON with is_admin: true, encodes it in Base64Url, and sends it with an empty/any signature.",
      fixNotes: "For authentication use only jwt.ParseWithClaims with a verification key and jwt.WithValidMethods(...).",
      interviewChecklist: [
        "Point out ParseUnverified without signature verification",
        "Replace with jwt.ParseWithClaims + WithValidMethods",
      ],
    },
  },
  "php-jwt-alg-none-04": {
    title: "PHP: Accepting unsigned tokens with alg: none in a custom handler",
    hints: [
      "Look at the $header['alg'] check before hash_hmac().",
      "The alg === \"none\" branch returns $payload without signature verification!",
      "In addition, the function does not check exp / aud / iss.",
    ],
    explanation: {
      rootCause: "Explicit support for alg === \"none\" allows completely bypassing HMAC signature verification when a token with an empty third part is supplied.",
      exploitation: "The attacker sends base64url({\"alg\":\"none\",\"typ\":\"JWT\"}).base64url({\"sub\":1,\"role\":\"admin\"}). and passes authentication.",
      fixNotes: "Remove alg: none support, strictly match $header[\"alg\"] === \"HS256\", check exp, and use a proven library (firebase/php-jwt).",
      interviewChecklist: [
        "Find the alg === \"none\" branch",
        "Strictly require the expected algorithm (\"HS256\") and check exp",
      ],
    },
  },
  "php-jwt-missing-aud-iss-05": {
    title: "PHP (firebase/php-jwt): Missing aud and iss validation in a shared SSO infrastructure",
    hints: [
      "firebase/php-jwt verifies the RS256 signature and the exp/nbf timestamps. What else needs to be checked with SSO?",
      "If one SSO server issues tokens for different services, a token from another application has a valid $ssoPublicKey signature.",
      "The $decoded->iss (issuer) and $decoded->aud (target audience) checks are missing.",
    ],
    explanation: {
      rootCause: "JWT::decode() does not validate the aud (audience) and iss (issuer) claims. In an SSO infrastructure, a token issued for a secondary service is accepted by the billing API.",
      exploitation: "The attacker obtains a valid JWT for a less privileged service (or a sandbox) from the same SSO and uses it against billing.",
      fixNotes: "After decoding, always verify that $decoded->iss matches and that the current service's identifier is present in $decoded->aud.",
      interviewChecklist: [
        "Understand the Cross-Service Token Reuse problem (missing aud/iss)",
        "Add strict $decoded->iss and $decoded->aud validation",
      ],
    },
  },
  "php-jwt-hardcoded-secret-06": {
    title: "PHP: Weak hardcoded default secret when the environment variable is missing",
    hints: [
      "Look at how the $secret variable is formed.",
      "The ?: operator substitutes a predictable string from the source code if APP_JWT_SECRET is not set.",
      "With such a key the attacker can sign any HS256 tokens themselves.",
    ],
    explanation: {
      rootCause: "A hardcoded fallback secret in the code allows forging any HS256 signature if the APP_JWT_SECRET environment variable is not set (and a short string key is also easy to brute-force).",
      exploitation: "On a deployment misconfiguration, any user can sign arbitrary JWTs with the key \"dev_local_secret_key_123\".",
      fixNotes: "Remove the default value and exit the service with an error if a cryptographically strong secret (>= 256 bits) is absent.",
      interviewChecklist: [
        "Find the fallback secret in getenv(...) ?: '...'",
        "Remove the default key and require >= 32 bytes of entropy",
      ],
    },
  },
  "ts-jwt-missing-algorithms-07": {
    title: "TypeScript (Node.js + jsonwebtoken): Missing algorithms parameter when verifying with a public key",
    hints: [
      "What is passed as the second and third arguments to jwt.verify(token, PUBLIC_KEY)?",
      "The { algorithms: [\"RS256\"] } option is missing.",
      "In some versions/configurations this opens an RS256 -> HS256 attack (Algorithm Confusion) using PUBLIC_KEY as the HMAC secret.",
    ],
    explanation: {
      rootCause: "Calling jwt.verify(token, PUBLIC_KEY) without explicitly restricting { algorithms: [\"RS256\"] } allows, in vulnerable versions/configurations, accepting an HS256 token signed with the contents of the public key.",
      exploitation: "The attacker signs a JWT with the HS256 algorithm, using the PEM text of the public key as the secret.",
      fixNotes: "Always explicitly pass { algorithms: [\"RS256\"] } (as well as audience and issuer) as the third argument to jwt.verify().",
      interviewChecklist: [
        "Notice the missing { algorithms: ['RS256'] } in jwt.verify()",
        "Explain the Algorithm Confusion risk (RS256 -> HS256)",
      ],
    },
  },
  "ts-jwt-ignore-expiration-08": {
    title: "TypeScript (Node.js + jsonwebtoken): ignoreExpiration flag enabled and no audience",
    hints: [
      "Look at the options in jwt.verify().",
      "ignoreExpiration: true completely disables token lifetime (exp) validation.",
      "audience and issuer are also not checked.",
    ],
    explanation: {
      rootCause: "The ignoreExpiration: true option makes tokens valid forever, and the absence of audience and issuer allows reusing tokens from other services.",
      exploitation: "Expired or leaked tokens continue to work indefinitely.",
      fixNotes: "Remove ignoreExpiration: true and add mandatory audience and issuer validation.",
      interviewChecklist: [
        "Remove ignoreExpiration: true",
        "Add audience and issuer checks",
      ],
    },
  },
  "ts-session-fixation-secret-09": {
    title: "TypeScript (Express + express-session): Weak session secret and session ID fixation on login",
    hints: [
      "There are three session security problems here: the secret, cookie flags, and login behavior.",
      "On login, data is written to the old session without regenerating its ID (Session Fixation).",
      "Call req.session.regenerate(), remove the fallback secret, and set secure: true, sameSite: \"lax\".",
    ],
    explanation: {
      rootCause: "1) req.session.regenerate() is missing on authentication (Session Fixation). 2) A predictable fallback secret \"fallback-secret-key\". 3) cookie.secure: false (sent over HTTP) and no sameSite.",
      exploitation: "The attacker forces a known session ID on the victim before login (or forges the cookie signature with the fallback secret), then uses the same session after the victim logs in.",
      fixNotes: "Call req.session.regenerate() on successful authentication, remove the fallback secret, and enable secure: true, sameSite: \"lax\".",
      interviewChecklist: [
        "Recognize Session Fixation (no req.session.regenerate())",
        "Point out the weak fallback secret and cookie.secure: false",
      ],
    },
  },
  "java-jwt-jjtw-parseclaimsjwt-10": {
    title: "Java (JJWT): Using parseClaimsJwt() to parse signed tokens",
    hints: [
      "Look carefully at the method name on line 19: parseClaimsJwt vs parseClaimsJws.",
      "In JJWT the parseClaimsJwt() method is intended ONLY for unsigned JWTs (alg: none)!",
      "To verify the cryptographic signature call parseClaimsJws(token) (or parseSignedClaims() in JJWT 0.12+).",
    ],
    explanation: {
      rootCause: "The parseClaimsJwt() method in JJWT parses only unsigned JWTs and rejects/does not verify the JWS signature, allowing tokens with alg: none to be passed.",
      exploitation: "Any user submits a token with the header {\"alg\":\"none\"} and arbitrary claims without a signature.",
      fixNotes: "Replace parseClaimsJwt(token) with parseClaimsJws(token) (or parseSignedClaims(token) in JJWT 0.12+).",
      interviewChecklist: [
        "Know the critical difference between parseClaimsJwt() and parseClaimsJws() in JJWT",
        "Replace with parseClaimsJws() / parseSignedClaims()",
      ],
    },
  },
  "java-jwt-auth0-dynamic-alg-11": {
    title: "Java (Auth0 java-jwt): Dynamic selection of the verification algorithm from the token header",
    hints: [
      "The verification algorithm is chosen based on unverified.getAlgorithm() from the unverified token.",
      "There are two vulnerabilities here at once: case \"none\" -> Algorithm.none() and case \"HS256\" -> HMAC256(rawPublicKeyBytes).",
      "Pin a single expected algorithm Algorithm.RSA256(publicKey, null) when creating the JWTVerifier.",
    ],
    explanation: {
      rootCause: "Trusting the alg field from the unverified token header allows bypassing signature verification both via Algorithm.none() and via RS256 -> HS256 substitution with the public key.",
      exploitation: "The attacker submits a token with alg: \"none\" without a signature or signs an HS256 token with rawPublicKeyBytes.",
      fixNotes: "Create the JWTVerifier once with a strictly set Algorithm.RSA256(publicKey, null) and withAudience/withIssuer checks.",
      interviewChecklist: [
        "Show the two vulnerabilities: Algorithm.none() and RS256 -> HS256",
        "Remove the switch and pin Algorithm.RSA256 + withAudience/withIssuer",
      ],
    },
  },
  "java-jwt-spring-default-secret-12": {
    title: "Java (Spring Boot + JJWT): Hardcoded secret in @Value and missing aud validation",
    hints: [
      "Look at the Spring @Value(\"${property:default}\") syntax in the constructor.",
      "If the security.jwt.secret property is not set, a predictable key from the code is used.",
      "Also, parserBuilder() lacks requireAudience(...) and requireIssuer(...).",
    ],
    explanation: {
      rootCause: "The default value in @Value(\"${security.jwt.secret:...}\") leaves a predictable secret in the code, and the absence of requireAudience/requireIssuer allows using tokens from other services.",
      exploitation: "When the property is not set in the environment (or the source is leaked), the attacker signs valid tokens with the known key.",
      fixNotes: "Remove the default value from @Value (so the app fails at startup without the key) and add requireAudience / requireIssuer.",
      interviewChecklist: [
        "Find the default secret in @Value(\"${...:default}\")",
        "Add requireAudience and requireIssuer in parserBuilder",
      ],
    },
  },
  "go-safe-jwt-rs256-14": {
    title: "Go (golang-jwt/jwt/v5): Bearer token verification middleware",
    hints: [
      "Can the attacker substitute the algorithm from RS256 to HS256 or none?",
      "Look at jwt.WithValidMethods([\"RS256\"]) and the t.Method.Alg() check.",
      "Mandatory claims iss, aud and exp (WithExpirationRequired) are also verified.",
    ],
    explanation: {
      rootCause: "This code is SAFE from algorithm substitution (Algorithm Confusion), tokens without exp, and iss/aud forgery.",
      exploitation: "The library rejects any algorithm other than RS256 before signature verification, and the key is always returned strictly as *rsa.PublicKey.",
      fixNotes: "Correct JWT verification in Go: WithValidMethods + Keyfunc check + WithIssuer/WithAudience/WithExpirationRequired.",
      interviewChecklist: [
        "Confirm the ban on HS256/none via WithValidMethods([\"RS256\"])",
        "Note the mandatory validation of iss, aud and exp",
      ],
    },
  },
}
export default map

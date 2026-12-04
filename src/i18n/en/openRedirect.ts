import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  "go-open-redirect-logout-01": {
    title: "Go (net/http): Direct redirect via the next parameter after account logout",
    hints: [
      "Where can the ?next= query parameter lead when http.Redirect is called?",
      "The next parameter is not checked for a relative path at all.",
      "The link /logout?next=https://evil-phish.tld will redirect the user to a phishing site.",
    ],
    explanation: {
      rootCause: "Passing the unvalidated next query parameter directly into http.Redirect opens an Open Redirect.",
      exploitation: "The attacker distributes a link on a legitimate domain with ?next=https://phishing.tld, increasing the victim's trust in the post-logout navigation.",
      fixNotes: "Accept only relative paths within the site, verifying via url.Parse that Scheme and Host are empty and the path does not start with // or /\\.",
      interviewChecklist: [
        "Find the direct http.Redirect(..., next)",
        "Check Scheme == \"\" && Host == \"\" and a single leading /",
      ],
    },
  },
  "go-open-redirect-slash-bypass-02": {
    title: "Go (net/http): Bypassing the strings.HasPrefix(next, \"/\") check via //evil.com",
    hints: [
      "The !strings.HasPrefix(target, \"/\") check is already there. Which URL starts with / but leads to an external site?",
      "Protocol-relative URLs like //attacker.tld or /\\attacker.tld start with /.",
      "Browsers treat Location: //attacker.tld as navigation to an external domain!",
    ],
    explanation: {
      rootCause: "Checking for a single leading slash lets through protocol-relative URLs (//attacker.tld) and strings with a backslash (/\\attacker.tld), which browsers treat as external navigation.",
      exploitation: "A request with ?redirect_to=//attacker.tld passes HasPrefix(\"/\") and redirects the user to attacker.tld after login.",
      fixNotes: "Forbid a second / or \\ character after the leading slash and verify via url.Parse that u.Host == \"\" and u.Scheme == \"\".",
      interviewChecklist: [
        "Know the HasPrefix(\"/\") bypass via //evil.com and /\\evil.com",
        "Add a u.Host == \"\" && u.Scheme == \"\" check and forbid // and /\\",
      ],
    },
  },
  "go-open-redirect-oauth-prefix-03": {
    title: "Go (OAuth2 / SSO): Loose prefix check of redirect_uri when issuing an authorization code",
    hints: [
      "What can go wrong when checking strings.HasPrefix(redirectURI, \"https://partner.example.ru\")?",
      "The domain https://partner.example.ru.attacker.tld or https://***@attacker.tld starts with the same prefix!",
      "In OAuth 2.0 redirect_uri must be compared by strict character-by-character equality (exact match) against a list of registered URIs.",
    ],
    explanation: {
      rootCause: "The prefix check strings.HasPrefix(redirectURI, client.BaseRedirectURI) lets through subdomains/domains like https://partner.example.ru.attacker.tld and userinfo URLs @attacker.tld.",
      exploitation: "The attacker supplies redirect_uri=https://partner.example.ru.attacker.tld/cb, and the one-time authorization code is sent to their server — a full Account Takeover.",
      fixNotes: "Per the OAuth 2.0 spec, redirect_uri must be compared by strict character-by-character equality against a list of the client's pre-registered URIs.",
      interviewChecklist: [
        "Show the strings.HasPrefix bypass via .attacker.tld and @attacker.tld",
        "Point out the criticality in OAuth2 (authorization code leak -> Account Takeover)",
        "Require exact match against the list of registered URIs",
      ],
    },
  },
  "php-open-redirect-location-04": {
    title: "PHP: Unvalidated Location header when switching region or language",
    hints: [
      "Where does the $_POST[\"return_url\"] parameter end up?",
      "The value is substituted directly into the Location header without checking the domain or relativity.",
      "After submitting the form the user can be redirected to a phishing site.",
    ],
    explanation: {
      rootCause: "Direct substitution of the POST parameter return_url into the HTTP Location header without validation.",
      exploitation: "The attacker forges a form (or passes return_url=https://evil.tld) and leads the user to an external resource.",
      fixNotes: "Check return_url for the absence of scheme/host (strictly a relative path) or match the host against a list of trusted domains.",
      interviewChecklist: [
        "Find the unvalidated $returnUrl in header(\"Location: ...\")",
        "Restrict to relative paths only (no scheme/host and no //)",
      ],
    },
  },
  "php-open-redirect-regex-05": {
    title: "PHP: Unanchored regular expression when validating the redirect domain",
    hints: [
      "Look at the end of the regular expression #^https://(www\\.)?marketplace\\.ru#i.",
      "The regex has no end-of-string anchor ($) or path separator (/).",
      "Domains https://marketplace.ru.evil.com and https://***@evil.com successfully pass preg_match!",
    ],
    explanation: {
      rootCause: "The regular expression lacks an end-of-authority anchor (/ or $), which allows appending any domain suffix or @evil.com.",
      exploitation: "Passing https://marketplace.ru.evil.com or https://***@evil.com passes the regex and leads the victim to evil.com.",
      fixNotes: "Parse the URL via parse_url(), check scheme === \"https\", and compare the host by strict equality against a list of allowed domains.",
      interviewChecklist: [
        "Show the regex bypass without $ / / via .evil.com and @evil.com",
        "Replace the regex with parse_url() + a host whitelist",
      ],
    },
  },
  "php-open-redirect-oauth-host-only-06": {
    title: "PHP (OAuth / SSO): Checking only the redirect_uri domain without pinning the callback path",
    hints: [
      "The domain is checked strictly against a whitelist. What is the problem when issuing an SSO access_token?",
      "Only the host is checked, but not the path and scheme (https)!",
      "The attacker can point to a page with an Open Redirect or UGC on the same domain and intercept the token via Referer (also, the token should not be passed in the query in OAuth).",
    ],
    explanation: {
      rootCause: "Checking only the host without pinning the exact callback path (and https scheme) allows directing an OAuth/SSO token to any page of a trusted domain (for example, one with an Open Redirect or external resources).",
      exploitation: "Specifying redirect_uri = https://seller.marketplace.ru/go?to=https://evil.tld leads to an access_token leak (and in general via Referer when external resources are loaded).",
      fixNotes: "For OAuth/SSO, pin the full URI down to the scheme and path and use Authorization Code + PKCE instead of passing the token in the URL.",
      interviewChecklist: [
        "Understand the Open Redirect Chaining / token leak via Referer risk when only the domain is checked",
        "Require an exact match of the full callback URI (scheme + host + path)",
      ],
    },
  },
  "ts-open-redirect-express-slash-07": {
    title: "TypeScript (Express): Bypassing the startsWith(\"/\") check in the login handler",
    hints: [
      "Which string passes nextParam.startsWith(\"/\") but leads out of the application?",
      "Protocol-relative URLs //evil.com or /\\evil.com.",
      "Validate the origin via new URL(nextParam, \"https://placeholder.local\").origin === \"https://placeholder.local\" and forbid // and /\\.",
    ],
    explanation: {
      rootCause: "Express res.redirect() sends the string into Location without normalization, so //evil.com and /\\evil.com pass the startsWith(\"/\") check.",
      exploitation: "Passing ?next=//evil.com after login redirects the user to an external site.",
      fixNotes: "Validate via new URL(nextParam, \"https://placeholder.local\") and ensure the origin did not change and the string does not start with // or /\\.",
      interviewChecklist: [
        "Show the startsWith(\"/\") bypass via //evil.com",
        "Validate via new URL(..., placeholder) + forbid // and /\\",
      ],
    },
  },
  "ts-open-redirect-oauth-regex-08": {
    title: "TypeScript (OAuth2 Authorize): Subdomain check via a regular expression without a host boundary",
    hints: [
      "Look at the TRUSTED_SUBDOMAIN_RE regular expression on line 3.",
      "After \\.example\\.com there is no host-end boundary ($ or /).",
      "The address https://lk.example.com.attacker.tld/cb will pass the regex and receive the authCode!",
    ],
    explanation: {
      rootCause: "The absence of a host-name-end boundary in TRUSTED_SUBDOMAIN_RE allows appending an arbitrary domain after .example.com.",
      exploitation: "Passing redirect_uri=https://lk.example.com.attacker.tld/cb results in the authCode being sent to the attacker's server.",
      fixNotes: "Do not use regular expressions to validate an OAuth redirect_uri — compare the address against a strict list of registered callback URIs.",
      interviewChecklist: [
        "Find the missing host-end boundary in TRUSTED_SUBDOMAIN_RE",
        "Replace the regex with an exact match against a Set of registered callback URIs",
      ],
    },
  },
  "ts-open-redirect-sso-state-09": {
    title: "TypeScript (SSO Callback): Unsigned state parameter with a returnTo return address",
    hints: [
      "Where does destination come from on the SSO callback?",
      "The state parameter is simply decoded from base64url without signature/session-binding validation and without validating returnTo.",
      "The attacker crafts a login link with their own state = base64url({\"returnTo\":\"https://evil.tld\"}) — here is both an Open Redirect and a Login CSRF.",
    ],
    explanation: {
      rootCause: "The unsigned state parameter is decoded directly, and the extracted decoded.returnTo is passed into res.redirect() without checking that it is an internal path.",
      exploitation: "The victim follows a link to the SSO with a tampered state and, after a successful login, is redirected to a phishing site (Login CSRF is also possible).",
      fixNotes: "Bind state to the server-side session (or store returnTo on the server keyed by state) and validate the return address as belonging to internal paths.",
      interviewChecklist: [
        "See the Open Redirect via the decoded returnTo from an unsigned state",
        "Mention binding state to the session (Login CSRF protection) + returnTo validation",
      ],
    },
  },
  "java-open-redirect-spring-prefix-10": {
    title: "Java (Spring MVC): redirect: prefix with only a leading-slash check",
    hints: [
      "What will Spring MVC produce when returning \"redirect://attacker.tld\"?",
      "The response header will be Location: //attacker.tld.",
      "Check via URI.create(next) that host == null && scheme == null and there is no // or /\\.",
    ],
    explanation: {
      rootCause: "The next.startsWith(\"/\") check lets through a protocol-relative URL (//attacker.tld), which Spring MVC emits as Location: //attacker.tld.",
      exploitation: "A request /auth/continue?next=//attacker.tld redirects the user to attacker.tld.",
      fixNotes: "Check via URI.create(next) that getHost() == null && getScheme() == null and the string starts with a single /, not // or /\\.",
      interviewChecklist: [
        "Show the startsWith(\"/\") bypass via //attacker.tld in Spring MVC",
        "Add a URI.create() check (scheme == null, host == null) and forbid // /\\",
      ],
    },
  },
  "java-open-redirect-oauth-endswith-11": {
    title: "Java (OAuth2): endsWith(\"marketplace.ru\") bug without a leading dot",
    hints: [
      "Which foreign domain passes the host.toLowerCase().endsWith(\"marketplace.ru\") check?",
      "Any domain like fakemarketplace.ru or evil-marketplace.ru! Plus the https scheme is not checked.",
      "For OAuth2 the full redirectUri must be compared exactly against a list of pre-registered addresses.",
    ],
    explanation: {
      rootCause: "endsWith(\"marketplace.ru\") without a leading dot lets through any domain ending in those characters (fakemarketplace.ru), and it also does not check the https scheme or the path.",
      exploitation: "The attacker registers the domain evilmarketplace.ru and intercepts secret_oauth_code_123 from redirect_uri.",
      fixNotes: "For OAuth2 always check the exact match of the full redirect_uri (https scheme + host + path) against the client's list of registered addresses.",
      interviewChecklist: [
        "Show the endsWith(\"marketplace.ru\") bypass via evilmarketplace.ru",
        "Point out the need for an exact match of the full redirect_uri in OAuth2",
      ],
    },
  },
  "java-open-redirect-spring-handler-12": {
    title: "Java (Spring Security): Custom AuthenticationSuccessHandler with a redirect via a query parameter",
    hints: [
      "The standard SavedRequest in Spring Security is safe, but what does the overridden onAuthenticationSuccess do?",
      "It reads request.getParameter(\"redirect_uri\") directly and passes it into sendRedirect().",
      "You need to remove reading the unvalidated parameter or check it via UrlUtils.isValidRedirectUrl / a host whitelist.",
    ],
    explanation: {
      rootCause: "Overriding onAuthenticationSuccess with a direct read of request.getParameter(\"redirect_uri\") bypasses Spring Security's built-in protection and passes an arbitrary URL into sendRedirect.",
      exploitation: "After a successful login with ?redirect_uri=https://phishing.tld, the user is automatically redirected to the attacker's site.",
      fixNotes: "Remove the read of the unvalidated parameter or validate targetUrl as a strictly relative path / a whitelist of trusted hosts.",
      interviewChecklist: [
        "Find the direct sendRedirect via request.getParameter(\"redirect_uri\")",
        "Propose strict relative-path validation / a host whitelist",
      ],
    },
  },
  "go-safe-open-redirect-15": {
    title: "Go (net/http): Redirect to the return page after logout",
    hints: [
      "Check whether bypasses like https://evil.com, //evil.com or /\\evil.com pass.",
      "The function cuts off // and /\\ at the start and also requires empty u.Scheme and u.Host after url.Parse.",
      "Any mismatch falls back to \"/\".",
    ],
    explanation: {
      rootCause: "This code is SAFE from Open Redirect.",
      exploitation: "Protocol-relative URLs (//evil.com), slash-backslash (/\\evil.com) and absolute URLs are rejected by the isSafeRelativeRedirect check.",
      fixNotes: "A single strings.HasPrefix(next, \"/\") check is not enough because of \"//evil.com\", but here //, /\\ and u.Host != \"\" are correctly closed.",
      interviewChecklist: [
        "Confirm the blocking of //evil.com and /\\evil.com",
        "Check u.Scheme == \"\" && u.Host == \"\" after url.Parse",
      ],
    },
  },
}
export default map

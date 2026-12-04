import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'go-cors-reflect-origin-credentials-01': {
    title: 'Go (net/http): Reflecting an arbitrary Origin with Access-Control-Allow-Credentials: true',
    hints: [
      'What happens when the Origin header is copied into Access-Control-Allow-Origin without checking?',
      'With Access-Control-Allow-Credentials: true, any third-party site can do fetch(..., { credentials: "include" }).',
      'This lets another domain read private API responses on behalf of an authenticated user.',
    ],
    explanation: {
      rootCause:
        'The middleware reflects any non-empty Origin header into Access-Control-Allow-Origin together with Access-Control-Allow-Credentials: true (and without a Vary: Origin header).',
      exploitation:
        'The attacker hosts JS on https://evil.test; when an authenticated victim opens the page, the browser sends cookies and lets the script read confidential API responses (tokens, PII).',
      fixNotes:
        'Check Origin against a strict allowlist of exact domains (exact match) and add Vary: Origin so the cache/CDN does not mix responses for different origins.',
      interviewChecklist: [
        'Understand the combination of arbitrary Origin + Access-Control-Allow-Credentials: true',
        'Propose a strict allowlist of exact origins',
        'Mention the Vary: Origin header with dynamic Allow-Origin',
      ],
    },
  },
  'ts-cors-endswith-subdomain-bypass-02': {
    title: 'TypeScript (Express): Checking Origin via endsWith without a subdomain boundary',
    hints: [
      'Which third-party domain will pass the check origin.endsWith("corp-portal.internal")?',
      'For example, https://evilcorp-portal.internal or http://attacker-corp-portal.internal!',
      'Also the scheme (https://) and port are not checked.',
    ],
    explanation: {
      rootCause:
        'The endsWith("corp-portal.internal") check does not verify the dot before the domain and does not parse the URL host/scheme, so it lets through any similar domains ending with that substring.',
      exploitation:
        'The attacker registers the domain `evilcorp-portal.internal` (or `https://notcorp-portal.internal`) and with `Allow-Credentials: true` reads the victim authenticated API responses.',
      fixNotes:
        'For Origin checking use an exact Set of allowed origins (scheme + host + port) or parse `new URL(origin)` with a `protocol === "https:"` check and an exact `hostname` match.',
      interviewChecklist: [
        'Show the endsWith bypass via a domain like evilcorp-portal.internal',
        'Point out the importance of checking the scheme (https) and Vary: Origin',
      ],
    },
  },
  'python-fastapi-cors-regex-unescaped-dot-03': {
    title: 'Python (FastAPI): Unescaped dot in allow_origin_regex',
    hints: [
      'Look carefully at the allow_origin_regex regular expression on line 8.',
      'The first dot (\\.) is escaped, but the second one is not (`example.com`)!',
      'In regex an unescaped dot `.` matches any character (for example, `https://exampleXcom`).',
    ],
    explanation: {
      rootCause:
        'In the regex `^https://([a-z0-9-]+\\.)?example.com$` the dot before `com` is not escaped (`\\.`), so it matches an arbitrary character.',
      exploitation:
        'The attacker registers the domain `exampleecom` / `example-com` (or in a broader regex — `example1.com`) and with `allow_credentials=True` gets cross-domain access to the API with the user cookies.',
      fixNotes:
        'Prefer an explicit allow_origins list over allow_origin_regex; if a regex is required, escape all dots (`\\.`) and do not use wildcard methods/headers unnecessarily.',
      interviewChecklist: [
        'Find the unescaped dot in example.com in the regex',
        'Note the danger of combining it with allow_credentials=True',
        'Recommend an explicit allow_origins list',
      ],
    },
  },
  'go-cors-null-and-hasprefix-04': {
    title: 'Go (net/http): Allowing Origin: null and a strings.HasPrefix check',
    hints: [
      'There are two errors at once in the if condition on line 11.',
      '1) Any site can generate Origin: null via <iframe sandbox> or a data: URI! 2) strings.HasPrefix("https://app.company.com") lets through https://app.company.com.evil.test.',
      'Both bypasses combined with Allow-Credentials: true give full cross-domain access.',
    ],
    explanation: {
      rootCause:
        'First, origin == "null" is easily spoofed by any site via `<iframe sandbox>`. Second, strings.HasPrefix(origin, "https://app.company.com") does not check the end of the host and lets through domains like `https://app.company.com.attacker.tld`.',
      exploitation:
        'The attacker loads a script inside `<iframe sandbox srcdoc="...">` on their site, the browser sends `Origin: null` together with cookies, and the server allows reading the response.',
      fixNotes:
        'Never trust `Origin: null` with `Allow-Credentials: true` and do not use a prefix check without URL parsing.',
      interviewChecklist: [
        'Know how any site sends Origin: null (<iframe sandbox>)',
        'Show the HasPrefix bypass via https://app.company.com.evil.test',
        'Use an exact origin comparison in an allowlist',
      ],
    },
  },
  'python-flask-csrf-update-email-05': {
    title: 'Python (Flask): Changing email via a POST form without a CSRF token',
    hints: [
      'The endpoint authorizes the user by a Flask session cookie and accepts an ordinary HTML form (request.form).',
      'Is there a CSRF token check or confirmation with the current password?',
      'A third-party site can send a hidden <form method="POST"> and change the victim email (Account Takeover).',
    ],
    explanation: {
      rootCause:
        'A critical action (changing the email used for password reset) is performed by session cookie without a CSRF token check and without re-authentication (current password / 2FA).',
      exploitation:
        'The victim opens an attacker page with a hidden auto-submitting HTML form to `/account/email` with `email=attacker@evil.test`. The browser attaches the session cookie, and the account is re-bound to the attacker.',
      fixNotes:
        'For forms with session cookies a CSRF token (Synchronizer Token / Double Submit) is mandatory, and critical account changes must require re-authentication.',
      interviewChecklist: [
        'Recognize CSRF on cookie authentication with request.form',
        'Note the Account Takeover risk when changing email without password confirmation',
        'Propose CSRFProtect + SameSite=Lax/Strict + password confirmation',
      ],
    },
  },
  'ts-express-csrf-disable-2fa-06': {
    title: 'TypeScript (Express): Disabling 2FA by session cookie without CSRF protection',
    hints: [
      'Note that the application connects express.urlencoded and authenticates by req.cookies["sid"].',
      'Disabling 2FA requires neither a CSRF token, nor a Content-Type: application/json check, nor OTP/password entry.',
      'An ordinary cross-site POST (form or fetch no-cors) will disable 2FA for an authenticated victim.',
    ],
    explanation: {
      rootCause:
        'The 2FA disable endpoint relies only on the `sid` cookie, accepts `application/x-www-form-urlencoded` (a simple request without CORS preflight) and checks neither a CSRF token nor the current password/OTP code.',
      exploitation:
        'The attacker lures the victim to their site, sends a cross-domain POST request to `/api/security/2fa/disable`, and the account two-factor protection is disabled without the user knowledge.',
      fixNotes:
        'Critical security operations (disabling 2FA, changing password) require both CSRF protection (SameSite + CSRF token) and step-up authentication (password/OTP).',
      interviewChecklist: [
        'See the session cookie + express.urlencoded without a CSRF token',
        'Point out the lack of a step-up check (password / OTP code) when disabling 2FA',
      ],
    },
  },
  'go-csrf-method-not-checked-phone-07': {
    title: 'Go (net/http): Changing the recovery phone without a CSRF and HTTP method check (accepts GET)',
    hints: [
      'Is r.Method checked in SetRecoveryPhoneHandler?',
      'r.FormValue("phone") in Go reads parameters both from the POST body and from the URL query (?phone=...) on a GET request!',
      'A state change via GET bypasses even SameSite=Lax cookies (on navigation) and is not protected against CSRF.',
    ],
    explanation: {
      rootCause:
        'The handler does not check the HTTP method (r.Method == http.MethodPost), uses r.FormValue() (which reads query parameters on GET) and checks neither a CSRF token nor the current password.',
      exploitation:
        'It is enough to embed `<img src="https://app.example.com/recovery/phone?phone=+799****1122">` or a link — the GET request fires with the victim cookies, binding the attacker phone for account recovery.',
      fixNotes:
        'State-changing endpoints must accept only POST/PUT/PATCH/DELETE (not GET), use SameSite=Lax/Strict and check a CSRF token.',
      interviewChecklist: [
        'Note that r.FormValue() also works for GET requests (no r.Method check)',
        'Explain that the lack of a CSRF token leads to recovery phone swapping',
      ],
    },
  },
  'ts-csrf-samesite-none-webhook-08': {
    title: 'TypeScript (Express): Session cookie with SameSite=None and changing the webhook without CSRF',
    hints: [
      'What does the sameSite: "none" flag mean for the session cookie sid?',
      'The browser will send the sid cookie on ANY cross-site requests, including POST forms from third-party sites.',
      'And on POST /settings/webhook there is no CSRF token — the attacker will swap webhookUrl and intercept all events!',
    ],
    explanation: {
      rootCause:
        'The session cookie is issued with `sameSite: "none"`, completely disabling the built-in browser CSRF protection, and the `/settings/webhook` endpoint does not check a CSRF token.',
      exploitation:
        'Via a hidden form on an external site the attacker sends a POST to `/settings/webhook` with `webhookUrl=https://evil.test/hook`. The `sid` cookie is automatically attached, and the service starts sending private events to the attacker server.',
      fixNotes:
        'For session cookies use `sameSite: "lax"` (or `"strict"`), not `"none"`, and complement it with CSRF token checks on mutating endpoints.',
      interviewChecklist: [
        'Understand that sameSite: "none" disables the browser CSRF protection',
        'Point out the lack of a CSRF token in /settings/webhook and event leakage via webhookUrl swapping',
      ],
    },
  },
  'python-fastapi-log-all-headers-09': {
    title: 'Python (FastAPI): Logging dict(request.headers) with Authorization and Cookie',
    hints: [
      'Which sensitive headers are inside dict(request.headers)?',
      'Authorization (Bearer JWT / API keys), Cookie (sessions), X-API-Key, Proxy-Authorization.',
      'All these secrets end up in plain text in the centralized logging system (ELK/Datadog/Loki).',
    ],
    explanation: {
      rootCause:
        'The access-log middleware serializes the whole request.headers dict without redacting sensitive headers.',
      exploitation:
        'Any developer, analyst or attacker with log read access gets valid Bearer tokens, API keys and user session cookies (Session Hijacking).',
      fixNotes:
        'Log only an explicitly allowed list of headers (X-Request-ID, User-Agent) or mask Authorization/Cookie/X-API-Key before writing to the log.',
      interviewChecklist: [
        'Point out the leakage of Authorization, Cookie and API keys into access logs',
        'Propose a logged-header allowlist or masking [REDACTED]',
      ],
    },
  },
  'go-slog-password-otp-leak-10': {
    title: 'Go (slog): Writing a LoginPayload struct with Password and OTPCode to the log',
    hints: [
      'What will slog.Warn("failed login attempt", "payload", payload, ...) write?',
      'By default slog will output all exported fields of the LoginPayload struct — including Password and OTPCode in plain text!',
      'In Go, to protect against accidental secret logging, one implements the slog.LogValuer interface.',
    ],
    explanation: {
      rootCause:
        'On a failed login the whole LoginPayload struct is logged, containing the user plain password and OTP code. On a password typo the real password (or close to it) and an active OTP code settle in the logs.',
      exploitation:
        'Log access (or an insider) exposes user passwords and one-time codes, allowing their accounts to be compromised.',
      fixNotes:
        'Log only username and remote_addr, and at the struct level implement a `LogValue() slog.Value` method (the `slog.LogValuer` interface) so the password and OTP never end up in the log.',
      interviewChecklist: [
        'Notice the logging of Password and OTPCode inside the payload struct',
        'Know the idiomatic protection in Go — implementing slog.LogValuer',
      ],
    },
  },
  'ts-pino-axios-error-token-leak-11': {
    title: 'TypeScript (Pino / Axios): Logging an AxiosError object with the Authorization header',
    hints: [
      'What is inside the AxiosError object (err) when axios.get fails with an error?',
      'AxiosError stores the err.config field (including err.config.headers.Authorization with Bearer apiToken)!',
      'Pino serializes the nested properties of the error object entirely into a JSON log.',
    ],
    explanation: {
      rootCause:
        'When a request fails axios throws an AxiosError, inside which (`err.config.headers`) the whole set of request headers is preserved, including `Authorization: Bearer *** Passing the raw `err` to Pino writes the token to the logs.',
      exploitation:
        'On any network error or 5xx from billing.internal the service `apiToken` ends up in the log aggregator in plain text.',
      fixNotes:
        'Never pass a raw AxiosError to a structured logger (or configure Pino `redact: ["err.config.headers.authorization", "*.headers.Authorization"]`), log only the status code, message and error code.',
      interviewChecklist: [
        'Know that AxiosError contains err.config.headers with authorization tokens',
        'Propose extracting safe error fields or configuring redact in Pino',
      ],
    },
  },
  'python-log-password-reset-link-12': {
    title: 'Python (logging): Writing a one-time password reset link with a token to the log',
    hints: [
      'What happens when reset_link is written to logger.info?',
      'A one-time password reset link contains a secret reset_token.',
      'Anyone who reads the logs (support, developers, SIEM) can follow the link and take over another account.',
    ],
    explanation: {
      rootCause:
        'The full password reset link is written to the log together with the secret `reset_token`, which is equivalent to logging a password.',
      exploitation:
        'An employee with log access or an attacker who gained access to the log aggregator can trigger a password reset for any email (including admins) and take valid links from the logs (Account Takeover).',
      fixNotes:
        'Log the fact of the event (and if needed a hash/ID of the request), but never log the reset_token itself, OTP codes or magic links. In the DB it is also worth storing a hash of reset_token.',
      interviewChecklist: [
        'See the reset_token leakage in logger.info',
        'Explain the risk of mass Account Takeover via logs',
        'Remove the token/link from the logs',
      ],
    },
  },
  'go-oauth-log-client-secret-13': {
    title: 'Go (OAuth): Logging client_secret and auth code via form.Encode()',
    hints: [
      'What ends up in the form.Encode() string in the log.Printf call?',
      'Both the application secret client_secret and the user one-time authorization code are written to the log!',
      'In addition, it is worth passing an http.Client with an explicit timeout instead of http.PostForm.',
    ],
    explanation: {
      rootCause:
        'log.Printf outputs the encoded OAuth form `form.Encode()`, exposing `client_secret` and `code` in the system logs.',
      exploitation:
        'Leaking `client_secret` compromises the application OAuth client, and leaking `code` allows intercepting token issuance.',
      fixNotes:
        'Never log whole OAuth request bodies (`form.Encode()`). Log only `tokenURL` and `clientID`.',
      interviewChecklist: [
        'Find the client_secret and code leakage in log.Printf',
        'Also note the use of the default http.PostForm without a timeout',
      ],
    },
  },
  'go-concurrent-map-write-panic-14': {
    title: 'Go (net/http): Concurrent write to a global map without a mutex (fatal error)',
    hints: [
      'Each incoming HTTP request in net/http is handled in a separate goroutine.',
      'In Go an ordinary map is not thread-safe for concurrent writes.',
      'A simultaneous write will cause `fatal error: concurrent map writes`, which is NOT caught via recover() and takes down the whole process (DoS)!',
    ],
    explanation: {
      rootCause:
        'The global `lastSeen` map is modified directly from HTTP middleware (running in parallel in different goroutines) without synchronization (`sync.Mutex` / `sync.RWMutex` / `sync.Map`). In addition, the unbounded growth of `lastSeen` by IP leads to a memory leak.',
      exploitation:
        'Two simultaneous HTTP requests cause `fatal error: concurrent map writes` in the Go runtime — the process crashes immediately (even with recovery middleware), giving a trivial DoS.',
      fixNotes:
        'Protect map access with a mutex (or use sync.Map / a sharded LRU cache with TTL to guard against memory leaks).',
      interviewChecklist: [
        'Know that concurrent map writes is a fatal error not catchable via recover()',
        'Propose sync.Mutex / sync.Map',
        'Mention the need for eviction (TTL/LRU) so the map does not grow indefinitely',
      ],
    },
  },
  'go-concurrent-map-goroutine-race-15': {
    title: 'Go (Concurrency): Race between a background map write and a read in ServeHTTP',
    hints: [
      'Is a concurrent map write in Go dangerous even if only ONE goroutine writes and the rest only read?',
      'Yes! In Go even 1 writer + N readers without synchronization cause `fatal error: concurrent map read and map write`.',
      'Also time.Tick inside a goroutine without stopping and reading without RWMutex/atomic.Pointer is a reliability problem.',
    ],
    explanation: {
      rootCause:
        'A background goroutine writes to `fs.flags` every 10 seconds, while `ServeHTTP` concurrently reads from the same map without a mutex or atomic swap.',
      exploitation:
        'When the flag update moment coincides with an HTTP request, the Go runtime terminates the process with `fatal error: concurrent map read and map write` (DoS).',
      fixNotes:
        'Use `sync.RWMutex` (or `atomic.Pointer` with copy-on-write of a new map) for safe reading/updating of the configuration.',
      interviewChecklist: [
        'Know that 1 writer + N readers on an ordinary map in Go also cause a fatal error',
        'Propose sync.RWMutex or atomic.Pointer with an immutable map',
      ],
    },
  },
  'go-rwmutex-rlock-write-bug-16': {
    title: 'Go (sync.RWMutex): Writing to a map under a read lock RLock()',
    hints: [
      'Which lock does GetOrLoad hold on line 11?',
      'RLock() allows MANY goroutines to enter simultaneously!',
      'If the key is not found, several goroutines will reach `c.items[key] = val` and cause a concurrent map write under RLock!',
    ],
    explanation: {
      rootCause:
        'The method acquires the shared read lock `c.mu.RLock()`, but on a cache miss writes a value to `c.items[key] = val`. `RLock` does not protect against parallel writers.',
      exploitation:
        'On simultaneous cache misses at service startup (or when requesting nonexistent keys) several goroutines write to `c.items` at once, causing `fatal error: concurrent map writes` (DoS).',
      fixNotes:
        'When writing to a map you must release `RLock()`, take the exclusive `Lock()` and perform a re-check (double-checked locking).',
      interviewChecklist: [
        'Notice the map write under RLock() (a common Go code-review mistake)',
        'Apply the double-checked locking pattern (RUnlock -> Lock -> re-check)',
      ],
    },
  },
  'go-webhook-io-readall-oom-17': {
    title: 'Go (net/http): io.ReadAll(r.Body) in a webhook without http.MaxBytesReader (OOM DoS)',
    hints: [
      'What happens BEFORE the X-Signature HMAC check?',
      'io.ReadAll(r.Body) reads the whole HTTP request body into memory without a size limit!',
      'An attacker without a valid signature can send a POST of several gigabytes and take the service down by OOM.',
    ],
    explanation: {
      rootCause:
        'io.ReadAll(r.Body) buffers an unbounded number of bytes into RAM even before the webhook authentication/signature check.',
      exploitation:
        'The attacker (without knowing the HMAC secret) opens several connections with a huge request body (for example, Content-Length: 2GB or a chunked stream), causing Out-Of-Memory (OOM Kill) of the whole instance.',
      fixNotes:
        'Always wrap `r.Body` in `http.MaxBytesReader(w, r.Body, limit)` before `io.ReadAll` or `json.NewDecoder` — this guarantees an immediate stop of reading and a 413/error when the limit is exceeded.',
      interviewChecklist: [
        'Recognize OOM DoS with io.ReadAll(r.Body) before the signature check',
        'Apply http.MaxBytesReader(w, r.Body, maxBytes)',
      ],
    },
  },
  'go-ingest-io-readall-oom-18': {
    title: 'Go (net/http): Buffering unbounded JSON via io.ReadAll(r.Body)',
    hints: [
      'How much memory is allocated when reading r.Body and then json.Unmarshal?',
      'First io.ReadAll allocates the whole raw buffer without a limit (and with reallocations), and then json.Unmarshal allocates a tree of map[string]any on top.',
      'Limit the body via http.MaxBytesReader and decode streaming.',
    ],
    explanation: {
      rootCause:
        'There is no request body size limit (`http.MaxBytesReader`) before `io.ReadAll(r.Body)` and deserialization of an arbitrarily large `EventBatch` array.',
      exploitation:
        'One large or deeply nested JSON request causes a spike of memory allocations and the service crashes by OOM (Denial of Service).',
      fixNotes:
        'Combine `http.MaxBytesReader` and `json.NewDecoder(r.Body).Decode(&batch)` (and also limit `len(batch.Events)`) to avoid the extra raw-slice allocation and protect against OOM.',
      interviewChecklist: [
        'Notice the unbounded io.ReadAll(r.Body)',
        'Replace with http.MaxBytesReader + json.NewDecoder + a limit on the Events array length',
      ],
    },
  },
  'go-safe-race-double-checked-map-10': {
    title: 'Go (sync.RWMutex): Lazy loading of tokens into a thread-safe cache',
    hints: [
      'Note how RLock and Lock are switched before writing to c.items.',
      'Before writing, RLock is explicitly released via c.mu.RUnlock() (not defer!), then the exclusive Lock() is taken.',
      'The re-check under Lock() (double-checked locking) prevents an extra loader() call.',
    ],
    explanation: {
      rootCause:
        'This code is SAFE against concurrent map writes and race conditions (provided that c.items is initialized via make in the constructor).',
      exploitation:
        'The map write happens strictly under the exclusive c.mu.Lock(), and the read under c.mu.RLock(), and the locks do not overlap.',
      fixNotes:
        'A key detail on review: RUnlock is called explicitly BEFORE Lock(), not via defer (defer RUnlock before Lock would cause a deadlock!).',
      interviewChecklist: [
        'Check that c.items is not written under RLock',
        'Make sure there is no deadlock (RUnlock before Lock, not defer)',
      ],
    },
  },
  'go-safe-readall-maxbytes-11': {
    title: 'Go (net/http): Receiving and verifying an incoming webhook signature',
    hints: [
      'Check two potential attack points: memory usage in io.ReadAll and the HMAC comparison.',
      'Before io.ReadAll the request body is wrapped in http.MaxBytesReader(w, r.Body, 1<<20).',
      'For signature comparison the constant-time function hmac.Equal is used.',
    ],
    explanation: {
      rootCause:
        'This code is SAFE against OOM DoS via a large request body and against timing attacks on the HMAC comparison.',
      exploitation:
        'A body larger than 1 MB is aborted inside MaxBytesReader without allocating gigabytes in memory, and hmac.Equal protects against signature guessing by response time.',
      fixNotes:
        'The io.ReadAll(r.Body) trigger is safe if http.MaxBytesReader stands right before it.',
      interviewChecklist: [
        'Confirm the presence of http.MaxBytesReader before io.ReadAll',
        'Note the use of hmac.Equal instead of bytes.Equal / ==',
      ],
    },
  },
}
export default map
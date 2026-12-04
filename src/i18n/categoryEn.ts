// English localization for the 24 AppSec categories, keyed by CategoryId.
// Only translatable fields live here; id/priorityTier/typicalApis stay canonical.
import type { CategoryId } from '../types/domain'

export interface CategoryEn {
  name: string
  shortName: string
  description: string
  typicalApis: string[]
}

export const CATEGORY_EN: Record<CategoryId, CategoryEn> = {
  idor: {
    name: 'IDOR / BOLA (Broken Object Level Authorization)',
    shortName: 'IDOR / BOLA',
    description:
      'Missing ownership check when accessing a resource by ID in API handlers.',
    typicalApis: ['Go/PHP/Java/JS handlers', 'SELECT ... WHERE id = ?'],
  },
  ssrf: {
    name: 'SSRF (Server-Side Request Forgery)',
    shortName: 'SSRF',
    description:
      'Passing a user-supplied URL to an HTTP client without validating the resolved IP, blocking redirects, or preventing DNS rebinding.',
    typicalApis: ['net/http', 'curl', 'file_get_contents', 'fetch / axios'],
  },
  sqli: {
    name: 'SQL Injection (including ORM injections)',
    shortName: 'SQL Injection',
    description:
      'String concatenation in queries or unsafe column/sort substitution (ORDER BY).',
    typicalApis: ['GORM Order/Raw', 'database/sql', 'PDO / Laravel', 'Hibernate / JDBC'],
  },
  'race-condition': {
    name: 'Race Conditions (TOCTOU and business-logic races)',
    shortName: 'Race Conditions',
    description:
      'Parallel requests for balance withdrawal, promo codes or limits without SELECT ... FOR UPDATE or atomic operations.',
    typicalApis: ['Goroutines', 'SELECT ... FOR UPDATE', 'UPDATE ... WHERE balance >= ?'],
  },
  'path-traversal': {
    name: 'Path Traversal and Zip Slip',
    shortName: 'Path Traversal',
    description:
      'Joining paths without checking for escape from the base directory after sanitization, and extracting archives with ../ in names.',
    typicalApis: ['filepath.Join / filepath.Clean', 'path.join', 'archive/zip'],
  },
  'command-injection': {
    name: 'OS Command Injection',
    shortName: 'Command Injection',
    description: 'Passing user input to a system shell.',
    typicalApis: ['exec.Command("sh", "-c", ...)', 'shell_exec / system', 'child_process.exec', 'Runtime.exec'],
  },
  deserialization: {
    name: 'Insecure Deserialization',
    shortName: 'Deserialization',
    description:
      'Deserializing untrusted data with the possibility of code execution or POP chains.',
    typicalApis: ['PHP unserialize()', 'Java ObjectInputStream', 'Python pickle / yaml.load'],
  },
  xss: {
    name: 'XSS (Stored, Reflected, DOM-based)',
    shortName: 'XSS',
    description:
      'Manually disabling auto-escaping in template engines or unsafe insertion into href/src attributes.',
    typicalApis: ['template.HTML', 'dangerouslySetInnerHTML', 'v-html', '{!! !!}'],
  },
  xxe: {
    name: 'XXE (XML External Entity)',
    shortName: 'XXE',
    description: 'Parsing XML with external entities enabled.',
    typicalApis: ['DocumentBuilderFactory', 'SAXParser', 'simplexml_load_string', 'DOMDocument'],
  },
  ssti: {
    name: 'SSTI (Server-Side Template Injection)',
    shortName: 'SSTI',
    description: 'Compiling and rendering a user-supplied string as a template.',
    typicalApis: ['text/template', 'html/template', 'Twig / Blade', 'Freemarker / Jinja2'],
  },
  'jwt-session': {
    name: 'JWT and session validation flaws',
    shortName: 'JWT & Sessions',
    description:
      'Accepting tokens with alg: none, RS256 -> HS256 confusion, missing exp/aud checks, or weak hard-coded keys.',
    typicalApis: ['golang-jwt', 'jsonwebtoken', 'jwt.ParseUnverified'],
  },
  'open-redirect': {
    name: 'Open Redirect',
    shortName: 'Open Redirect',
    description:
      'Redirecting to a next / redirect_uri address without strict domain validation (especially in OAuth/SSO).',
    typicalApis: ['http.Redirect', 'res.redirect', 'url.Parse'],
  },
  'prototype-pollution': {
    name: 'Prototype Pollution',
    shortName: 'Prototype Pollution',
    description:
      'Unsafe recursive object merge in JS/Node.js that can overwrite Object.prototype properties.',
    typicalApis: ['merge / extend', '__proto__', 'constructor.prototype'],
  },
  redos: {
    name: 'ReDoS (Regular Expression Denial of Service)',
    shortName: 'ReDoS',
    description:
      'User-supplied regexes or patterns with catastrophic backtracking (in JS, PHP, Java, Python; unlike Go/Rust).',
    typicalApis: ['new RegExp()', 'preg_match', 'Pattern.compile', 're.match'],
  },
  'mass-assignment': {
    name: 'Mass Assignment (Over-posting)',
    shortName: 'Mass Assignment',
    description:
      'Auto-mapping JSON or a form directly into a DB structure with privileged fields like IsAdmin or Role.',
    typicalApis: ['json.Unmarshal / ShouldBindJSON', 'Eloquent without $fillable', 'Spring @RequestBody'],
  },
  'integer-overflow': {
    name: 'Integer Overflow / Type Juggling',
    shortName: 'Int Overflow / Types',
    description:
      'Overflow when converting int64 -> int32/uint in Go, or loose comparison / type juggling in PHP.',
    typicalApis: ['int32(val) / uint(val)', 'PHP == / in_array without strict'],
  },
  'weak-crypto': {
    name: 'Weak cryptography and weak PRNG',
    shortName: 'Weak Crypto / PRNG',
    description:
      'Predictable RNG for tokens, outdated password hashes (MD5/SHA1), or missing HMAC verification.',
    typicalApis: ['math/rand vs crypto/rand', 'mt_rand', 'md5 / sha1', 'hmac.Equal'],
  },
  bfla: {
    name: 'BFLA (Broken Function Level Authorization)',
    shortName: 'BFLA',
    description:
      'Missing role and permission checks at the specific endpoint or HTTP method level.',
    typicalApis: ['Admin routes without RBAC middleware'],
  },
  'unsafe-ffi': {
    name: 'Vulnerabilities in unsafe blocks and FFI (Rust)',
    shortName: 'Rust unsafe / FFI',
    description:
      'Out-of-bounds access, use-after-free, data races, or broken memory invariants with raw pointers.',
    typicalApis: ['unsafe { ... }', 'std::slice::from_raw_parts', 'extern "C"'],
  },
  'prompt-injection': {
    name: 'Prompt Injection and unsafe tool invocation',
    shortName: 'Prompt Injection',
    description:
      'Concatenating untrusted input or RAG data directly into an LLM agent system prompt with access to APIs, SQL, or eval/exec.',
    typicalApis: ['f-string in system prompt', 'tool calling + eval/SQL'],
  },
  'ml-security': {
    name: 'ML pipeline and inference security (Python)',
    shortName: 'ML / Inference Sec',
    description:
      'Unsafe weight deserialization (torch.load, pickle, joblib), trust_remote_code=True in Hugging Face, and unauthenticated vLLM/Triton access.',
    typicalApis: ['torch.load', 'pickle / joblib / np.load', 'trust_remote_code=True', 'vLLM / Triton'],
  },
  'nosql-storage': {
    name: 'NoSQL injections and storage specifics (MongoDB, Redis, ClickHouse)',
    shortName: 'NoSQL / Storage',
    description:
      'MongoDB operator substitution ($ne, $where, $regex, $set), Lua/RESP/Redis command injection, and unsafe ClickHouse interpolation (IN, SETTINGS, url()).',
    typicalApis: ['MongoDB $where / $set / $ne', 'Redis EVAL / RESP / KEYS', 'ClickHouse SETTINGS / url()'],
  },
  'file-upload-media': {
    name: 'File upload and media handling (Go, Python, PHP)',
    shortName: 'File Upload / Media',
    description:
      'Validating only by Content-Type/extension without magic bytes, stored XSS via SVG, ImageMagick/FFmpeg arguments, and zip bombs on extraction.',
    typicalApis: ['Content-Type / $_FILES["type"]', 'image/svg+xml inline', 'magick / ffmpeg', 'extractall / io.Copy'],
  },
  'cors-secrets-reliability': {
    name: 'CORS, CSRF, secret logging and reliability in Go',
    shortName: 'CORS / Logs / Go',
    description:
      'Reflecting Origin with Allow-Credentials: true, changing settings without CSRF, leaking tokens to logs, concurrent Go map writes, and io.ReadAll without MaxBytesReader.',
    typicalApis: ['Allow-Origin + Credentials', 'SameSite=None / no CSRF', 'slog / AxiosError', 'map race / io.ReadAll'],
  },
}
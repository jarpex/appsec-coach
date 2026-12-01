import type { CategoryId, LanguageId } from '../types/domain'

export interface LanguageMeta {
  id: LanguageId
  label: string
  shortLabel: string
  shikiLang: string
  badgeClass: string
}

export const LANGUAGES: Record<LanguageId, LanguageMeta> = {
  go: {
    id: 'go',
    label: 'Go',
    shortLabel: 'GO',
    shikiLang: 'go',
    badgeClass: 'border-[#343434] bg-[#161616] text-[#FFC799]',
  },
  php: {
    id: 'php',
    label: 'PHP',
    shortLabel: 'PHP',
    shikiLang: 'php',
    badgeClass: 'border-[#343434] bg-[#161616] text-[#EBEBEB]',
  },
  java: {
    id: 'java',
    label: 'Java',
    shortLabel: 'JAVA',
    shikiLang: 'java',
    badgeClass: 'border-[#343434] bg-[#161616] text-[#EBEBEB]',
  },
  javascript: {
    id: 'javascript',
    label: 'JS / TS / Node.js',
    shortLabel: 'JS/TS',
    shikiLang: 'typescript',
    badgeClass: 'border-[#343434] bg-[#161616] text-[#EBEBEB]',
  },
  python: {
    id: 'python',
    label: 'Python',
    shortLabel: 'PY',
    shikiLang: 'python',
    badgeClass: 'border-[#343434] bg-[#161616] text-[#EBEBEB]',
  },
  rust: {
    id: 'rust',
    label: 'Rust',
    shortLabel: 'RUST',
    shikiLang: 'rust',
    badgeClass: 'border-[#343434] bg-[#161616] text-[#EBEBEB]',
  },
  csharp: {
    id: 'csharp',
    label: 'C# (.NET)',
    shortLabel: 'C#',
    shikiLang: 'csharp',
    badgeClass: 'border-[#343434] bg-[#161616] text-[#EBEBEB]',
  },
  kotlin: {
    id: 'kotlin',
    label: 'Kotlin',
    shortLabel: 'KT',
    shikiLang: 'kotlin',
    badgeClass: 'border-[#343434] bg-[#161616] text-[#EBEBEB]',
  },
  swift: {
    id: 'swift',
    label: 'Swift',
    shortLabel: 'SWIFT',
    shikiLang: 'swift',
    badgeClass: 'border-[#343434] bg-[#161616] text-[#EBEBEB]',
  },
  c: {
    id: 'c',
    label: 'C',
    shortLabel: 'C',
    shikiLang: 'c',
    badgeClass: 'border-[#343434] bg-[#161616] text-[#EBEBEB]',
  },
  cpp: {
    id: 'cpp',
    label: 'C++',
    shortLabel: 'C++',
    shikiLang: 'cpp',
    badgeClass: 'border-[#343434] bg-[#161616] text-[#EBEBEB]',
  },
}

export type PriorityTier = 'P0' | 'P1' | 'P2'

export interface CategoryMeta {
  id: CategoryId
  name: string
  shortName: string
  description: string
  typicalApis: string[]
  priorityTier: PriorityTier
}

export const CATEGORIES: CategoryMeta[] = [
  {
    id: 'idor',
    name: 'IDOR / BOLA (Broken Object Level Authorization)',
    shortName: 'IDOR / BOLA',
    description:
      'Отсутствие проверки владельца ресурса при обращении по ID в ручках API.',
    typicalApis: ['Go/PHP/Java/JS handlers', 'SELECT ... WHERE id = ?'],
    priorityTier: 'P0',
  },
  {
    id: 'ssrf',
    name: 'SSRF (Server-Side Request Forgery)',
    shortName: 'SSRF',
    description:
      'Передача пользовательского URL в HTTP-клиент без проверки резолвящегося IP, защиты от редиректов и DNS rebinding.',
    typicalApis: ['net/http', 'curl', 'file_get_contents', 'fetch / axios'],
    priorityTier: 'P0',
  },
  {
    id: 'sqli',
    name: 'SQL Injection (включая ORM-инъекции)',
    shortName: 'SQL Injection',
    description:
      'Конкатенация строк в запросах или небезопасная подстановка колонок и сортировки (ORDER BY).',
    typicalApis: ['GORM Order/Raw', 'database/sql', 'PDO / Laravel', 'Hibernate / JDBC'],
    priorityTier: 'P0',
  },
  {
    id: 'race-condition',
    name: 'Race Conditions (TOCTOU и гонки в бизнес-логике)',
    shortName: 'Race Conditions',
    description:
      'Параллельные запросы на списание баланса, промокоды или лимиты без SELECT ... FOR UPDATE или атомарных операций.',
    typicalApis: ['Goroutines', 'SELECT ... FOR UPDATE', 'UPDATE ... WHERE balance >= ?'],
    priorityTier: 'P0',
  },
  {
    id: 'path-traversal',
    name: 'Path Traversal и Zip Slip',
    shortName: 'Path Traversal',
    description:
      'Склейка путей без проверки выхода за пределы базовой директории после очистки, а также распаковка архивов с ../ в именах.',
    typicalApis: ['filepath.Join / filepath.Clean', 'path.join', 'archive/zip'],
    priorityTier: 'P0',
  },
  {
    id: 'command-injection',
    name: 'OS Command Injection',
    shortName: 'Command Injection',
    description: 'Передача пользовательских данных в системную оболочку.',
    typicalApis: ['exec.Command("sh", "-c", ...)', 'shell_exec / system', 'child_process.exec', 'Runtime.exec'],
    priorityTier: 'P0',
  },
  {
    id: 'deserialization',
    name: 'Insecure Deserialization',
    shortName: 'Deserialization',
    description: 'Десериализация недоверенных данных с возможностью выполнения кода или POP-цепочек.',
    typicalApis: ['PHP unserialize()', 'Java ObjectInputStream', 'Python pickle / yaml.load'],
    priorityTier: 'P1',
  },
  {
    id: 'xss',
    name: 'XSS (Stored, Reflected, DOM-based)',
    shortName: 'XSS',
    description:
      'Ручное отключение автоэкранирования в шаблонизаторах или небезопасная вставка в атрибуты href/src.',
    typicalApis: ['template.HTML', 'dangerouslySetInnerHTML', 'v-html', '{!! !!}'],
    priorityTier: 'P1',
  },
  {
    id: 'xxe',
    name: 'XXE (XML External Entity)',
    shortName: 'XXE',
    description: 'Парсинг XML с разрешёнными внешними сущностями.',
    typicalApis: ['DocumentBuilderFactory', 'SAXParser', 'simplexml_load_string', 'DOMDocument'],
    priorityTier: 'P2',
  },
  {
    id: 'ssti',
    name: 'SSTI (Server-Side Template Injection)',
    shortName: 'SSTI',
    description: 'Компиляция и рендеринг пользовательской строки как шаблона.',
    typicalApis: ['text/template', 'html/template', 'Twig / Blade', 'Freemarker / Jinja2'],
    priorityTier: 'P1',
  },
  {
    id: 'jwt-session',
    name: 'Ошибки валидации JWT и сессий',
    shortName: 'JWT & Sessions',
    description:
      'Приём токенов с alg: none, подмена RS256 -> HS256, отсутствие проверки exp/aud или слабые захардкоженные ключи.',
    typicalApis: ['golang-jwt', 'jsonwebtoken', 'jwt.ParseUnverified'],
    priorityTier: 'P1',
  },
  {
    id: 'open-redirect',
    name: 'Open Redirect',
    shortName: 'Open Redirect',
    description:
      'Редирект на переданный в next / redirect_uri адрес без строгой валидации домена (особенно в OAuth/SSO).',
    typicalApis: ['http.Redirect', 'res.redirect', 'url.Parse'],
    priorityTier: 'P2',
  },
  {
    id: 'prototype-pollution',
    name: 'Prototype Pollution',
    shortName: 'Prototype Pollution',
    description:
      'Небезопасное рекурсивное слияние объектов в JS/Node.js, позволяющее перезаписать свойства Object.prototype.',
    typicalApis: ['merge / extend', '__proto__', 'constructor.prototype'],
    priorityTier: 'P2',
  },
  {
    id: 'redos',
    name: 'ReDoS (Regular Expression Denial of Service)',
    shortName: 'ReDoS',
    description:
      'Пользовательские регулярки или паттерны с катастрофическим бэктрекингом (в JS, PHP, Java, Python; в отличие от Go/Rust).',
    typicalApis: ['new RegExp()', 'preg_match', 'Pattern.compile', 're.match'],
    priorityTier: 'P2',
  },
  {
    id: 'mass-assignment',
    name: 'Mass Assignment (Over-posting)',
    shortName: 'Mass Assignment',
    description:
      'Автоматический маппинг JSON или формы напрямую в структуру БД с привилегированными полями вроде IsAdmin или Role.',
    typicalApis: ['json.Unmarshal / ShouldBindJSON', 'Eloquent без $fillable', 'Spring @RequestBody'],
    priorityTier: 'P1',
  },
  {
    id: 'integer-overflow',
    name: 'Integer Overflow / Type Juggling',
    shortName: 'Int Overflow / Types',
    description:
      'Переполнение при конвертации int64 -> int32/uint в Go или нестрогое сравнение / type juggling в PHP.',
    typicalApis: ['int32(val) / uint(val)', 'PHP == / in_array без strict'],
    priorityTier: 'P2',
  },
  {
    id: 'weak-crypto',
    name: 'Небезопасная криптография и слабый PRNG',
    shortName: 'Weak Crypto / PRNG',
    description:
      'Предсказуемый генератор случайных чисел для токенов, устаревшие хеши для паролей (MD5/SHA1) или отсутствие проверки HMAC.',
    typicalApis: ['math/rand vs crypto/rand', 'mt_rand', 'md5 / sha1', 'hmac.Equal'],
    priorityTier: 'P1',
  },
  {
    id: 'bfla',
    name: 'BFLA (Broken Function Level Authorization)',
    shortName: 'BFLA',
    description:
      'Отсутствие проверки ролей и прав на уровне конкретного эндпоинта или HTTP-метода.',
    typicalApis: ['Admin routes without RBAC middleware'],
    priorityTier: 'P0',
  },
  {
    id: 'unsafe-ffi',
    name: 'Уязвимости в блоках unsafe и FFI (Rust)',
    shortName: 'Rust unsafe / FFI',
    description:
      'Выход за границы буфера, use-after-free, гонки данных или нарушение инвариантов памяти при работе с сырыми указателями.',
    typicalApis: ['unsafe { ... }', 'std::slice::from_raw_parts', 'extern "C"'],
    priorityTier: 'P2',
  },
  {
    id: 'prompt-injection',
    name: 'Prompt Injection и небезопасный вызов инструментов',
    shortName: 'Prompt Injection',
    description:
      'Конкатенация недоверенного ввода или данных из RAG напрямую в системный промпт LLM-агента с доступом к API, SQL или eval/exec.',
    typicalApis: ['f-string в system prompt', 'tool calling + eval/SQL'],
    priorityTier: 'P0',
  },
  {
    id: 'ml-security',
    name: 'Безопасность ML-пайплайнов и инференса (Python)',
    shortName: 'ML / Inference Sec',
    description:
      'Небезопасная десериализация весов (torch.load, pickle, joblib), trust_remote_code=True в Hugging Face и неаутентифицированный доступ к vLLM/Triton.',
    typicalApis: ['torch.load', 'pickle / joblib / np.load', 'trust_remote_code=True', 'vLLM / Triton'],
    priorityTier: 'P0',
  },
  {
    id: 'nosql-storage',
    name: 'NoSQL-инъекции и специфика хранилищ (MongoDB, Redis, ClickHouse)',
    shortName: 'NoSQL / Storage',
    description:
      'Подмена операторов MongoDB ($ne, $where, $regex, $set), инъекции в Lua/RESP/команды Redis и небезопасная интерполяция в ClickHouse (IN, SETTINGS, url()).',
    typicalApis: ['MongoDB $where / $set / $ne', 'Redis EVAL / RESP / KEYS', 'ClickHouse SETTINGS / url()'],
    priorityTier: 'P0',
  },
  {
    id: 'file-upload-media',
    name: 'Загрузка файлов и обработка медиа (Go, Python, PHP)',
    shortName: 'File Upload / Media',
    description:
      'Валидация только по Content-Type/расширению без magic bytes, Stored XSS через SVG, аргументы ImageMagick/FFmpeg и Zip Bomb при распаковке.',
    typicalApis: ['Content-Type / $_FILES["type"]', 'image/svg+xml inline', 'magick / ffmpeg', 'extractall / io.Copy'],
    priorityTier: 'P0',
  },
  {
    id: 'cors-secrets-reliability',
    name: 'CORS, CSRF, логирование секретов и надежность в Go',
    shortName: 'CORS / Logs / Go',
    description:
      'Отражение Origin при Allow-Credentials: true, смена настроек без CSRF, утечка токенов в логи, конкурентная запись в Go map и io.ReadAll без MaxBytesReader.',
    typicalApis: ['Allow-Origin + Credentials', 'SameSite=None / no CSRF', 'slog / AxiosError', 'map race / io.ReadAll'],
    priorityTier: 'P1',
  },
]

export const CATEGORY_MAP: Record<CategoryId, CategoryMeta> = Object.fromEntries(
  CATEGORIES.map((c) => [c.id, c]),
) as Record<CategoryId, CategoryMeta>

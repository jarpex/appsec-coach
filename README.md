# AppSec Coach

Training ground for finding vulnerabilities in code.

[Русская версия](#русская-версия)

## Topics

- IDOR / BOLA
- SSRF
- SQL Injection
- Race Conditions
- Path Traversal
- OS Command Injection
- Insecure Deserialization
- XSS
- XXE
- SSTI
- JWT & Sessions
- Open Redirect
- Prototype Pollution
- ReDoS
- Mass Assignment
- Integer Overflow
- Weak Crypto / PRNG
- BFLA
- Rust unsafe / FFI
- Prompt Injection
- ML / Inference Security
- NoSQL / Storage
- File Upload / Media
- CORS / CSRF / Logging

## Languages

Go, PHP, Java, JS/TS, Python, Rust, C#, Kotlin, Swift, C, C++.

## Storage

Progress is stored in localStorage. No server, no account.

## Development

```bash
npm ci
npm run dev      # dev server
npm run test     # vitest
npm run lint     # oxlint
npm run build    # tsc + vite build
```

## Internationalization

The interface ships in Russian and English. The language is detected from the
system locale on first run and can be switched in the header (RU / EN). Snippet
display fields (title, hints, explanation) are localized per category; the code
samples themselves stay in their original language.

## Deployment

Pushes to `v*` tags trigger the GitHub Pages deploy workflow. Manual runs are
available via `workflow_dispatch`.

---

## Русская версия

Тренажёр для поиска уязвимостей в коде.

### Темы

IDOR / BOLA, SSRF, SQL-инъекции, гонки, Path Traversal, OS Command Injection,
небезопасная десериализация, XSS, XXE, SSTI, JWT и сессии, Open Redirect,
Prototype Pollution, ReDoS, Mass Assignment, переполнение целых, слабая
криптография и PRNG, BFLA, Rust unsafe / FFI, Prompt Injection, безопасность
ML-пайплайнов, NoSQL / хранилища, загрузка файлов и медиа, CORS / CSRF /
логирование.

### Языки

Go, PHP, Java, JS/TS, Python, Rust, C#, Kotlin, Swift, C, C++.

### Хранение

Прогресс хранится в localStorage. Без сервера и аккаунта.

### Разработка

```bash
npm ci
npm run dev      # dev-сервер
npm run test     # vitest
npm run lint     # oxlint
npm run build    # tsc + vite build
```

### Локализация

Интерфейс доступен на русском и английском. Язык определяется по системной
локали при первом запуске и переключается в шапке (RU / EN). Отображаемые поля
сниппетов (заголовок, подсказки, объяснение) локализуются по категориям; сами
примеры кода остаются на исходном языке.

### Деплой

Пуш тегов `v*` запускает деплой на GitHub Pages. Доступен ручной запуск через
`workflow_dispatch`.

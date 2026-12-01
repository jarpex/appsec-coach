import type { Snippet } from '../types/domain'

export const CORS_SECRETS_RELIABILITY_SNIPPETS: Snippet[] = [
  {
    id: 'go-cors-reflect-origin-credentials-01',
    title: 'Go (net/http): Отражение произвольного Origin при Access-Control-Allow-Credentials: true',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['go', 'cors', 'credentials', 'middleware'],
    isVulnerable: true,
    vulnerableLines: [9, 10],
    code: `package middleware

import "net/http"

func PermissiveCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}`,
    hints: [
      'Что происходит, когда заголовок Origin копируется в Access-Control-Allow-Origin без проверки?',
      'При Access-Control-Allow-Credentials: true любой сторонний сайт может делать fetch(..., { credentials: "include" }).',
      'Это позволяет чужому домену читать приватные ответы API от имени авторизованного пользователя.',
    ],
    explanation: {
      rootCause:
        'Middleware отражает любой непустой заголовок Origin в Access-Control-Allow-Origin одновременно с Access-Control-Allow-Credentials: true (и без заголовка Vary: Origin).',
      exploitation:
        'Злоумышленник размещает JS на https://evil.test; когда авторизованная жертва открывает страницу, браузер отправляет куки и позволяет скрипту читать конфиденциальные ответы API (токены, ПДн).',
      fixCode: `var allowedOrigins = map[string]bool{
	"https://app.company.com": true,
}

func StrictCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if allowedOrigins[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		// ...`,
      fixNotes:
        'Проверяйте Origin по строгому белому списку точных доменов (exact match) и добавляйте Vary: Origin, чтобы кэш/CDN не перемешивал ответы для разных источников.',
      interviewChecklist: [
        'Понимать связку произвольного Origin + Access-Control-Allow-Credentials: true',
        'Предложить строгий whitelist точных origin-ов',
        'Упомянуть заголовок Vary: Origin при динамическом Allow-Origin',
      ],
    },
  },
  {
    id: 'ts-cors-endswith-subdomain-bypass-02',
    title: 'TypeScript (Express): Проверка Origin через endsWith без границы поддомена',
    language: 'javascript',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['typescript', 'express', 'cors', 'endswith'],
    isVulnerable: true,
    vulnerableLines: [5, 6, 7],
    code: `import { Request, Response, NextFunction } from "express";

export function corsMiddleware(req: Request, res: Response, next: NextFunction) {
  const origin = req.headers.origin;
  if (origin && origin.endsWith("corp-portal.internal")) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-Requested-With");
  }
  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  next();
}`,
    hints: [
      'Какой сторонний домен пройдёт проверку origin.endsWith("corp-portal.internal")?',
      'Например, https://evilcorp-portal.internal или http://attacker-corp-portal.internal!',
      'Также не проверяется схема (https://) и порт.',
    ],
    explanation: {
      rootCause:
        'Проверка endsWith("corp-portal.internal") не проверяет точку перед доменом и не парсит URL-хост/схему, поэтому пропускает любые похожие домены, оканчивающиеся на эту подстроку.',
      exploitation:
        'Атакующий регистрирует домен `evilcorp-portal.internal` (или `https://notcorp-portal.internal`) и с помощью `Allow-Credentials: true` читает авторизованные ответы API жертвы.',
      fixCode: `const ALLOWED_ORIGINS = new Set(["https://corp-portal.internal", "https://app.corp-portal.internal"]);

export function corsMiddleware(req: Request, res: Response, next: NextFunction) {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Credentials", "true");
  }
  // ...`,
      fixNotes:
        'Для проверки Origin используйте точный Set разрешённых origin-ов (схема + хост + порт) или парсите `new URL(origin)` с проверкой `protocol === "https:"` и точного совпадения `hostname`.',
      interviewChecklist: [
        'Показать обход endsWith через домен вида evilcorp-portal.internal',
        'Указать на важность проверки схемы (https) и Vary: Origin',
      ],
    },
  },
  {
    id: 'python-fastapi-cors-regex-unescaped-dot-03',
    title: 'Python (FastAPI): Неэкранированная точка в allow_origin_regex',
    language: 'python',
    category: 'cors-secrets-reliability',
    difficulty: 'middle',
    tags: ['python', 'fastapi', 'cors', 'regex'],
    isVulnerable: true,
    vulnerableLines: [8, 9],
    code: `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^https://([a-z0-9-]+\\.)?example.com$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)`,
    hints: [
      'Внимательно посмотрите на регулярное выражение allow_origin_regex в строке 8.',
      'Первая точка (\\.) экранирована, а вторая — нет (`example.com`)!',
      'В regex неэкранированная точка `.` совпадает с любым символом (например, `https://exampleXcom`).',
    ],
    explanation: {
      rootCause:
        'В регулярном выражении `^https://([a-z0-9-]+\\.)?example.com$` точка перед `com` не экранирована (`\\.`), поэтому соответствует произвольному символу.',
      exploitation:
        'Злоумышленник регистрирует домен `exampleecom` / `example-com` (или в более широком regex — `example1.com`) и при `allow_credentials=True` получает кросс-доменный доступ к API с куками пользователя.',
      fixCode: `app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://example.com", "https://app.example.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)`,
      fixNotes:
        'Предпочитайте явный список allow_origins вместо allow_origin_regex; если regex необходим, экранируйте все точки (`\\.`) и не используйте wildcard-методы/заголовки без нужды.',
      interviewChecklist: [
        'Найти неэкранированную точку в example.com в regex',
        'Отметить опасность сочетания с allow_credentials=True',
        'Рекомендовать явный список allow_origins',
      ],
    },
  },
  {
    id: 'go-cors-null-and-hasprefix-04',
    title: 'Go (net/http): Разрешение Origin: null и проверка префикса strings.HasPrefix',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'middle',
    tags: ['go', 'cors', 'null-origin', 'hasprefix'],
    isVulnerable: true,
    vulnerableLines: [11, 12, 13],
    code: `package api

import (
	"net/http"
	"strings"
)

func SandboxCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "null" || strings.HasPrefix(origin, "https://app.company.com") {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		next.ServeHTTP(w, r)
	})
}`,
    hints: [
      'Здесь сразу две ошибки в условии if на строке 11.',
      '1) Любой сайт может сгенерировать Origin: null через <iframe sandbox> или data: URI! 2) strings.HasPrefix("https://app.company.com") пропускает https://app.company.com.evil.test.',
      'Оба обхода в сочетании с Allow-Credentials: true дают полный кросс-доменный доступ.',
    ],
    explanation: {
      rootCause:
        'Во-первых, origin == "null" легко подделывается любым сайтом через `<iframe sandbox>`. Во-вторых, strings.HasPrefix(origin, "https://app.company.com") не проверяет конец хоста и пропускает домены вроде `https://app.company.com.attacker.tld`.',
      exploitation:
        'Атакующий загружает скрипт внутри `<iframe sandbox srcdoc="...">` на своём сайте, браузер шлёт `Origin: null` вместе с куками, а сервер разрешает чтение ответа.',
      fixCode: `// Разрешайте только точное совпадение origin == "https://app.company.com"
// и никогда не добавляйте "null" в белый список при Allow-Credentials: true.`,
      fixNotes:
        'Никогда не доверяйте `Origin: null` при `Allow-Credentials: true` и не используйте префиксную проверку без парсинга URL.',
      interviewChecklist: [
        'Знать, как любой сайт отправляет Origin: null (<iframe sandbox>)',
        'Показать обход HasPrefix через https://app.company.com.evil.test',
        'Использовать точное сравнение origin в whitelist',
      ],
    },
  },
  {
    id: 'python-flask-csrf-update-email-05',
    title: 'Python (Flask): Смена email через POST-форму без CSRF-токена',
    language: 'python',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['python', 'flask', 'csrf', 'session'],
    isVulnerable: true,
    vulnerableLines: [5, 11],
    code: `from flask import Flask, jsonify, request, session

app = Flask(__name__)

@app.post("/account/email")
def update_email():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"error": "unauthorized"}), 401

    new_email = request.form.get("email")
    if not new_email:
        return jsonify({"error": "email required"}), 400

    save_user_email(user_id, new_email)
    return jsonify({"status": "ok", "email": new_email})`,
    hints: [
      'Эндпоинт авторизует пользователя по cookie-сессии Flask и принимает обычную HTML-форму (request.form).',
      'Есть ли проверка CSRF-токена или подтверждение текущим паролем?',
      'Сторонний сайт может отправить скрытую <form method="POST"> и сменить email жертвы (Account Takeover).',
    ],
    explanation: {
      rootCause:
        'Критическое действие (смена email, используемого для сброса пароля) выполняется по cookie-сессии без проверки CSRF-токена и без повторной аутентификации (текущий пароль / 2FA).',
      exploitation:
        'Жертва открывает страницу злоумышленника со скрытой автоотправляемой HTML-формой на `/account/email` с `email=attacker@evil.test`. Браузер прикладывает cookie сессии, и аккаунт перепривязывается к атакующему.',
      fixCode: `# 1. Подключить Flask-WTF CSRFProtect (проверка X-CSRFToken / csrf_token в форме).
# 2. Настроить SESSION_COOKIE_SAMESITE="Lax", HttpOnly=True, Secure=True.
# 3. Для смены email требовать текущий пароль и подтверждение по ссылке на новый адрес.`,
      fixNotes:
        'Для форм с cookie-сессиями обязателен CSRF-токен (Synchronizer Token / Double Submit), а критические изменения аккаунта должны требовать re-authentication.',
      interviewChecklist: [
        'Распознать CSRF на cookie-аутентификации с request.form',
        'Отметить риск Account Takeover при смене email без подтверждения паролем',
        'Предложить CSRFProtect + SameSite=Lax/Strict + подтверждение пароля',
      ],
    },
  },
  {
    id: 'ts-express-csrf-disable-2fa-06',
    title: 'TypeScript (Express): Отключение 2FA по cookie-сессии без CSRF-защиты',
    language: 'javascript',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['typescript', 'express', 'csrf', '2fa'],
    isVulnerable: true,
    vulnerableLines: [10, 11, 17],
    code: `import express from "express";
import cookieParser from "cookie-parser";

const app = express();
app.use(cookieParser());
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.post("/api/security/2fa/disable", async (req, res) => {
  const sessionToken = req.cookies["sid"];
  const user = await verifySessionCookie(sessionToken);
  if (!user) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  await disableTwoFactorAuth(user.id);
  res.json({ twoFactorEnabled: false });
});`,
    hints: [
      'Обратите внимание, что приложение подключает express.urlencoded и аутентифицирует по req.cookies["sid"].',
      'Для отключения 2FA не требуется ни CSRF-токен, ни проверка Content-Type: application/json, ни ввод OTP/пароля.',
      'Обычный кросс-сайтовый POST (form или fetch no-cors) отключит 2FA у авторизованной жертвы.',
    ],
    explanation: {
      rootCause:
        'Эндпоинт отключения 2FA полагается только на cookie `sid`, принимает `application/x-www-form-urlencoded` (simple request без CORS preflight) и не проверяет ни CSRF-токен, ни текущий пароль/OTP-код.',
      exploitation:
        'Злоумышленник заманивает жертву на свой сайт, отправляет кросс-доменный POST-запрос на `/api/security/2fa/disable`, и двухфакторная защита аккаунта отключается без ведома пользователя.',
      fixCode: `// 1. Проверять CSRF-токен (или заголовок Fetch Metadata: Sec-Fetch-Site == 'same-origin') и требовать JSON.
// 2. Обязательно требовать повторную проверку текущего пароля или актуального TOTP-кода перед отключением 2FA.`,
      fixNotes:
        'Критичные операции безопасности (отключение 2FA, смена пароля) требуют и CSRF-защиты (SameSite + CSRF-токен), и step-up аутентификации (пароль/OTP).',
      interviewChecklist: [
        'Увидеть cookie-сессию + express.urlencoded без CSRF-токена',
        'Указать на отсутствие step-up проверки (пароля / OTP-кода) при отключении 2FA',
      ],
    },
  },
  {
    id: 'go-csrf-method-not-checked-phone-07',
    title: 'Go (net/http): Смена резервного телефона без проверки CSRF и HTTP-метода (принимает GET)',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['go', 'csrf', 'http-method', 'account-takeover'],
    isVulnerable: true,
    vulnerableLines: [8, 20, 21],
    code: `package handlers

import (
	"encoding/json"
	"net/http"
)

func SetRecoveryPhoneHandler(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("auth_session")
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	userID, ok := lookupSession(cookie.Value)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	phone := r.FormValue("phone")
	updateRecoveryPhone(userID, phone)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "updated"})
}`,
    hints: [
      'Проверяется ли r.Method в SetRecoveryPhoneHandler?',
      'r.FormValue("phone") в Go читает параметры как из POST-тела, так и из URL query (?phone=...) при GET-запросе!',
      'Изменение состояния через GET обходит даже SameSite=Lax куки (при навигации) и не защищено от CSRF.',
    ],
    explanation: {
      rootCause:
        'Обработчик не проверяет HTTP-метод (r.Method == http.MethodPost), использует r.FormValue() (читающий query-параметры в GET) и не проверяет CSRF-токен или текущий пароль.',
      exploitation:
        'Достаточно вставить `<img src="https://app.example.com/recovery/phone?phone=+79990001122">` или ссылку — GET-запрос сработает с куками жертвы, привязав телефон атакующего для восстановления доступа.',
      fixCode: `if r.Method != http.MethodPost {
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return
}
// Плюс проверка CSRF-токена (или Fetch Metadata Sec-Fetch-Site) и подтверждение паролем/OTP.`,
      fixNotes:
        'State-changing эндпоинты обязаны принимать только POST/PUT/PATCH/DELETE (не GET), использовать SameSite=Lax/Strict и проверять CSRF-токен.',
      interviewChecklist: [
        'Отметить, что r.FormValue() работает и для GET-запросов (отсутствует проверка r.Method)',
        'Пояснить, что отсутствие CSRF-токена ведёт к подмене recovery phone',
      ],
    },
  },
  {
    id: 'ts-csrf-samesite-none-webhook-08',
    title: 'TypeScript (Express): Сессионная cookie с SameSite=None и смена webhook без CSRF',
    language: 'javascript',
    category: 'cors-secrets-reliability',
    difficulty: 'middle',
    tags: ['typescript', 'express', 'csrf', 'samesite-none', 'cookies'],
    isVulnerable: true,
    vulnerableLines: [10, 15],
    code: `import express from "express";

const router = express.Router();

router.post("/login", async (req, res) => {
  const sid = await authenticate(req.body.username, req.body.password);
  res.cookie("sid", sid, {
    httpOnly: true,
    secure: true,
    sameSite: "none",
  });
  res.sendStatus(200);
});

router.post("/settings/webhook", async (req, res) => {
  const user = await getUserFromCookie(req.cookies.sid);
  if (!user) return res.sendStatus(401);

  await saveWebhookEndpoint(user.id, req.body.webhookUrl);
  res.json({ updated: true });
});`,
    hints: [
      'Что означает флаг sameSite: "none" для сессионной cookie sid?',
      'Браузер будет отправлять cookie sid при ЛЮБЫХ кросс-сайтовых запросах, включая POST-формы со сторонних сайтов.',
      'А на POST /settings/webhook нет CSRF-токена — атакующий подменит webhookUrl и перехватит все события!',
    ],
    explanation: {
      rootCause:
        'Сессионная cookie выдаётся с `sameSite: "none"`, полностью отключая встроенную браузерную защиту от CSRF, а эндпоинт `/settings/webhook` не проверяет CSRF-токен.',
      exploitation:
        'Через скрытую форму на внешнем сайте злоумышленник отправляет POST на `/settings/webhook` с `webhookUrl=https://evil.test/hook`. Кука `sid` автоматически прикрепляется, и сервис начинает слать приватные события на сервер атакующего.',
      fixCode: `res.cookie("sid", sid, {
  httpOnly: true,
  secure: true,
  sameSite: "lax", // или "strict"
});
// И добавить обязательную проверку CSRF-токена на все мутирующие маршруты.`,
      fixNotes:
        'Для сессионных кук используйте `sameSite: "lax"` (или `"strict"`), а не `"none"`, и дополняйте это проверкой CSRF-токенов на мутирующих эндпоинтах.',
      interviewChecklist: [
        'Понимать, что sameSite: "none" отключает браузерную защиту от CSRF',
        'Указать на отсутствие CSRF-токена в /settings/webhook и утечку событий через подмену webhookUrl',
      ],
    },
  },
  {
    id: 'python-fastapi-log-all-headers-09',
    title: 'Python (FastAPI): Логирование dict(request.headers) с Authorization и Cookie',
    language: 'python',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['python', 'fastapi', 'logging', 'secrets-leak'],
    isVulnerable: true,
    vulnerableLines: [13],
    code: `import logging
from fastapi import FastAPI, Request

logger = logging.getLogger("api.access")
app = FastAPI()

@app.middleware("http")
async def log_requests(request: Request, call_next):
    logger.info(
        "Incoming request: %s %s headers=%s",
        request.method,
        request.url.path,
        dict(request.headers),
    )
    return await call_next(request)`,
    hints: [
      'Какие чувствительные заголовки находятся внутри dict(request.headers)?',
      'Authorization (Bearer JWT / API ключи), Cookie (сессии), X-API-Key, Proxy-Authorization.',
      'Все эти секреты попадают в открытом виде в централизованную систему логов (ELK/Datadog/Loki).',
    ],
    explanation: {
      rootCause:
        'Access-log middleware сериализует весь словарь request.headers без редактирования (redaction) чувствительных заголовков.',
      exploitation:
        'Любой разработчик, аналитик или злоумышленник с доступом к чтению логов получает действующие Bearer-токены, API-ключи и сессионные Cookie пользователей (Session Hijacking).',
      fixCode: `SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key"}
safe_headers = {
    k: ("[REDACTED]" if k.lower() in SENSITIVE_HEADERS else v)
    for k, v in request.headers.items()
}`,
      fixNotes:
        'Логируйте только явно разрешённый список заголовков (X-Request-ID, User-Agent) или маскируйте Authorization/Cookie/X-API-Key до записи в лог.',
      interviewChecklist: [
        'Указать на утечку Authorization, Cookie и API-ключей в access-логи',
        'Предложить whitelist логируемых заголовков или маскирование [REDACTED]',
      ],
    },
  },
  {
    id: 'go-slog-password-otp-leak-10',
    title: 'Go (slog): Запись структуры LoginPayload с Password и OTPCode в лог',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['go', 'slog', 'logging', 'secrets-leak'],
    isVulnerable: true,
    vulnerableLines: [24],
    code: `package auth

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

type LoginPayload struct {
	Username string \`json:"username"\`
	Password string \`json:"password"\`
	OTPCode  string \`json:"otp_code"\`
}

func LoginHandler(w http.ResponseWriter, r *http.Request) {
	var payload LoginPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	if !checkCredentials(payload.Username, payload.Password) {
		slog.Warn("failed login attempt", "payload", payload, "remote_addr", r.RemoteAddr)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusOK)
}`,
    hints: [
      'Что запишет slog.Warn("failed login attempt", "payload", payload, ...)?',
      'По умолчанию slog выведет все экспортированные поля структуры LoginPayload — включая Password и OTPCode в открытом виде!',
      'В Go для защиты от случайного логирования секретов реализуют интерфейс slog.LogValuer.',
    ],
    explanation: {
      rootCause:
        'При неудачном входе целиком логируется структура LoginPayload, содержащая открытый пароль пользователя и OTP-код. При опечатке в пароле реальный пароль (или близкий к нему) и активный OTP-код оседают в логах.',
      exploitation:
        'Доступ к логам (или инсайдер) раскрывает пароли и одноразовые коды пользователей, позволяя скомпрометировать их аккаунты.',
      fixCode: `func (p LoginPayload) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("username", p.Username),
		slog.String("password", "[REDACTED]"),
		slog.String("otp_code", "[REDACTED]"),
	)
}`,
      fixNotes:
        'Логируйте только username и remote_addr, а на уровне структуры реализуйте метод `LogValue() slog.Value` (интерфейс `slog.LogValuer`), чтобы пароль и OTP никогда не попали в лог.',
      interviewChecklist: [
        'Заметить логирование Password и OTPCode внутри структуры payload',
        'Знать идиоматичный способ защиты в Go — реализацию slog.LogValuer',
      ],
    },
  },
  {
    id: 'ts-pino-axios-error-token-leak-11',
    title: 'TypeScript (Pino / Axios): Логирование объекта AxiosError с заголовком Authorization',
    language: 'javascript',
    category: 'cors-secrets-reliability',
    difficulty: 'middle',
    tags: ['typescript', 'axios', 'pino', 'logging', 'secrets-leak'],
    isVulnerable: true,
    vulnerableLines: [9, 15],
    code: `import axios from "axios";
import pino from "pino";

const logger = pino();

export async function fetchBillingProfile(accountId: string, apiToken: string) {
  try {
    const response = await axios.get(\`https://billing.internal/accounts/\${accountId}\`, {
      headers: {
        Authorization: \`Bearer \${apiToken}\`,
      },
    });
    return response.data;
  } catch (err) {
    logger.error({ err, accountId }, "Billing upstream request failed");
    throw err;
  }
}`,
    hints: [
      'Что содержится внутри объекта AxiosError (err), когда axios.get падает с ошибкой?',
      'AxiosError хранит поле err.config (включая err.config.headers.Authorization с Bearer apiToken)!',
      'Pino сериализует вложенные свойства объекта ошибки целиком в JSON-лог.',
    ],
    explanation: {
      rootCause:
        'При падении запроса axios выбрасывает AxiosError, внутри которого (`err.config.headers`) сохраняется весь набор заголовков запроса, включая `Authorization: Bearer ...`. Передача сырого `err` в Pino записывает токен в логи.',
      exploitation:
        'При любой сетевой ошибке или 5xx от billing.internal сервисный `apiToken` попадает в агрегатор логов в открытом виде.',
      fixCode: `  } catch (err: any) {
    logger.error(
      { status: err?.response?.status, code: err?.code, message: err?.message, accountId },
      "Billing upstream request failed",
    );
    throw err;
  }`,
      fixNotes:
        'Никогда не передавайте сырой AxiosError в структурированный логгер (или настройте Pino `redact: ["err.config.headers.authorization", "*.headers.Authorization"]`), логируйте только код статуса, message и код ошибки.',
      interviewChecklist: [
        'Знать, что AxiosError содержит err.config.headers с токенами авторизации',
        'Предложить извлечение безопасных полей ошибки или настройку redact в Pino',
      ],
    },
  },
  {
    id: 'python-log-password-reset-link-12',
    title: 'Python (logging): Запись одноразовой ссылки сброса пароля с токеном в лог',
    language: 'python',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['python', 'logging', 'password-reset', 'secrets-leak'],
    isVulnerable: true,
    vulnerableLines: [9],
    code: `import logging
import secrets

logger = logging.getLogger("auth.recovery")

def issue_password_reset(user_email: str) -> str:
    reset_token = secrets.token_urlsafe(32)
    reset_link = f"https://app.example.com/reset-password?token={reset_token}"
    logger.info("Generated password reset link for %s: %s", user_email, reset_link)
    send_email(user_email, reset_link)
    return reset_token`,
    hints: [
      'Что происходит при записи reset_link в logger.info?',
      'Одноразовая ссылка сброса пароля содержит секретный reset_token.',
      'Любой, кто читает логи (поддержка, разработчики, SIEM), может перейти по ссылке и захватить чужой аккаунт.',
    ],
    explanation: {
      rootCause:
        'В лог записывается полная ссылка сброса пароля вместе с секретным токеном `reset_token`, что приравнивается к логированию пароля.',
      exploitation:
        'Сотрудник с доступом к логам или злоумышленник, получивший доступ к агрегатору логов, может вызывать сброс пароля для любого email (включая админов) и забирать действующие ссылки из логов (Account Takeover).',
      fixCode: `def issue_password_reset(user_email: str) -> str:
    reset_token = secrets.token_urlsafe(32)
    reset_link = f"https://app.example.com/reset-password?token={reset_token}"
    logger.info("Issued password reset token for user_email=%s", user_email)
    send_email(user_email, reset_link)
    return reset_token`,
      fixNotes:
        'Логируйте факт события (и при необходимости хеш/ID запроса), но никогда не логируйте сам reset_token, OTP-коды или magic links. В БД также стоит хранить хеш reset_token.',
      interviewChecklist: [
        'Увидеть утечку reset_token в logger.info',
        'Объяснить риск массового Account Takeover через логи',
        'Убрать токен/ссылку из логов',
      ],
    },
  },
  {
    id: 'go-oauth-log-client-secret-13',
    title: 'Go (OAuth): Логирование client_secret и auth code через form.Encode()',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['go', 'oauth', 'logging', 'secrets-leak'],
    isVulnerable: true,
    vulnerableLines: [16],
    code: `package oauth

import (
	"log"
	"net/http"
	"net/url"
)

func ExchangeAuthCode(tokenURL, clientID, clientSecret, code string) (*http.Response, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"code":          {code},
	}
	log.Printf("Exchanging OAuth code at %s with params: %s", tokenURL, form.Encode())
	return http.PostForm(tokenURL, form)
}`,
    hints: [
      'Что попадает в строку form.Encode() в вызове log.Printf?',
      'В лог записываются и секрет приложения client_secret, и одноразовый authorization code пользователя!',
      'Кроме того, стоит передавать http.Client с явным таймаутом вместо http.PostForm.',
    ],
    explanation: {
      rootCause:
        'log.Printf выводит закодированную OAuth-форму `form.Encode()`, раскрывая `client_secret` и `code` в системных логах.',
      exploitation:
        'Утечка `client_secret` компрометирует OAuth-клиент приложения, а утечка `code` позволяет перехватить выпуск токенов.',
      fixCode: `log.Printf("Exchanging OAuth code at %s for client_id=%s", tokenURL, clientID)
// И использовать &http.Client{Timeout: 10 * time.Second} вместо глобального http.PostForm.`,
      fixNotes:
        'Никогда не логируйте тела OAuth-запросов целиком (`form.Encode()`). Логируйте только `tokenURL` и `clientID`.',
      interviewChecklist: [
        'Найти утечку client_secret и code в log.Printf',
        'Заодно отметить использование дефолтного http.PostForm без таймаута',
      ],
    },
  },
  {
    id: 'go-concurrent-map-write-panic-14',
    title: 'Go (net/http): Конкурентная запись в глобальную map без мьютекса (fatal error)',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['go', 'concurrency', 'map', 'race-condition', 'dos'],
    isVulnerable: true,
    vulnerableLines: [8, 13],
    code: `package ratelimit

import (
	"net/http"
	"time"
)

var lastSeen = make(map[string]time.Time)

func TrackClientMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := r.RemoteAddr
		lastSeen[clientIP] = time.Now()
		next.ServeHTTP(w, r)
	})
}`,
    hints: [
      'Каждый входящий HTTP-запрос в net/http обрабатывается в отдельной горутине.',
      'В Go обычная map не потокобезопасна для конкурентной записи.',
      'Одновременная запись вызовет `fatal error: concurrent map writes`, который НЕ перехватывается через recover() и роняет весь процесс (DoS)!',
    ],
    explanation: {
      rootCause:
        'Глобальная карта `lastSeen` изменяется напрямую из HTTP-middleware (выполняющейся параллельно в разных горутинах) без синхронизации (`sync.Mutex` / `sync.RWMutex` / `sync.Map`). Кроме того, бесконечный рост `lastSeen` по IP ведёт к утечке памяти.',
      exploitation:
        'Два одновременных HTTP-запроса вызывают `fatal error: concurrent map writes` в рантайме Go — процесс немедленно падает (даже при наличии recovery middleware), что даёт тривиальный DoS.',
      fixCode: `var (
	lastSeenMu sync.Mutex
	lastSeen   = make(map[string]time.Time)
)

// Внутри middleware:
lastSeenMu.Lock()
lastSeen[clientIP] = time.Now()
lastSeenMu.Unlock()
// Дополнительно: использовать ограниченный LRU/TTL кэш, чтобы избежать OOM от разных IP.`,
      fixNotes:
        'Защищайте доступ к map мьютексом (или используйте sync.Map / шардированный LRU-кэш с TTL для защиты от утечки памяти).',
      interviewChecklist: [
        'Знать, что concurrent map writes — это fatal error, не перехватываемый через recover()',
        'Предложить sync.Mutex / sync.Map',
        'Упомянуть необходимость вытеснения (TTL/LRU), чтобы map не росла бесконечно',
      ],
    },
  },
  {
    id: 'go-concurrent-map-goroutine-race-15',
    title: 'Go (Concurrency): Гонка между фоновой записью в map и чтением в ServeHTTP',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['go', 'concurrency', 'map', 'data-race', 'dos'],
    isVulnerable: true,
    vulnerableLines: [16, 23],
    code: `package featureflags

import (
	"net/http"
	"time"
)

type FlagStore struct {
	flags map[string]bool
}

func NewFlagStore() *FlagStore {
	fs := &FlagStore{flags: make(map[string]bool)}
	go func() {
		for range time.Tick(10 * time.Second) {
			fs.flags["new_checkout"] = fetchRemoteFlag("new_checkout")
		}
	}()
	return fs
}

func (fs *FlagStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if fs.flags["new_checkout"] {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.WriteHeader(http.StatusOK)
}`,
    hints: [
      'Опасна ли в Go конкурентная запись в map, даже если пишет только ОДНА горутина, а остальные только читают?',
      'Да! В Go даже 1 писатель + N читателей без синхронизации вызывают `fatal error: concurrent map read and map write`.',
      'Также time.Tick внутри горутины без остановки и чтение без RWMutex/atomic.Pointer — проблема надёжности.',
    ],
    explanation: {
      rootCause:
        'Фоновая горутина каждые 10 секунд пишет в `fs.flags`, а `ServeHTTP` одновременно читает из той же map без мьютекса или атомарной подмены.',
      exploitation:
        'При совпадении момента обновления флага и HTTP-запроса рантайм Go завершает процесс с `fatal error: concurrent map read and map write` (DoS).',
      fixCode: `type FlagStore struct {
	mu    sync.RWMutex
	flags map[string]bool
}
// Либо использовать atomic.Pointer[map[string]bool] (или sync.RWMutex: Lock при записи, RLock при чтении).`,
      fixNotes:
        'Используйте `sync.RWMutex` (или `atomic.Pointer` с copy-on-write новой map) для безопасного чтения/обновления конфигурации.',
      interviewChecklist: [
        'Знать, что 1 writer + N readers на обычной map в Go тоже вызывают fatal error',
        'Предложить sync.RWMutex или atomic.Pointer с неизменяемой картой',
      ],
    },
  },
  {
    id: 'go-rwmutex-rlock-write-bug-16',
    title: 'Go (sync.RWMutex): Запись в map под блокировкой чтения RLock()',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'middle',
    tags: ['go', 'concurrency', 'rwmutex', 'map', 'data-race'],
    isVulnerable: true,
    vulnerableLines: [11, 18],
    code: `package cache

import "sync"

type TokenCache struct {
	mu    sync.RWMutex
	items map[string]string
}

func (c *TokenCache) GetOrLoad(key string, loader func() string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if val, ok := c.items[key]; ok {
		return val
	}
	val := loader()
	c.items[key] = val
	return val
}`,
    hints: [
      'Какую блокировку держит GetOrLoad на строке 11?',
      'RLock() разрешает МНОЖЕСТВУ горутин войти одновременно!',
      'Если ключ не найден, сразу несколько горутин дойдут до `c.items[key] = val` и вызовут конкурентную запись в map под RLock!',
    ],
    explanation: {
      rootCause:
        'Метод захватывает разделяемую блокировку чтения `c.mu.RLock()`, но при промахе кэша записывает значение в `c.items[key] = val`. `RLock` не защищает от параллельных писателей.',
      exploitation:
        'При одновременных cache miss на старте сервиса (или при запросе несуществующих ключей) несколько горутин одновременно пишут в `c.items`, что вызывает `fatal error: concurrent map writes` (DoS).',
      fixCode: `func (c *TokenCache) GetOrLoad(key string, loader func() string) string {
	c.mu.RLock()
	val, ok := c.items[key]
	c.mu.RUnlock()
	if ok {
		return val
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if val, ok := c.items[key]; ok { // double-checked locking
		return val
	}
	val = loader()
	c.items[key] = val
	return val
}`,
      fixNotes:
        'При записи в map необходимо освободить `RLock()`, взять эксклюзивный `Lock()` и выполнить повторную проверку (double-checked locking).',
      interviewChecklist: [
        'Заметить запись в map под RLock() (частая ошибка на код-ревью Go)',
        'Применить паттерн double-checked locking (RUnlock -> Lock -> повторная проверка)',
      ],
    },
  },
  {
    id: 'go-webhook-io-readall-oom-17',
    title: 'Go (net/http): io.ReadAll(r.Body) в webhook без http.MaxBytesReader (OOM DoS)',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['go', 'dos', 'oom', 'io-readall', 'maxbytesreader'],
    isVulnerable: true,
    vulnerableLines: [12],
    code: `package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
)

func HandleWebhook(w http.ResponseWriter, r *http.Request, secret []byte) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(expected), []byte(r.Header.Get("X-Signature"))) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusOK)
}`,
    hints: [
      'Что происходит ДО проверки HMAC-подписи X-Signature?',
      'io.ReadAll(r.Body) вычитывает всё тело HTTP-запроса в память без ограничения размера!',
      'Атакующий без валидной подписи может отправить POST на несколько гигабайт и положить сервис по OOM.',
    ],
    explanation: {
      rootCause:
        'io.ReadAll(r.Body) буферизует неограниченное количество байт в оперативную память ещё до проверки аутентификации/подписи webhook.',
      exploitation:
        'Злоумышленник (не зная секрета HMAC) открывает несколько соединений с огромным телом запроса (например, Content-Length: 2GB или chunked stream), вызывая Out-Of-Memory (OOM Kill) всего инстанса.',
      fixCode: `const maxWebhookBody = 1 << 20 // 1 MiB
r.Body = http.MaxBytesReader(w, r.Body, maxWebhookBody)
body, err := io.ReadAll(r.Body)`,
      fixNotes:
        'Всегда оборачивайте `r.Body` в `http.MaxBytesReader(w, r.Body, limit)` до `io.ReadAll` или `json.NewDecoder` — это гарантирует немедленную остановку чтения и 413/ошибку при превышении лимита.',
      interviewChecklist: [
        'Распознать OOM DoS при io.ReadAll(r.Body) до проверки подписи',
        'Применить http.MaxBytesReader(w, r.Body, maxBytes)',
      ],
    },
  },
  {
    id: 'go-ingest-io-readall-oom-18',
    title: 'Go (net/http): Буферизация неограниченного JSON через io.ReadAll(r.Body)',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['go', 'dos', 'oom', 'io-readall', 'json'],
    isVulnerable: true,
    vulnerableLines: [14],
    code: `package ingest

import (
	"encoding/json"
	"io"
	"net/http"
)

type EventBatch struct {
	Events []map[string]any \`json:"events"\`
}

func IngestEventsHandler(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	var batch EventBatch
	if err := json.Unmarshal(raw, &batch); err != nil {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}`,
    hints: [
      'Сколько памяти выделится при чтении r.Body и последующем json.Unmarshal?',
      'Сначала io.ReadAll аллоцирует весь raw-буфер без лимита (и с переаллокациями), а затем json.Unmarshal — ещё и дерево map[string]any.',
      'Ограничьте тело через http.MaxBytesReader и декодируйте потоково.',
    ],
    explanation: {
      rootCause:
        'Отсутствует ограничение размера тела запроса (`http.MaxBytesReader`) перед `io.ReadAll(r.Body)` и десериализацией произвольно большого массива `EventBatch`.',
      exploitation:
        'Один большой или глубоко вложенный JSON-запрос вызывает всплеск аллокаций памяти и падение сервиса по OOM (Denial of Service).',
      fixCode: `r.Body = http.MaxBytesReader(w, r.Body, 2<<20) // 2 MiB
defer r.Body.Close()

var batch EventBatch
if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
	http.Error(w, "invalid or too large payload", http.StatusBadRequest)
	return
}`,
      fixNotes:
        'Комбинируйте `http.MaxBytesReader` и `json.NewDecoder(r.Body).Decode(&batch)` (а также ограничивайте `len(batch.Events)`), чтобы избежать лишней аллокации raw-слайса и защититься от OOM.',
      interviewChecklist: [
        'Заметить неограниченный io.ReadAll(r.Body)',
        'Заменить на http.MaxBytesReader + json.NewDecoder + лимит длины массива Events',
      ],
    },
  },
]

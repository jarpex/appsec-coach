import { SnippetPackSchema, type Snippet } from '../types/domain'
import { BFLA_SNIPPETS } from './bflaSnippets'
import { COMMAND_INJECTION_SNIPPETS } from './commandInjectionSnippets'
import { CORS_SECRETS_RELIABILITY_SNIPPETS } from './corsSecretsReliabilitySnippets'
import { DESERIALIZATION_SNIPPETS } from './deserializationSnippets'
import { FILE_UPLOAD_MEDIA_SNIPPETS } from './fileUploadMediaSnippets'
import { IDOR_SNIPPETS } from './idorSnippets'
import { INTEGER_OVERFLOW_SNIPPETS } from './integerOverflowSnippets'
import { JWT_SESSION_SNIPPETS } from './jwtSessionSnippets'
import { MASS_ASSIGNMENT_SNIPPETS } from './massAssignmentSnippets'
import { ML_SECURITY_SNIPPETS } from './mlSecuritySnippets'
import { NOSQL_STORAGE_SNIPPETS } from './nosqlStorageSnippets'
import { OPEN_REDIRECT_SNIPPETS } from './openRedirectSnippets'
import { PATH_TRAVERSAL_SNIPPETS } from './pathTraversalSnippets'
import { PROMPT_INJECTION_SNIPPETS } from './promptInjectionSnippets'
import { PROTOTYPE_POLLUTION_SNIPPETS } from './prototypePollutionSnippets'
import { PYTHON_P0_SNIPPETS } from './pythonP0Snippets'
import { RACE_SNIPPETS } from './raceSnippets'
import { REDOS_SNIPPETS } from './redosSnippets'
import { SAFE_COUNTERPART_SNIPPETS } from './safeCounterpartSnippets'
import { SQLI_SNIPPETS } from './sqliSnippets'
import { SSRF_SNIPPETS } from './ssrfSnippets'
import { SSTI_SNIPPETS } from './sstiSnippets'
import { UNSAFE_FFI_SNIPPETS } from './unsafeFfiSnippets'
import { WEAK_CRYPTO_SNIPPETS } from './weakCryptoSnippets'
import { XSS_SNIPPETS } from './xssSnippets'
import { XXE_SNIPPETS } from './xxeSnippets'

const RAW_STARTER_SNIPPETS: Snippet[] = [
  {
    id: 'go-ssrf-webhook-01',
    title: 'Проверка доступности webhook-URL в Go',
    language: 'go',
    category: 'ssrf',
    difficulty: 'middle',
    tags: ['p0-track', 'net/http', 'dns-rebinding'],
    isVulnerable: true,
    vulnerableLines: [18, 19, 24, 25],
    code: `package handlers

import (
	"net"
	"net/http"
	"net/url"
	"time"
)

func CheckWebhook(w http.ResponseWriter, r *http.Request) {
	rawURL := r.URL.Query().Get("url")
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		http.Error(w, "invalid url", http.StatusBadRequest)
		return
	}

	ips, err := net.LookupIP(parsed.Hostname())
	if err != nil || len(ips) == 0 || ips[0].IsLoopback() || ips[0].IsPrivate() {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(parsed.String())
	if err != nil {
		http.Error(w, "request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}`,
    hints: [
      'Посмотрите на то, как проверяется IP-адрес и что происходит потом при самом HTTP-запросе.',
      'Здесь два классических обхода защиты от SSRF: TOCTOU (DNS rebinding) и HTTP-редиректы.',
      'net.LookupIP проверяет только первый IP (ips[0]) до запроса, а http.Client по умолчанию следует за редиректами и делает повторный DNS-резолв.',
    ],
    explanation: {
      rootCause:
        'Проверка IP выполняется через net.LookupIP заранее (до соединения), проверяется только ips[0] (без LinkLocalUnicast вроде 169.254.169.254), а http.Client по умолчанию разрешает до 10 редиректов без повторной проверки целевого хоста.',
      exploitation:
        '1) Редирект: атакующий передаёт внешний URL, который отвечает 302 Location: http://169.254.169.254/latest/meta-data/. 2) DNS rebinding: первый LookupIP возвращает публичный IP, второй (внутри client.Get) — 127.0.0.1. 3) Multi-record DNS (A/AAAA), где ips[0] публичный, а ips[1] приватный.',
      fixCode: `dialer := &net.Dialer{
	Timeout: 3 * time.Second,
	Control: func(network, address string, c syscall.RawConn) error {
		host, _, _ := net.SplitHostPort(address)
		ip := net.ParseIP(host)
		if ip == nil || !isPublicIP(ip) {
			return errors.New("blocked non-public ip")
		}
		return nil
	},
}
client := &http.Client{
	Timeout: 3 * time.Second,
	Transport: &http.Transport{DialContext: dialer.DialContext},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}`,
      fixNotes:
        'Проверяйте IP непосредственно в net.Dialer.Control (уже после резолва, прямо перед TCP-коннектом) и отключайте/валидируйте редиректы в CheckRedirect. Проверяйте IsLoopback, IsPrivate, IsLinkLocalUnicast, IsMulticast, IsUnspecified.',
      interviewChecklist: [
        'Указать на обход через HTTP 301/302 редирект на 127.0.0.1 или 169.254.169.254',
        'Указать на DNS rebinding (TOCTOU между net.LookupIP и client.Get)',
        'Отметить проверку только ips[0] и отсутствие проверки IsLinkLocalUnicast',
        'Предложить net.Dialer.Control + CheckRedirect',
      ],
    },
  },
  {
    id: 'go-idor-invoice-01',
    title: 'Получение счёта пользователя в Go',
    language: 'go',
    category: 'idor',
    difficulty: 'junior',
    tags: ['p0-track', 'authorization', 'sql'],
    isVulnerable: true,
    vulnerableLines: [26, 27],
    code: `package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
)

func (h *Handler) GetInvoice(w http.ResponseWriter, r *http.Request) {
	userID := r.Context().Value("userID").(int64)
	if userID == 0 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	invoiceID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}

	var inv Invoice
	err = h.db.QueryRowContext(
		r.Context(),
		"SELECT id, user_id, amount, pdf_url FROM invoices WHERE id = $1",
		invoiceID,
	).Scan(&inv.ID, &inv.UserID, &inv.Amount, &inv.PDFURL)
	if err == sql.ErrNoRows {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	json.NewEncoder(w).Encode(inv)
}`,
    hints: [
      'Обратите внимание, как используется userID из контекста после проверки != 0.',
      'Это проблема уровня авторизации объекта (BOLA / IDOR).',
      'В SQL-запросе SELECT ... WHERE id = $1 отсутствует фильтр по user_id = $2 (или последующая проверка inv.UserID == userID).',
    ],
    explanation: {
      rootCause:
        'Хендлер проверяет аутентификацию (userID != 0), но не проверяет, принадлежит ли запрашиваемый invoiceID текущему пользователю.',
      exploitation:
        'Авторизованный пользователь перебирает числовые ID (/invoices/1001, /invoices/1002...) и получает доступ к чужим счетам и ссылкам на PDF.',
      fixCode: `err = h.db.QueryRowContext(
	r.Context(),
	"SELECT id, user_id, amount, pdf_url FROM invoices WHERE id = $1 AND user_id = $2",
	invoiceID,
	userID,
).Scan(&inv.ID, &inv.UserID, &inv.Amount, &inv.PDFURL)`,
      fixNotes:
        'Лучше ограничивать выборку прямо в SQL (WHERE id = $1 AND user_id = $2) и возвращать 404 Not Found, чтобы не раскрывать факт существования чужого ресурса. Также для чувствительных сущностей полезны UUID вместо последовательных ID (как defense-in-depth, но не замена проверки прав!).',
      interviewChecklist: [
        'Различить аутентификацию (userID есть) и авторизацию на объект (IDOR/BOLA)',
        'Показать, что перечисление ID даёт доступ к чужим данным',
        'Добавить user_id = $2 в WHERE (или проверку прав/ролей) и не использовать UUID как единственную защиту',
      ],
    },
  },
  {
    id: 'go-race-promo-01',
    title: 'Применение промокода на баланс в Go',
    language: 'go',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['p0-track', 'toctou', 'concurrency'],
    isVulnerable: true,
    vulnerableLines: [18, 25, 31],
    code: `package service

import (
	"context"
	"errors"
)

func (s *BillingService) ApplyPromo(ctx context.Context, userID int64, code string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var used bool
	var bonus int64
	err = tx.QueryRowContext(ctx,
		"SELECT used, bonus FROM promo_codes WHERE code = $1", code,
	).Scan(&used, &bonus)
	if err != nil || used {
		return errors.New("promo invalid or already used")
	}

	if _, err = tx.ExecContext(ctx,
		"UPDATE users SET balance = balance + $1 WHERE id = $2", bonus, userID,
	); err != nil {
		return err
	}

	if _, err = tx.ExecContext(ctx,
		"UPDATE promo_codes SET used = true WHERE code = $1", code,
	); err != nil {
		return err
	}
	return tx.Commit()
}`,
    hints: [
      'Хотя код обёрнут в транзакцию, посмотрите на уровень изоляции по умолчанию (Read Committed в PostgreSQL).',
      'Что произойдёт, если отправить 10 параллельных запросов с одним и тем же code?',
      'Обычный SELECT не берёт блокировку строки — все горутины прочитают used = false до того, как первая сделает Commit.',
    ],
    explanation: {
      rootCause:
        'Классический TOCTOU (Time-of-Check to Time-of-Use): при уровне изоляции Read Committed несколько параллельных транзакций одновременно читают used = false из SELECT и начисляют бонус несколько раз.',
      exploitation:
        'Атакующий отправляет 20 параллельных HTTP-запросов (например, через Turbo Intruder или single-packet attack) с одним промокодом и многократно увеличивает баланс.',
      fixCode: `var bonus int64
err = tx.QueryRowContext(ctx,
	"UPDATE promo_codes SET used = true WHERE code = $1 AND used = false RETURNING bonus",
	code,
).Scan(&bonus)
if err == sql.ErrNoRows {
	return errors.New("promo invalid or already used")
}`,
      fixNotes:
        'Самый надёжный способ — атомарный UPDATE ... WHERE used = false RETURNING bonus (строковая блокировка в БД гарантирует, что сработает ровно один запрос). Альтернатива — SELECT ... FOR UPDATE внутри транзакции.',
      interviewChecklist: [
        'Объяснить, почему обычная транзакция (Read Committed) не спасает от гонки',
        'Описать сценарий параллельных запросов (single-packet attack)',
        'Предложить атомарный UPDATE ... WHERE used = false RETURNING или SELECT ... FOR UPDATE',
      ],
    },
  },
]

export const STARTER_SNIPPETS: Snippet[] = SnippetPackSchema.parse([
  ...RAW_STARTER_SNIPPETS,
  ...IDOR_SNIPPETS,
  ...SSRF_SNIPPETS,
  ...SQLI_SNIPPETS,
  ...RACE_SNIPPETS,
  ...PATH_TRAVERSAL_SNIPPETS,
  ...COMMAND_INJECTION_SNIPPETS,
  ...DESERIALIZATION_SNIPPETS,
  ...XSS_SNIPPETS,
  ...XXE_SNIPPETS,
  ...SSTI_SNIPPETS,
  ...JWT_SESSION_SNIPPETS,
  ...OPEN_REDIRECT_SNIPPETS,
  ...PROTOTYPE_POLLUTION_SNIPPETS,
  ...REDOS_SNIPPETS,
  ...MASS_ASSIGNMENT_SNIPPETS,
  ...INTEGER_OVERFLOW_SNIPPETS,
  ...WEAK_CRYPTO_SNIPPETS,
  ...BFLA_SNIPPETS,
  ...UNSAFE_FFI_SNIPPETS,
  ...PROMPT_INJECTION_SNIPPETS,
  ...ML_SECURITY_SNIPPETS,
  ...NOSQL_STORAGE_SNIPPETS,
  ...FILE_UPLOAD_MEDIA_SNIPPETS,
  ...CORS_SECRETS_RELIABILITY_SNIPPETS,
  ...PYTHON_P0_SNIPPETS,
])

export const SAFE_EXAM_SNIPPETS: Snippet[] = SnippetPackSchema.parse(
  SAFE_COUNTERPART_SNIPPETS,
)

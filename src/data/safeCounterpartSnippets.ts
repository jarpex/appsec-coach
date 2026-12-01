import type { Snippet } from '../types/domain'

export const SAFE_COUNTERPART_SNIPPETS: Snippet[] = [
  // --- GO P0 SAFE COUNTERPARTS (17) ---
  {
    id: 'go-safe-path-01',
    title: 'Go (net/http): Скачивание отчёта из файлового хранилища',
    language: 'go',
    category: 'path-traversal',
    difficulty: 'middle',
    tags: ['safe-pattern', 'filepath', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    code: `package handlers

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const baseDir = "/var/app/uploads"

func DownloadReport(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	if name == "" {
		http.Error(w, "missing file", http.StatusBadRequest)
		return
	}

	cleanBase := filepath.Clean(baseDir)
	target := filepath.Clean(filepath.Join(cleanBase, name))

	if target == cleanBase || !strings.HasPrefix(target, cleanBase+string(os.PathSeparator)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	http.ServeFile(w, r, target)
}`,
    hints: [
      'Проверьте, можно ли обойти условие strings.HasPrefix в этом коде.',
      'Обратите внимание на cleanBase + string(os.PathSeparator) и target == cleanBase.',
      'Символ разделителя в конце префикса защищает от обхода через соседнюю папку /var/app/uploads_secret.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от Path Traversal (при условии отсутствия симлинков внутри baseDir на внешние директории).',
      exploitation:
        'Попытка передать ../../etc/passwd или ../uploads_secret/data.txt после filepath.Clean даст путь, не начинающийся с "/var/app/uploads/", и будет отклонена со статусом 403.',
      fixCode: `// Начиная с Go 1.24 дополнительно доступен os.OpenRoot(baseDir),
// который также защищает от выхода через символические ссылки (symlinks).`,
      fixNotes:
        'На собеседовании важно уметь отличать ложное срабатывание от реального бага: здесь после filepath.Clean проверяются и равенство cleanBase, и префикс с разделителем os.PathSeparator.',
      interviewChecklist: [
        'Подтвердить, что ../ и sibling-dir (/uploads_secret) заблокированы',
        'Отметить важность string(os.PathSeparator) в HasPrefix',
        'Упомянуть нюанс с симлинками (EvalSymlinks / os.Root)',
      ],
    },
  },
  {
    id: 'go-safe-cmdi-ping-02',
    title: 'Go (net/http): Диагностическая проверка доступности узла',
    language: 'go',
    category: 'command-injection',
    difficulty: 'junior',
    tags: ['safe-pattern', 'exec-command', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-cmdi-sh-ping-01',
    code: `package netdiag

import (
	"context"
	"net"
	"net/http"
	"os/exec"
	"time"
)

func PingHostHandler(w http.ResponseWriter, r *http.Request) {
	rawHost := r.URL.Query().Get("host")
	ip := net.ParseIP(rawHost)
	if ip == nil {
		http.Error(w, "valid IP required", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "ping", "-c", "1", ip.String())
	if err := cmd.Run(); err != nil {
		http.Error(w, "host unreachable", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusOK)
}`,
    hints: [
      'Проверьте, запускается ли системная оболочка (sh -c) в exec.CommandContext.',
      'Входное значение сначала проходит парсинг через net.ParseIP.',
      'Аргументы передаются отдельным списком без shell, а ip.String() гарантированно является валидным IP без дефисов и спецсимволов.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от OS Command Injection и Argument Injection.',
      exploitation:
        'Оболочка sh не вызывается (execve запускает ping напрямую), а net.ParseIP отсекает любые shell-метасимволы (;, |, $()) и ведущие дефисы (-).',
      fixCode: `// Код уже безопасен от Command Injection.
// Как defense-in-depth можно дополнительно отфильтровать приватные/loopback IP (anti-SSRF).`,
      fixNotes:
        'Видя exec.Command в коде, всегда проверяйте два факта: вызывается ли shell (sh -c / bash -c) и возможна ли подмена флагов через ведущий дефис.',
      interviewChecklist: [
        'Подтвердить отсутствие shell-обёртки (sh -c)',
        'Отметить строгую валидацию через net.ParseIP до передачи аргумента',
      ],
    },
  },
  {
    id: 'go-safe-cmdi-ffmpeg-03',
    title: 'Go (transcoder): Конвертация загруженного аудиофайла в MP3',
    language: 'go',
    category: 'file-upload-media',
    difficulty: 'middle',
    tags: ['safe-pattern', 'ffmpeg', 'exec-command', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-ffmpeg-argument-protocol-injection-11',
    code: `package transcoder

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"
)

var uuidFileRe = regexp.MustCompile("^[a-f0-9-]{36}\\\\.wav$")

func ConvertAudioToMp3(baseDir string, storedName string) (string, error) {
	if !uuidFileRe.MatchString(storedName) {
		return "", errors.New("invalid filename")
	}
	outName := storedName + ".mp3"

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(
		ctx,
		"ffmpeg",
		"-protocol_whitelist", "file",
		"-i", "./"+storedName,
		"-vn",
		"-ar", "44100",
		"-ac", "2",
		"--",
		"./"+outName,
	)
	cmd.Dir = baseDir
	return filepath.Join(baseDir, outName), cmd.Run()
}`,
    hints: [
      'Проверьте формат storedName, наличие ./ перед именем и параметры FFmpeg.',
      'uuidFileRe разрешает только [a-f0-9-] и .wav, а -protocol_whitelist file запрещает http/concat.',
      'Также добавлены таймаут контекста и префикс ./, исключающий Argument Injection.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от Command Injection, Argument Injection и сетевого SSRF через FFmpeg.',
      exploitation:
        'Строгий regex исключает shell-символы, ../ и ведущие дефисы, а -protocol_whitelist file блокирует обращение FFmpeg к внешним или локальным сетевым протоколам.',
      fixCode: `// Для дополнительной изоляции рекомендуется запускать транскодер
// в контейнере без сети (--network=none) и с лимитами cgroups.`,
      fixNotes:
        'Хороший пример, когда внешняя CLI-утилита FFmpeg защищена корректно: whitelist имени файла + ./ префикс + -protocol_whitelist file + timeout.',
      interviewChecklist: [
        'Подтвердить отсутствие shell и защиту от флагов (uuidFileRe + ./)',
        'Отметить -protocol_whitelist file против SSRF внутри медиаконтейнеров',
      ],
    },
  },
  {
    id: 'go-safe-sqli-postgres-04',
    title: 'Go (database/sql): Выборка заказов тенанта с сортировкой',
    language: 'go',
    category: 'sqli',
    difficulty: 'junior',
    tags: ['safe-pattern', 'database-sql', 'sqli', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-sqli-gorm-order-01',
    code: `package repo

import (
	"context"
	"database/sql"
	"errors"
)

var allowedOrderCols = map[string]string{
	"created_at": "created_at DESC",
	"amount":     "amount DESC",
	"id":         "id ASC",
}

func ListTenantOrders(ctx context.Context, db *sql.DB, tenantID int64, status string, sortKey string) ([]int64, error) {
	orderClause, ok := allowedOrderCols[sortKey]
	if !ok {
		return nil, errors.New("unsupported sort key")
	}

	query := "SELECT id FROM orders WHERE tenant_id = $1 AND status = $2 ORDER BY " + orderClause + " LIMIT 50"
	rows, err := db.QueryContext(ctx, query, tenantID, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}`,
    hints: [
      'Посмотрите на конкатенацию orderClause в строку query — откуда берётся orderClause?',
      'orderClause берётся из статического словаря allowedOrderCols, а не из sortKey напрямую.',
      'Пользовательские значения tenantID и status передаются как параметры $1 и $2.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от SQL Injection.',
      exploitation:
        'Несмотря на конкатенацию orderClause в ORDER BY, туда попадают только константные строки из карты allowedOrderCols, а данные передаются через параметризованные плейсхолдеры $1 и $2.',
      fixCode: `// Паттерн реализован верно: данные -> bind parameters,
// SQL-идентификаторы и направление сортировки -> строгий whitelist-маппинг.`,
      fixNotes:
        'Классический пример ложного срабатывания SAST: конкатенация константного значения из map-белого списка не является SQL-инъекцией.',
      interviewChecklist: [
        'Проследить источник orderClause (статическая map allowedOrderCols)',
        'Подтвердить параметризацию $1, $2 в QueryContext',
      ],
    },
  },
  {
    id: 'go-safe-sqli-gorm-05',
    title: 'Go (GORM): Поиск объявлений с фильтрацией по статусу и сортировкой',
    language: 'go',
    category: 'sqli',
    difficulty: 'middle',
    tags: ['safe-pattern', 'gorm', 'sqli', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-sqli-gorm-select-02',
    code: `package listings

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var sortColumns = map[string]clause.OrderByColumn{
	"price_asc":  {Column: clause.Column{Name: "price"}, Desc: false},
	"price_desc": {Column: clause.Column{Name: "price"}, Desc: true},
	"newest":     {Column: clause.Column{Name: "created_at"}, Desc: true},
}

func SearchAdverts(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		status := c.DefaultQuery("status", "active")
		orderCol, ok := sortColumns[c.DefaultQuery("sort", "newest")]
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid sort"})
			return
		}

		var items []Advert
		if err := db.Where("status = ?", status).Order(orderCol).Limit(50).Find(&items).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "db error"})
			return
		}
		c.JSON(http.StatusOK, items)
	}
}`,
    hints: [
      'Проверьте аргументы методов Where(...) и Order(...) в GORM.',
      'В Where используется параметризованный запрос "status = ?", а в Order передаётся clause.OrderByColumn из словаря sortColumns.',
      'Пользовательский ввод не попадает в Order() в виде сырой строки.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от SQL Injection в GORM.',
      exploitation:
        'Опасный паттерн в GORM — передавать строку от клиента прямо в db.Order(userSort) или db.Where(map/struct неверно). Здесь используется whitelist sortColumns с типизированным clause.OrderByColumn.',
      fixCode: `// Реализация корректна: белый список сортировки + параметризация Where.`,
      fixNotes:
        'Умейте отличать безопасный GORM Where("col = ?", val) + clause.OrderByColumn от уязвимого Order(c.Query("sort")).',
      interviewChecklist: [
        'Подтвердить, что status передан как параметр (?)',
        'Проверить, что в Order() идёт типизированный clause.OrderByColumn из whitelist',
      ],
    },
  },
  {
    id: 'go-safe-idor-invoice-06',
    title: 'Go (Gin): Получение счёта пользователя по ID',
    language: 'go',
    category: 'idor',
    difficulty: 'junior',
    tags: ['safe-pattern', 'idor', 'gin', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-idor-receipt-log-01',
    code: `package handlers

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func GetInvoiceHandler(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		currentUserID := c.GetInt64("auth_user_id")
		if currentUserID == 0 {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		invoiceID := c.Param("id")
		var inv Invoice
		err := db.Where("id = ? AND owner_id = ?", invoiceID, currentUserID).First(&inv).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "invoice not found"})
			return
		}
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
			return
		}
		c.JSON(http.StatusOK, inv)
	}
}`,
    hints: [
      'Откуда берётся currentUserID и как он участвует в выборке из БД?',
      'auth_user_id выставляется auth-middleware (и проверяется > 0), а запрос фильтруется по id = ? AND owner_id = ?.',
      'Попытка запросить чужой invoiceID вернёт 404 без раскрытия существования чужой записи.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от IDOR / BOLA (при условии, что auth_user_id задаётся проверенной JWT/сессионной middleware, а не заголовком клиента).',
      exploitation:
        'Перебор чужих id в URL не позволяет получить чужой счёт, так как SQL-запрос жёстко включает условие owner_id = currentUserID.',
      fixCode: `// Паттерн корректный: tenant/owner scoping встроен прямо в WHERE-условие запроса.`,
      fixNotes:
        'Проверка владения прямо в SQL-условии (AND owner_id = ?) и возврат единого 404 — эталонная защита от IDOR.',
      interviewChecklist: [
        'Проверить, что currentUserID берётся из серверного контекста аутентификации',
        'Подтвердить owner_id scoping в запросе к БД',
      ],
    },
  },
  {
    id: 'go-safe-bfla-admin-delete-07',
    title: 'Go (Gin): Роутинг административного удаления пользователя',
    language: 'go',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['safe-pattern', 'bfla', 'rbac', 'gin', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-bfla-gin-delete-user-01',
    code: `package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func RequireRole(allowed ...string) gin.HandlerFunc {
	set := make(map[string]bool, len(allowed))
	for _, role := range allowed {
		set[role] = true
	}
	return func(c *gin.Context) {
		role := c.GetString("auth_role")
		if !set[role] {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
		c.Next()
	}
}

func RegisterAdminRoutes(r *gin.Engine, authMw gin.HandlerFunc, svc UserService) {
	admin := r.Group("/api/v1/admin")
	admin.Use(authMw, RequireRole("admin", "superadmin"))
	{
		admin.DELETE("/users/:id", func(c *gin.Context) {
			if err := svc.SoftDelete(c.Request.Context(), c.Param("id")); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed"})
				return
			}
			c.Status(http.StatusNoContent)
		})
	}
}`,
    hints: [
      'Какие middleware навешены на группу маршрутов /api/v1/admin?',
      'Проверьте, может ли c.Next() выполниться, если роль не входит в allowed.',
      'При несовпадении auth_role вызывается c.AbortWithStatusJSON(403), прерывая цепочку обработчиков.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от BFLA (при условии, что authMw ставит auth_role из проверенной подписи JWT/сессии).',
      exploitation:
        'Обычный пользователь с ролью buyer или user получит 403 Forbidden в RequireRole и не дойдёт до обработчика SoftDelete.',
      fixCode: `// Обратите внимание на наличие c.AbortWithStatusJSON (а не просто c.JSON) —
// именно Abort предотвращает дальнейшее выполнение цепочки в Gin.`,
      fixNotes:
        'На ревью Gin-middleware всегда проверяйте, используется ли c.Abort... + return при отказе в доступе.',
      interviewChecklist: [
        'Подтвердить наличие RequireRole на группе маршрутов',
        'Отметить корректный вызов c.AbortWithStatusJSON + return',
      ],
    },
  },
  {
    id: 'go-safe-ssrf-dialer-08',
    title: 'Go (net/http): Доставка исходящего webhook-уведомления',
    language: 'go',
    category: 'ssrf',
    difficulty: 'senior',
    tags: ['safe-pattern', 'ssrf', 'dialer', 'dns-rebinding', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-ssrf-toctou-dns-02',
    code: `package webhook

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

func isPublicIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast()
}

func NewSafeHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || !isPublicIP(ip) {
				return errors.New("blocked non-public destination IP")
			}
			return nil
		},
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DialContext: dialer.DialContext},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}`,
    hints: [
      'Когда вызывается callback Control в net.Dialer?',
      'Control вызывается прямо перед connect(2) с уже отрезолвленным IP-адресом, что исключает TOCTOU / DNS rebinding!',
      'Кроме того, addr.Unmap() корректно обрабатывает IPv4-mapped IPv6 адреса (::ffff:127.0.0.1), а CheckRedirect отключает редиректы.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от SSRF, DNS Rebinding, IPv4-mapped IPv6 обходов и открытых редиректов.',
      exploitation:
        'Атака через DNS rebinding не сработает, так как проверка IP выполняется внутри net.Dialer.Control на фактически подключаемом сокете; ::ffff:169.254.169.254 нормализуется через addr.Unmap(), а редиректы запрещены.',
      fixCode: `// При использовании client.Do(req) дополнительно убедитесь, что схема URL строго "https" (или "http").`,
      fixNotes:
        'net.Dialer.Control + netip.Addr.Unmap() + CheckRedirect = эталонная защита от SSRF в Go.',
      interviewChecklist: [
        'Объяснить, почему Control защищает от DNS Rebinding (нет TOCTOU)',
        'Отметить важность addr.Unmap() против ::ffff:127.0.0.1',
        'Упомянуть запрет редиректов и проверку схемы URL до запроса',
      ],
    },
  },
  {
    id: 'go-safe-race-wallet-09',
    title: 'Go (database/sql): Списание средств с баланса пользователя',
    language: 'go',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['safe-pattern', 'race-condition', 'atomic-sql', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-race-wallet-for-update-01',
    code: `package billing

import (
	"context"
	"database/sql"
	"errors"
)

var ErrInsufficientFunds = errors.New("insufficient funds")

func DebitWallet(ctx context.Context, db *sql.DB, userID int64, amountKopecks int64) (int64, error) {
	if amountKopecks <= 0 {
		return 0, errors.New("amount must be positive")
	}

	var newBalance int64
	err := db.QueryRowContext(
		ctx,
		"UPDATE wallets SET balance = balance - $1 WHERE user_id = $2 AND balance >= $1 RETURNING balance",
		amountKopecks,
		userID,
	).Scan(&newBalance)

	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrInsufficientFunds
	}
	return newBalance, err
}`,
    hints: [
      'Есть ли здесь разрыв между чтением баланса и его обновлением (TOCTOU)?',
      'Проверка balance >= $1 и списание balance - $1 происходят в одном атомарном SQL-выражении UPDATE.',
      'Также проверено amountKopecks > 0, чтобы нельзя было пополнить баланс отрицательным списанием.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от Race Condition (TOCTOU двойного списания).',
      exploitation:
        'При параллельных запросах PostgreSQL блокирует строку кошелька на время UPDATE; второй запрос дождётся завершения первого и увидит уже уменьшенный balance, вернув sql.ErrNoRows (ErrInsufficientFunds).',
      fixCode: `// Паттерн атомарного условного UPDATE — рекомендуемый способ устранения гонок в БД.`,
      fixNotes:
        'Проверяйте не только атомарность UPDATE, но и валидацию amountKopecks > 0 (защита от отрицательных сумм).',
      interviewChecklist: [
        'Подтвердить отсутствие TOCTOU: проверка и списание в одном UPDATE',
        'Отметить проверку amountKopecks <= 0',
      ],
    },
  },
  {
    id: 'go-safe-race-double-checked-map-10',
    title: 'Go (sync.RWMutex): Ленивая загрузка токенов в потокобезопасный кэш',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'middle',
    tags: ['safe-pattern', 'concurrency', 'rwmutex', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-rwmutex-rlock-write-bug-16',
    code: `package cache

import "sync"

type TokenCache struct {
	mu    sync.RWMutex
	items map[string]string
}

func (c *TokenCache) GetOrLoad(key string, loader func() string) string {
	c.mu.RLock()
	val, ok := c.items[key]
	c.mu.RUnlock()
	if ok {
		return val
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if val, ok := c.items[key]; ok {
		return val
	}
	val = loader()
	c.items[key] = val
	return val
}`,
    hints: [
      'Обратите внимание, как переключаются RLock и Lock перед записью в c.items.',
      'Перед записью RLock явно отпускается через c.mu.RUnlock() (не defer!), затем берётся эксклюзивный Lock().',
      'Повторная проверка под Lock() (double-checked locking) предотвращает лишний вызов loader().',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от concurrent map writes и race conditions (при условии, что c.items инициализирована через make в конструкторе).',
      exploitation:
        'Запись в map происходит строго под эксклюзивным c.mu.Lock(), а чтение — под c.mu.RLock(), причём блокировки не пересекаются.',
      fixCode: `// Паттерн double-checked locking реализован корректно.
// Дополнительно можно вынести loader() или использовать singleflight, если loader медленный.`,
      fixNotes:
        'Ключевая деталь на ревью: RUnlock вызывается явно ДО Lock(), а не через defer (defer RUnlock перед Lock вызвал бы deadlock!).',
      interviewChecklist: [
        'Проверить, что c.items не пишется под RLock',
        'Убедиться, что нет deadlock (RUnlock до Lock, а не defer)',
      ],
    },
  },
  {
    id: 'go-safe-readall-maxbytes-11',
    title: 'Go (net/http): Приём и проверка подписи входящего webhook',
    language: 'go',
    category: 'cors-secrets-reliability',
    difficulty: 'junior',
    tags: ['safe-pattern', 'maxbytesreader', 'hmac', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-webhook-io-readall-oom-17',
    code: `package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
)

const maxWebhookSize = 1 << 20 // 1 MiB

func HandleWebhook(w http.ResponseWriter, r *http.Request, secret []byte) {
	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookSize)
	defer r.Body.Close()

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "payload too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}

	sigBytes, err := hex.DecodeString(r.Header.Get("X-Signature"))
	if err != nil {
		http.Error(w, "invalid signature encoding", http.StatusUnauthorized)
		return
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	if !hmac.Equal(mac.Sum(nil), sigBytes) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusOK)
}`,
    hints: [
      'Проверьте две потенциальные точки атаки: объём памяти при io.ReadAll и сравнение HMAC.',
      'До io.ReadAll тело запроса обёрнуто в http.MaxBytesReader(w, r.Body, 1<<20).',
      'Для сравнения подписи используется константная по времени функция hmac.Equal.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от OOM DoS через большое тело запроса и от timing-атак на сравнение HMAC.',
      exploitation:
        'Тело больше 1 МБ прерывается внутри MaxBytesReader без аллокации гигабайт в памяти, а hmac.Equal защищает от подбора подписи по времени ответа.',
      fixCode: `// Дополнительно проверяйте timestamp/nonce внутри webhook для защиты от replay-атак.`,
      fixNotes:
        'Триггер io.ReadAll(r.Body) безопасен, если прямо перед ним стоит http.MaxBytesReader.',
      interviewChecklist: [
        'Подтвердить наличие http.MaxBytesReader до io.ReadAll',
        'Отметить использование hmac.Equal вместо bytes.Equal / ==',
      ],
    },
  },
  {
    id: 'go-safe-ssti-html-template-12',
    title: 'Go (html/template): Рендеринг карточки профиля пользователя',
    language: 'go',
    category: 'xss',
    difficulty: 'junior',
    tags: ['safe-pattern', 'html-template', 'xss', 'ssti', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-ssti-text-template-parse-01',
    code: `package profile

import (
	"html/template"
	"net/http"
)

var profileTpl = template.Must(template.New("profile").Parse(\`
<!doctype html>
<html>
  <body>
    <h1>{{.DisplayName}}</h1>
    <p>{{.Bio}}</p>
  </body>
</html>
\`))

type ProfileView struct {
	DisplayName string
	Bio         string
}

func RenderProfileHandler(w http.ResponseWriter, r *http.Request) {
	data := ProfileView{
		DisplayName: r.URL.Query().Get("name"),
		Bio:         r.URL.Query().Get("bio"),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = profileTpl.Execute(w, data)
}`,
    hints: [
      'Какой пакет импортирован — text/template или html/template?',
      'Попадают ли данные пользователя в template.Parse(...) или только в profileTpl.Execute(w, data)?',
      'Шаблон статичен, а html/template автоматически экранирует HTML-символы в полях string.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от XSS и SSTI.',
      exploitation:
        'Ввод пользователя передаётся только как данные типа string в Execute (не в Parse и не в template.HTML), поэтому `<script>` автоматически преобразуется в `&lt;script&gt;`.',
      fixCode: `// Примечание: если данные подставляются в href/src или <script>,
// нужно отдельно проверять схему URL (http/https), но внутри HTML-элементов string полностью экранируется.`,
      fixNotes:
        'Всегда проверяйте оба условия в Go-шаблонах: 1) импортирован html/template (а не text/template), 2) пользовательский ввод идёт в Execute, а не в Parse.',
      interviewChecklist: [
        'Подтвердить импорт html/template (не text/template)',
        'Убедиться, что шаблон статический, а ввод идёт как обычный string в Execute',
      ],
    },
  },
  {
    id: 'go-safe-crypto-rand-token-13',
    title: 'Go (crypto/rand): Генерация токена сброса пароля',
    language: 'go',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['safe-pattern', 'crypto-rand', 'weak-crypto', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-crypto-math-rand-reset-01',
    code: `package auth

import (
	"crypto/rand"
	"encoding/base64"
)

func GenerateResetToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}`,
    hints: [
      'Какой пакет rand импортирован — math/rand или crypto/rand?',
      'Сколько бит энтропии генерируется (make([]byte, 32))?',
      '256 бит из криптостойкого ГСЧ (crypto/rand) с обработкой ошибки — эталонная реализация.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от предсказуемости PRNG.',
      exploitation:
        'Используется криптографически стойкий генератор crypto/rand с 256-битной энтропией и проверкой возвращаемой ошибки.',
      fixCode: `// При сохранении токена сброса в БД рекомендуется хранить его SHA-256 хеш, а не исходный токен.`,
      fixNotes:
        'На ревью важно проверять путь импорта (`crypto/rand` vs `math/rand`) и размер буфера (не менее 16–32 байт).',
      interviewChecklist: [
        'Проверить импорт crypto/rand (не math/rand)',
        'Подтвердить достаточную длину (32 байта = 256 бит) и проверку err',
      ],
    },
  },
  {
    id: 'go-safe-jwt-rs256-14',
    title: 'Go (golang-jwt/jwt/v5): Middleware проверки Bearer-токена',
    language: 'go',
    category: 'jwt-session',
    difficulty: 'middle',
    tags: ['safe-pattern', 'jwt', 'rs256', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-jwt-alg-confusion-01',
    code: `package auth

import (
	"crypto/rsa"
	"errors"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

type Verifier struct {
	pubKey *rsa.PublicKey
}

func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if raw == "" || raw == r.Header.Get("Authorization") {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}

		token, err := jwt.Parse(
			raw,
			func(t *jwt.Token) (any, error) {
				if t.Method.Alg() != jwt.SigningMethodRS256.Alg() {
					return nil, errors.New("unexpected signing algorithm")
				}
				return v.pubKey, nil
			},
			jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
			jwt.WithIssuer("https://auth.company.internal"),
			jwt.WithAudience("billing-api"),
			jwt.WithExpirationRequired(),
		)
		if err != nil || !token.Valid {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}`,
    hints: [
      'Может ли атакующий подменить алгоритм с RS256 на HS256 или none?',
      'Посмотрите на jwt.WithValidMethods(["RS256"]) и проверку t.Method.Alg().',
      'Также проверяются обязательные claims: iss, aud и exp (WithExpirationRequired).',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от подмены алгоритма (Algorithm Confusion), токенов без exp и подделки iss/aud.',
      exploitation:
        'Библиотека отклоняет любой алгоритм кроме RS256 ещё до проверки подписи, а ключ всегда возвращается строго как *rsa.PublicKey.',
      fixCode: `// Реализация соответствует рекомендациям golang-jwt/jwt/v5.`,
      fixNotes:
        'Правильная проверка JWT в Go: WithValidMethods + проверка в Keyfunc + WithIssuer/WithAudience/WithExpirationRequired.',
      interviewChecklist: [
        'Подтвердить запрет HS256/none через WithValidMethods(["RS256"])',
        'Отметить обязательную валидацию iss, aud и exp',
      ],
    },
  },
  {
    id: 'go-safe-open-redirect-15',
    title: 'Go (net/http): Редирект на страницу возврата после выхода',
    language: 'go',
    category: 'open-redirect',
    difficulty: 'middle',
    tags: ['safe-pattern', 'open-redirect', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-open-redirect-logout-01',
    code: `package auth

import (
	"net/http"
	"net/url"
	"strings"
)

func isSafeRelativeRedirect(raw string) bool {
	if raw == "" || !strings.HasPrefix(raw, "/") {
		return false
	}
	if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\\\") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "" && u.Host == ""
}

func LogoutHandler(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	next := r.URL.Query().Get("next")
	if !isSafeRelativeRedirect(next) {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusFound)
}`,
    hints: [
      'Проверьте, пройдут ли обходы вроде https://evil.com, //evil.com или /\\evil.com.',
      'Функция отсекает // и /\\ в начале, а также требует пустые u.Scheme и u.Host после url.Parse.',
      'Любое несоответствие сбрасывается в "/".',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от Open Redirect.',
      exploitation:
        'Протокол-относительные URL (//evil.com), слэш-бэкслэш (/\\evil.com) и абсолютные URL отклоняются проверкой isSafeRelativeRedirect.',
      fixCode: `// Реализация надёжная; как доп. защиту от управляющих символов можно также запрещать \\r, \\n, \\t в raw.`,
      fixNotes:
        'Одной проверки strings.HasPrefix(next, "/") недостаточно из-за "//evil.com", но здесь //, /\\ и u.Host != "" корректно закрыты.',
      interviewChecklist: [
        'Подтвердить блокировку //evil.com и /\\evil.com',
        'Проверить u.Scheme == "" && u.Host == "" после url.Parse',
      ],
    },
  },
  {
    id: 'go-safe-mass-assignment-dto-16',
    title: 'Go (Gin + GORM): Регистрация новой учётной записи пользователя',
    language: 'go',
    category: 'mass-assignment',
    difficulty: 'junior',
    tags: ['safe-pattern', 'mass-assignment', 'gin', 'dto', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-mass-gin-gorm-01',
    code: `package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type RegisterInput struct {
	Email    string \`json:"email" binding:"required,email"\`
	FullName string \`json:"full_name" binding:"required,max=100"\`
}

func RegisterUser(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		var input RegisterInput
		if err := c.ShouldBindJSON(&input); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}

		user := User{
			Email:    input.Email,
			FullName: input.FullName,
			Role:     "buyer",
			IsBanned: false,
		}
		if err := db.Create(&user).Error; err != nil {
			c.JSON(http.StatusConflict, gin.H{"error": "cannot create user"})
			return
		}
		c.JSON(http.StatusCreated, gin.H{"id": user.ID, "email": user.Email})
	}
}`,
    hints: [
      'В какую структуру биндится JSON из запроса — в GORM-модель User или в отдельный DTO?',
      'RegisterInput содержит только Email и FullName.',
      'Поля Role и IsBanned задаются жёстко в коде сервера и не могут быть подменены через JSON.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от Mass Assignment (Over-posting).',
      exploitation:
        'Попытка передать `"role": "admin"` или `"id": 1` в теле JSON игнорируется, так как биндинг идёт в ограниченный DTO RegisterInput.',
      fixCode: `// Эталонная защита от Mass Assignment в Go: входной DTO -> явное конструирование модели БД.`,
      fixNotes:
        'Использование отдельного Input DTO вместо модели БД полностью исключает over-posting.',
      interviewChecklist: [
        'Подтвердить разделение входного DTO (RegisterInput) и модели БД (User)',
        'Проверить, что Role и IsBanned выставляются сервером',
      ],
    },
  },
  {
    id: 'go-safe-zip-limits-17',
    title: 'Go (archive/zip): Распаковка загруженного пакета документов',
    language: 'go',
    category: 'file-upload-media',
    difficulty: 'middle',
    tags: ['safe-pattern', 'archive-zip', 'zip-slip', 'zip-bomb', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'go-zip-iocopy-no-limit-14',
    code: `package archive

import (
	"archive/zip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxZipFiles      = 200
	maxTotalUnzipped = 32 << 20 // 32 MiB
)

func UnpackBundle(zipPath string, destDir string) error {
	reader, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer reader.Close()

	if len(reader.File) > maxZipFiles {
		return errors.New("too many archive entries")
	}

	cleanDest := filepath.Clean(destDir)
	var remaining int64 = maxTotalUnzipped

	for _, f := range reader.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlinks are forbidden")
		}
		target := filepath.Clean(filepath.Join(cleanDest, f.Name))
		if target == cleanDest || !strings.HasPrefix(target, cleanDest+string(os.PathSeparator)) {
			return errors.New("invalid entry path")
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
		if err != nil {
			rc.Close()
			return err
		}
		written, err := io.CopyN(out, rc, remaining+1)
		out.Close()
		rc.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		remaining -= written
		if remaining < 0 {
			return errors.New("archive uncompressed size exceeded")
		}
	}
	return nil
}`,
    hints: [
      'Проверьте одновременно три классических бага при распаковке архивов: Zip Slip, симлинки и Zip Bomb.',
      'Здесь проверяются f.Mode()&os.ModeSymlink, путь через cleanDest + os.PathSeparator и количество файлов.',
      'io.CopyN(..., remaining+1) считает реальный поток байт (не доверяя заголовку UncompressedSize64).',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от Zip Slip, symlink-атак и Zip Bomb.',
      exploitation:
        'Попытка выхода через ../ блокируется проверкой пути с os.PathSeparator, симлинки отклоняются, а распаковка более 32 МБ (или более 200 файлов) немедленно останавливается по фактически прочитанным байтам.',
      fixCode: `// Как доп. улучшение в production: распаковывать во временную директорию и удалять её при ошибке (rollback).`,
      fixNotes:
        'Отличный пример комплексной защиты архивов в Go: Zip Slip + symlink check + maxZipFiles + io.CopyN.',
      interviewChecklist: [
        'Проверить защиту от Zip Slip (HasPrefix + os.PathSeparator)',
        'Отметить блокировку os.ModeSymlink',
        'Подтвердить контроль реального потока через io.CopyN, а не метаданных заголовка',
      ],
    },
  },

  // --- PYTHON P0 SAFE COUNTERPARTS (13) ---
  {
    id: 'python-safe-cmdi-subprocess-18',
    title: 'Python (FastAPI): Конвертация загруженного PDF в текст',
    language: 'python',
    category: 'command-injection',
    difficulty: 'junior',
    tags: ['safe-pattern', 'subprocess', 'command-injection', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    code: `import re
import subprocess
from pathlib import Path
from fastapi import HTTPException

SAFE_DOC_RE = re.compile(r"^[a-f0-9-]{36}\\.pdf$")
WORK_DIR = Path("/var/app/docs").resolve()

def extract_pdf_text(doc_filename: str) -> str:
    if not SAFE_DOC_RE.match(doc_filename):
        raise HTTPException(status_code=400, detail="Invalid document name")

    src_path = (WORK_DIR / doc_filename).resolve()
    if src_path.parent != WORK_DIR or not src_path.is_file():
        raise HTTPException(status_code=404, detail="Document not found")

    proc = subprocess.run(
        ["pdftotext", "--", str(src_path), "-"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return proc.stdout`,
    hints: [
      'Проверьте три вещи: включён ли shell=True, валидируется ли doc_filename и возможен ли Path Traversal / Argument Injection.',
      'subprocess.run получает список аргументов (shell=False по умолчанию) и разделитель опций "--".',
      'doc_filename ограничен UUID.pdf и дополнительно проверяется src_path.parent == WORK_DIR.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от OS Command Injection, Argument Injection и Path Traversal.',
      exploitation:
        'Оболочка не запускается (shell=False), имя файла жёстко ограничено форматом UUID, а разделитель "--" исключает трактовку пути как флага.',
      fixCode: `// Код уже безопасен от командных инъекций.`,
      fixNotes:
        'Не путайте любой subprocess.run с уязвимостью: при shell=False, валидированном имени и "--" инъекция команд невозможна.',
      interviewChecklist: [
        'Подтвердить shell=False и передачу аргументов списком',
        'Отметить whitelist имени (UUID.pdf), проверку WORK_DIR и "--"',
      ],
    },
  },
  {
    id: 'python-safe-sqli-sqlite-19',
    title: 'Python (sqlite3): Поиск событий аудита по организации и дате',
    language: 'python',
    category: 'sqli',
    difficulty: 'junior',
    tags: ['safe-pattern', 'sqlite3', 'sqli', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    code: `import sqlite3

ALLOWED_SORTS = {"asc": "ASC", "desc": "DESC"}

def list_audit_events(db_path: str, org_id: str, severity: str, sort_dir: str = "desc") -> list:
    direction = ALLOWED_SORTS.get(sort_dir.lower())
    if direction is None:
        raise ValueError("Unsupported sort direction")

    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        sql = (
            "SELECT id, action, created_at FROM audit_events "
            "WHERE org_id = ? AND severity = ? "
            f"ORDER BY created_at {direction} LIMIT 100"
        )
        cursor.execute(sql, (org_id, severity))
        return cursor.fetchall()`,
    hints: [
      'Проверьте, как подставляется {direction} и как передаются org_id, severity.',
      'direction берётся исключительно из словаря ALLOWED_SORTS.',
      'Значения org_id и severity передаются параметрами ? кортежем в cursor.execute.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от SQL Injection.',
      exploitation:
        'Единственная строковая интерполяция {direction} ограничена константами "ASC" / "DESC" из белого списка, а все пользовательские фильтры переданы через ?-плейсхолдеры.',
      fixCode: `// Паттерн корректной параметризации + whitelist сортировки.`,
      fixNotes:
        'Наличие f-string в SQL ещё не означает SQLi — необходимо проверить источник подставляемой переменной (здесь это статический dict ALLOWED_SORTS).',
      interviewChecklist: [
        'Проследить источник direction (ALLOWED_SORTS)',
        'Подтвердить параметризацию org_id и severity через ?',
      ],
    },
  },
  {
    id: 'python-safe-clickhouse-20',
    title: 'Python (clickhouse_connect): Аналитика просмотров по аккаунту',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'middle',
    tags: ['safe-pattern', 'clickhouse', 'sqli', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'python-clickhouse-select-concat-sqli-13',
    code: `import clickhouse_connect

client = clickhouse_connect.get_client(host="ch.internal", port=8123)
ALLOWED_GROUP_BY = {"country": "country", "device": "device_type"}

def count_pageviews(account_id: str, group_by: str) -> list:
    col = ALLOWED_GROUP_BY.get(group_by)
    if col is None:
        raise ValueError("Invalid grouping column")

    query = (
        f"SELECT {col}, count() AS total "
        "FROM analytics.pageviews "
        "WHERE account_id = {account_id:String} "
        f"GROUP BY {col} "
        "ORDER BY total DESC LIMIT 50"
    )
    return client.query(query, parameters={"account_id": account_id}).result_rows`,
    hints: [
      'Проверьте оба подставляемых значения: col и account_id.',
      'col берётся из строгого маппинга ALLOWED_GROUP_BY, а account_id — типизированный параметр {account_id:String}.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от SQL Injection в ClickHouse.',
      exploitation:
        'Инъекция невозможна: колонка группировки ограничена словарём ALLOWED_GROUP_BY, а значение account_id передаётся через серверную параметризацию clickhouse_connect.',
      fixCode: `// Реализация безопасна; при многопользовательском доступе стоит дополнительно передавать settings={"readonly": 1}.`,
      fixNotes:
        'Отличайте сырую подстановку {group_column} от маппинга по словарю ALLOWED_GROUP_BY.',
      interviewChecklist: [
        'Подтвердить whitelist ALLOWED_GROUP_BY для колонки',
        'Проверить серверный плейсхолдер {account_id:String}',
      ],
    },
  },
  {
    id: 'python-safe-path-traversal-21',
    title: 'Python (FastAPI): Чтение шаблона отчёта с диска',
    language: 'python',
    category: 'path-traversal',
    difficulty: 'junior',
    tags: ['safe-pattern', 'pathlib', 'path-traversal', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    code: `from pathlib import Path
from fastapi import FastAPI, HTTPException

app = FastAPI()
TEMPLATES_ROOT = Path("/srv/app/templates").resolve()

@app.get("/api/v1/templates/{template_name}")
def read_template(template_name: str):
    if "/" in template_name or "\\\\" in template_name:
        raise HTTPException(status_code=400, detail="Invalid template name")

    candidate = (TEMPLATES_ROOT / template_name).resolve()
    if not candidate.is_relative_to(TEMPLATES_ROOT) or candidate == TEMPLATES_ROOT:
        raise HTTPException(status_code=403, detail="Access denied")
    if not candidate.is_file():
        raise HTTPException(status_code=404, detail="Not found")

    return {"content": candidate.read_text(encoding="utf-8")}`,
    hints: [
      'Проверьте порядок операций с Path(...).resolve() и is_relative_to().',
      'resolve() разворачивает и ../, и симлинки, а затем is_relative_to(TEMPLATES_ROOT) гарантирует нахождение внутри базовой папки.',
      'Примечание: в Python >= 3.9 метод is_relative_to учитывает границы компонентов пути (в отличие от str.startswith).',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от Path Traversal и sibling-dir обхода.',
      exploitation:
        'Попытки передать .., /etc/passwd или симлинк, указывающий наружу, будут отклонены проверкой candidate.is_relative_to(TEMPLATES_ROOT) после resolve().',
      fixCode: `// В Python pathlib is_relative_to() работает по компонентам пути, поэтому /srv/app/templates_secret не пройдёт.`,
      fixNotes:
        'Важное отличие: str.startswith("/srv/app/templates") уязвим для /srv/app/templates_secret, а Path.is_relative_to() — безопасен.',
      interviewChecklist: [
        'Подтвердить проверку после resolve() (а не до)',
        'Знать, что Path.is_relative_to() проверяет границы сегментов пути',
      ],
    },
  },
  {
    id: 'python-safe-ssrf-httpx-22',
    title: 'Python (httpx): Предпросмотр метаданных внешней ссылки',
    language: 'python',
    category: 'ssrf',
    difficulty: 'senior',
    tags: ['safe-pattern', 'ssrf', 'httpx', 'ipaddress', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    code: `import ipaddress
import socket
from urllib.parse import urlparse
import httpx

def fetch_public_preview(raw_url: str) -> bytes:
    parsed = urlparse(raw_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("HTTPS URL required")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URL are forbidden")

    port = parsed.port or 443
    infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("DNS resolution failed")

    resolved_ip = ipaddress.ip_address(infos[0][4][0])
    if not resolved_ip.is_global:
        raise ValueError("Non-public target IP blocked")

    ip_literal = f"[{resolved_ip}]" if resolved_ip.version == 6 else str(resolved_ip)
    target = parsed._replace(netloc=f"{ip_literal}:{port}").geturl()

    with httpx.Client(timeout=5.0, follow_redirects=False) as client:
        resp = client.get(target, headers={"Host": parsed.hostname})
        resp.raise_for_status()
        return resp.content[:65536]`,
    hints: [
      'Проверьте, может ли здесь сработать DNS Rebinding (TOCTOU) или открытый редирект.',
      'После getaddrinfo запрос отправляется напрямую на проверенный resolved_ip (target с ip_literal) с заголовком Host.',
      'is_global блокирует loopback, private, link-local (169.254.169.254) и multicast, а follow_redirects=False отключает редиректы.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от SSRF, DNS Rebinding и SSRF через HTTP-редиректы.',
      exploitation:
        'Так как клиент подключается напрямую к уже проверенному ip_literal (а не повторно резолвит домен внутри httpx), смена DNS-записи между проверкой и запросом невозможна (в production для HTTPS также учитывают SNI через transport/sni_hostname).',
      fixCode: `// Для HTTPS с проверкой сертификата по оригинальному hostname в httpx передают extensions={"sni_hostname": parsed.hostname}.`,
      fixNotes:
        'Привязка подключения к отрезолвленному IP (pinning) + is_global + follow_redirects=False закрывают классические обходы SSRF.',
      interviewChecklist: [
        'Подтвердить проверку схемы https и запрет userinfo',
        'Отметить resolved_ip.is_global и подключение по IP против DNS Rebinding',
        'Проверить follow_redirects=False',
      ],
    },
  },
  {
    id: 'python-safe-torch-load-23',
    title: 'Python (PyTorch / FastAPI): Валидация загруженного чекпоинта',
    language: 'python',
    category: 'ml-security',
    difficulty: 'junior',
    tags: ['safe-pattern', 'pytorch', 'weights-only', 'ml-security', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'python-ml-torch-load-upload-01',
    code: `import io
import torch
from fastapi import FastAPI, HTTPException, UploadFile

app = FastAPI()
MAX_CKPT_BYTES = 50 * 1024 * 1024

@app.post("/v1/models/validate")
async def validate_checkpoint(file: UploadFile):
    raw_bytes = await file.read(MAX_CKPT_BYTES + 1)
    if len(raw_bytes) > MAX_CKPT_BYTES:
        raise HTTPException(status_code=413, detail="Checkpoint too large")

    buffer = io.BytesIO(raw_bytes)
    state_dict = torch.load(buffer, map_location="cpu", weights_only=True)
    return {"keys": list(state_dict.keys())}`,
    hints: [
      'Посмотрите на параметры вызова torch.load(...) и чтение UploadFile.',
      'Указан параметр weights_only=True, отключающий произвольную pickle-десериализацию.',
      'Также размер загружаемого файла ограничен лимитом MAX_CKPT_BYTES.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от RCE через pickle-десериализацию в PyTorch.',
      exploitation:
        'Флаг weights_only=True ограничивает анпиклер строгим набором тензоров и примитивных типов PyTorch, отклоняя __reduce__ и вызовы сторонних модулей.',
      fixCode: `// Для новых проектов предпочтительно также принимать формат safetensors (safetensors.torch.load).`,
      fixNotes:
        'Увидев torch.load, всегда проверяйте наличие weights_only=True — его присутствие устраняет классический RCE.',
      interviewChecklist: [
        'Подтвердить наличие weights_only=True в torch.load',
        'Отметить ограничение размера загружаемых байт',
      ],
    },
  },
  {
    id: 'python-safe-hf-no-remote-code-24',
    title: 'Python (Hugging Face): Загрузка модели из реестра по конфигурации',
    language: 'python',
    category: 'ml-security',
    difficulty: 'junior',
    tags: ['safe-pattern', 'huggingface', 'transformers', 'ml-security', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'python-ml-hf-trust-remote-code-model-09',
    code: `import re
from transformers import AutoModelForCausalLM

ALLOWED_MODELS = {
    "meta-llama/Llama-3.1-8B-Instruct": "0e9e39f249a16976918f6564b8830bc894c89659",
}
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")

def load_generator(model_id: str):
    pinned_rev = ALLOWED_MODELS.get(model_id)
    if not pinned_rev or not COMMIT_RE.match(pinned_rev):
        raise ValueError("Model is not in approved allowlist")

    return AutoModelForCausalLM.from_pretrained(
        model_id,
        revision=pinned_rev,
        device_map="auto",
        trust_remote_code=False,
        use_safetensors=True,
    )`,
    hints: [
      'Проверьте значение флага trust_remote_code, выбор model_id и параметр revision.',
      'trust_remote_code=False запрещает выполнение Python-скриптов из репозитория, а use_safetensors=True запрещает pickle-веса (.bin).',
      'Дополнительно model_id сверяется с allowlist, а revision зафиксирован 40-символьным commit SHA.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от RCE через Hugging Face trust_remote_code, pickle-весов и подмены ветки main.',
      exploitation:
        'Сторонние .py файлы не исполняются (trust_remote_code=False), загрузка разрешена только из safetensors (use_safetensors=True), а версия модели жёстко зафиксирована по commit SHA.',
      fixCode: `// Образцовая конфигурация безопасной загрузки моделей в transformers.`,
      fixNotes:
        'На интервью стоит проверить все три параметра: trust_remote_code=False, use_safetensors=True и pinning revision по commit SHA.',
      interviewChecklist: [
        'Подтвердить trust_remote_code=False',
        'Отметить use_safetensors=True и pinning по 40-символьному commit SHA',
      ],
    },
  },
  {
    id: 'python-safe-upload-magic-pillow-25',
    title: 'Python (FastAPI): Загрузка и сохранение аватара пользователя',
    language: 'python',
    category: 'file-upload-media',
    difficulty: 'middle',
    tags: ['safe-pattern', 'file-upload', 'pillow', 'magic-bytes', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'python-upload-content-type-only-01',
    code: `import io
import uuid
from pathlib import Path
from fastapi import FastAPI, HTTPException, UploadFile
from PIL import Image, UnidentifiedImageError

app = FastAPI()
UPLOAD_DIR = Path("/var/www/avatars")
MAX_IMAGE_BYTES = 5 * 1024 * 1024
ALLOWED_FORMATS = {"JPEG": ".jpg", "PNG": ".png", "WEBP": ".webp"}

@app.post("/api/v1/avatars")
async def upload_avatar(file: UploadFile):
    raw = await file.read(MAX_IMAGE_BYTES + 1)
    if len(raw) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="File too large")

    try:
        with Image.open(io.BytesIO(raw)) as img:
            fmt = img.format
            if fmt not in ALLOWED_FORMATS:
                raise HTTPException(status_code=400, detail="Unsupported image format")
            img.load()
            clean_img = img.convert("RGB")
    except (UnidentifiedImageError, OSError):
        raise HTTPException(status_code=400, detail="Corrupted or invalid image")

    out_path = UPLOAD_DIR / f"{uuid.uuid4()}{ALLOWED_FORMATS[fmt]}"
    clean_img.save(out_path, format=fmt)
    return {"avatar_id": out_path.name}`,
    hints: [
      'Доверяет ли этот код заголовку file.content_type или оригинальному file.filename?',
      'Нет: формат определяется декодером Pillow (img.format), файл перекодируется через clean_img.save(), а имя генерируется через uuid4().',
      'Также ограничен максимальный размер чтения (5 МБ).',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от обхода Content-Type, загрузки SVG/HTML полиглотов и Path Traversal.',
      exploitation:
        'Подмена Content-Type или расширения не сработает, так как Pillow декодирует пиксели и пересохраняет чистое изображение в новый файл под случайным UUID-именем.',
      fixCode: `// Для защиты от decompression bomb в Pillow дополнительно проверяют Image.MAX_IMAGE_PIXELS.`,
      fixNotes:
        'Декодирование и перекодирование изображения в сочетании с UUID-именем — надёжный стандарт для загрузки пользовательских картинок.',
      interviewChecklist: [
        'Подтвердить проверку реального формата через Pillow (а не Content-Type)',
        'Отметить перекодирование (сброс полиглотов/EXIF) и UUID-имя файла',
      ],
    },
  },
  {
    id: 'python-safe-ssti-jinja2-26',
    title: 'Python (Jinja2): Генерация персонализированного приветствия',
    language: 'python',
    category: 'ssti',
    difficulty: 'junior',
    tags: ['safe-pattern', 'jinja2', 'ssti', 'xss', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'python-ssti-jinja2-from-string-10',
    code: `from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from jinja2.sandbox import SandboxedEnvironment

app = FastAPI()
env = SandboxedEnvironment(autoescape=True)
WELCOME_TEMPLATE = env.from_string("<h1>Hello, {{ username }}!</h1><p>Plan: {{ plan }}</p>")

@app.get("/welcome", response_class=HTMLResponse)
def render_welcome(username: str, plan: str = "free"):
    html = WELCOME_TEMPLATE.render(username=username, plan=plan)
    return HTMLResponse(content=html)`,
    hints: [
      'Попадает ли username внутрь env.from_string(...) или только в метод render(...)?',
      'Шаблон скомпилирован один раз из константной строки, а пользовательские данные переданы как переменные контекста.',
      'Включён autoescape=True (защита от XSS) и SandboxedEnvironment.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от SSTI и XSS.',
      exploitation:
        'Строка `{{7*7}}` или `<script>alert(1)</script>` в параметре username не вычисляется как шаблон Jinja2 и HTML-экранируется при рендеринге.',
      fixCode: `// Реализация корректна: статический шаблон + передача данных в render() + autoescape=True.`,
      fixNotes:
        'Увидев env.from_string в Jinja2, всегда проверяйте, передаётся ли туда константа или пользовательская строка.',
      interviewChecklist: [
        'Подтвердить, что from_string принимает константный шаблон',
        'Проверить передачу username через аргументы render() и autoescape=True',
      ],
    },
  },
  {
    id: 'python-safe-xxe-defusedxml-27',
    title: 'Python (defusedxml): Разбор входящего XML-каталога товаров',
    language: 'python',
    category: 'xxe',
    difficulty: 'junior',
    tags: ['safe-pattern', 'xxe', 'defusedxml', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'python-xxe-lxml-resolve-12',
    code: `from defusedxml import ElementTree as SafeET
from fastapi import FastAPI, HTTPException, Request

app = FastAPI()

@app.post("/api/v1/catalog/import-xml")
async def import_catalog(request: Request):
    body = await request.body()
    if len(body) > 2 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="XML payload too large")
    try:
        root = SafeET.fromstring(body)
    except SafeET.ParseError:
        raise HTTPException(status_code=400, detail="Invalid or unsafe XML")

    offers = root.findall(".//offer")
    return {"offers_count": len(offers)}`,
    hints: [
      'Какая библиотека парсит XML в этом коде?',
      'defusedxml.ElementTree по умолчанию запрещает DTD, внешние сущности (XXE) и расширение миллиарда смехов (Billion Laughs).',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от XXE и XML Bomb (Billion Laughs).',
      exploitation:
        'Попытка передать <!DOCTYPE> или <!ENTITY> вызывает отклонение документа библиотекой defusedxml.',
      fixCode: `// defusedxml — рекомендуемый стандарт для парсинга недоверенного XML в Python.`,
      fixNotes:
        'В отличие от lxml с resolve_entities=True, defusedxml блокирует внешние сущности и DTD на уровне парсера.',
      interviewChecklist: [
        'Подтвердить использование defusedxml вместо lxml / стандартного xml.etree',
        'Отметить ограничение размера XML-тела',
      ],
    },
  },
  {
    id: 'python-safe-deser-json-28',
    title: 'Python (FastAPI): Восстановление пагинации из cookie-курсора',
    language: 'python',
    category: 'deserialization',
    difficulty: 'junior',
    tags: ['safe-pattern', 'deserialization', 'pydantic', 'json', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'python-deser-fastapi-cursor-11',
    code: `import base64
import binascii
from fastapi import Cookie, FastAPI, HTTPException
from pydantic import BaseModel, ValidationError

app = FastAPI()

class CursorState(BaseModel):
    offset: int
    limit: int

@app.get("/api/v1/feed")
def get_feed(cursor: str | None = Cookie(default=None)):
    if not cursor:
        return {"offset": 0, "limit": 20}
    try:
        raw_json = base64.urlsafe_b64decode(cursor.encode("ascii"))
        state = CursorState.model_validate_json(raw_json)
    except (binascii.Error, UnicodeDecodeError, ValidationError):
        raise HTTPException(status_code=400, detail="Invalid cursor")

    safe_offset = max(0, state.offset)
    safe_limit = min(max(1, state.limit), 100)
    return {"offset": safe_offset, "limit": safe_limit}`,
    hints: [
      'Используется ли здесь pickle или yaml.load для декодирования base64-курсора?',
      'Применяется безопасный парсер JSON через Pydantic (model_validate_json) + проверка границ offset/limit.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от небезопасной десериализации (RCE).',
      exploitation:
        'Base64 декодируется в JSON и валидируется строгой схемой Pydantic CursorState; выполнение произвольного кода невозможно.',
      fixCode: `// При необходимости защитить курсор от модификации пользователем (если в нём есть права/фильтры) его дополнительно подписывают HMAC.`,
      fixNotes:
        'Замена pickle.loads на JSON + Pydantic — корректное решение проблемы небезопасной десериализации.',
      interviewChecklist: [
        'Подтвердить использование JSON + Pydantic вместо pickle/yaml',
        'Отметить валидацию границ offset и limit',
      ],
    },
  },
  {
    id: 'python-safe-prompt-sql-29',
    title: 'Python (OpenAI SDK): Генерация аналитического SQL-запроса по вопросу пользователя',
    language: 'python',
    category: 'prompt-injection',
    difficulty: 'senior',
    tags: ['safe-pattern', 'prompt-injection', 'text-to-sql', 'sqlglot', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    pairedWith: 'python-prompt-injection-sql-agent-01',
    code: `import sqlite3
import sqlglot
from sqlglot import exp
from openai import OpenAI

client = OpenAI()
ALLOWED_TABLES = {"daily_sales", "product_categories"}

def validate_readonly_sql(sql: str) -> str:
    parsed = sqlglot.parse(sql, read="sqlite")
    if len(parsed) != 1 or not isinstance(parsed[0], exp.Select):
        raise ValueError("Only a single SELECT statement is allowed")
    for table in parsed[0].find_all(exp.Table):
        if table.name.lower() not in ALLOWED_TABLES:
            raise ValueError(f"Forbidden table: {table.name}")
    return parsed[0].sql(dialect="sqlite")

def answer_analytics_question(user_question: str) -> list:
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": "Output ONLY a single SQLite SELECT over daily_sales or product_categories."},
            {"role": "user", "content": user_question},
        ],
    )
    safe_sql = validate_readonly_sql(response.choices[0].message.content.strip())
    conn = sqlite3.connect("file:analytics.db?mode=ro", uri=True)
    try:
        return conn.execute(safe_sql).fetchall()
    finally:
        conn.close()`,
    hints: [
      'Проверьте, как разделены роли сообщений в OpenAI и что происходит со сгенерированным SQL перед выполнением.',
      'user_question вынесен в role="user", а сгенерированный SQL проверяется AST-парсером sqlglot (только 1 SELECT и только разрешённые таблицы).',
      'Дополнительно соединение SQLite открыто в режиме read-only (?mode=ro).',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от выполнения произвольного SQL через Prompt Injection.',
      exploitation:
        'Даже если Prompt Injection заставит LLM вернуть DROP TABLE или SELECT * FROM users, validate_readonly_sql отклонит любой запрос кроме одного SELECT по ALLOWED_TABLES, а режим ?mode=ro запрещает запись на уровне SQLite.',
      fixCode: `// Для полной защиты в AST-валидаторе также стоит запрещать подзапросы/присоединение системных таблиц (sqlite_master) и функции вроде load_extension.`,
      fixNotes:
        'Образцовая многослойная защита Text-to-SQL агента: разделение system/user + AST-валидация SQL (allowlist таблиц) + read-only БД.',
      interviewChecklist: [
        'Отметить разделение system и user сообщений',
        'Подтвердить детерминированную AST-проверку SQL через sqlglot (1 SELECT + whitelist таблиц)',
        'Отметить read-only подключение (?mode=ro)',
      ],
    },
  },
  {
    id: 'python-safe-idor-fastapi-30',
    title: 'Python (FastAPI): Просмотр деталей заказа пользователя',
    language: 'python',
    category: 'idor',
    difficulty: 'junior',
    tags: ['safe-pattern', 'idor', 'fastapi', 'p0'],
    isVulnerable: false,
    vulnerableLines: [],
    code: `from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()

@app.get("/api/v1/orders/{order_id}")
def get_order(
    order_id: int,
    current_user=Depends(get_current_user),
    repo: OrderRepo = Depends(get_order_repo),
):
    order = repo.get_by_id_for_owner(order_id=order_id, owner_id=current_user.id)
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")
    return {"id": order.id, "total": order.total, "status": order.status}`,
    hints: [
      'Откуда берётся идентификатор владельца owner_id в запросе к репозиторию?',
      'current_user внедряется через Depends(get_current_user), а выборка фильтруется по (order_id, current_user.id).',
      'При несовпадении владельца возвращается 404 без утечки информации.',
    ],
    explanation: {
      rootCause:
        'Этот код БЕЗОПАСЕН от IDOR / BOLA.',
      exploitation:
        'Запрос к репозиторию передаёт оба идентификатора — order_id и аутентифицированный current_user.id, исключая доступ к чужим заказам.',
      fixCode: `// Код следует принципу owner-scoped queries.`,
      fixNotes:
        'Умейте быстро верифицировать scoping по current_user.id в FastAPI-зависимостях.',
      interviewChecklist: [
        'Подтвердить получение current_user через серверный Depends(get_current_user)',
        'Проверить фильтрацию по owner_id=current_user.id в репозитории',
      ],
    },
  },
]

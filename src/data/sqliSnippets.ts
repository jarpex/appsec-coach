import type { Snippet } from '../types/domain'

export const SQLI_SNIPPETS: Snippet[] = [
  {
    id: 'go-sqli-gorm-order-01',
    title: 'Go (GORM): Подстановка имени колонки и направления в Order()',
    language: 'go',
    category: 'sqli',
    difficulty: 'junior',
    tags: ['p0-track', 'gorm', 'order-by'],
    isVulnerable: true,
    vulnerableLines: [26],
    code: `package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Advert struct {
	ID         uint   \`json:"id"\`
	CategoryID uint   \`json:"category_id"\`
	Title      string \`json:"title"\`
	Price      int64  \`json:"price"\`
	Status     string \`json:"status"\`
}

func ListAdverts(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		categoryID := c.Query("category_id")
		sortBy := c.DefaultQuery("sort", "price")
		sortDir := c.DefaultQuery("dir", "asc")

		var adverts []Advert
		err := db.Where("category_id = ? AND status = ?", categoryID, "active").
			Order(sortBy + " " + sortDir).
			Limit(30).
			Find(&adverts).Error
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "query failed"})
			return
		}

		c.JSON(http.StatusOK, adverts)
	}
}`,
    hints: [
      'В Where используются плейсхолдеры ?, но посмотрите на остальные методы цепочки GORM.',
      'Метод Order() принимает строку сортировки — экранирует ли её GORM?',
      'Order(sortBy + " " + sortDir) передаёт пользовательские параметры в SQL без валидации.',
    ],
    explanation: {
      rootCause:
        'Метод Order() в GORM принимает сырое SQL-выражение без экранирования и параметризации, а параметры sortBy и sortDir склеиваются в него напрямую.',
      exploitation:
        'Передача в sort или dir подзапроса (например, CASE WHEN (SELECT ...) THEN price ELSE id END) позволяет провести boolean/time-based blind SQLi в блоке ORDER BY.',
      fixCode: `allowedCols := map[string]string{
	"price": "price",
	"id":    "id",
	"title": "title",
}
col, ok := allowedCols[sortBy]
if !ok {
	col = "price"
}
dir := "asc"
if sortDir == "desc" {
	dir = "desc"
}
db.Where("category_id = ? AND status = ?", categoryID, "active").
	Order(col + " " + dir)`,
      fixNotes:
        'Валидируйте имя колонки и направление сортировки по строгому белому списку (map) разрешённых значений.',
      interviewChecklist: [
        'Пояснить, почему prepared statements не работают для имён колонок и ORDER BY',
        'Указать на сырое выражение в GORM Order()',
        'Предложить whitelist-словарь для колонки и направления (asc/desc)',
      ],
    },
  },
  {
    id: 'go-sqli-gorm-select-02',
    title: 'Go (GORM): Передача списка запрашиваемых колонок в Select()',
    language: 'go',
    category: 'sqli',
    difficulty: 'middle',
    tags: ['p0-track', 'gorm', 'select'],
    isVulnerable: true,
    vulnerableLines: [24],
    code: `package repository

import (
	"context"

	"gorm.io/gorm"
)

type UserProfile struct {
	ID       uint   \`json:"id"\`
	Username string \`json:"username"\`
	City     string \`json:"city"\`
	Rating   int    \`json:"rating"\`
}

type ProfileRepo struct {
	db *gorm.DB
}

func (r *ProfileRepo) GetPublicProfile(ctx context.Context, userID uint, fields string) (map[string]any, error) {
	result := make(map[string]any)
	query := r.db.WithContext(ctx).Model(&UserProfile{}).Where("id = ?", userID)

	if fields != "" {
		query = query.Select(fields)
	}

	if err := query.Take(&result).Error; err != nil {
		return nil, err
	}
	return result, nil
}`,
    hints: [
      'Где в этот запрос попадает строковый параметр fields?',
      'GORM Select(fields) не разбивает и не экранирует строку как имена колонок.',
      'Передача fields в Select() позволяет внедрить подзапросы и системные функции в список SELECT.',
    ],
    explanation: {
      rootCause:
        'Метод Select() в GORM интерпретирует строковый аргумент как фрагмент SQL-выражения, а не как экранированный список идентификаторов столбцов.',
      exploitation:
        'Передача fields = "username, (SELECT password_hash FROM users WHERE id=1) AS city" или вызов системных функций СУБД извлекает произвольные данные в результирующую map.',
      fixCode: `allowed := map[string]string{
	"id":       "id",
	"username": "username",
	"city":     "city",
	"rating":   "rating",
}
var cols []string
for _, f := range strings.Split(fields, ",") {
	if col, ok := allowed[strings.TrimSpace(f)]; ok {
		cols = append(cols, col)
	}
}
if len(cols) > 0 {
	query = query.Select(cols)
}`,
      fixNotes:
        'Разбивайте запрашиваемые поля и фильтруйте каждое по белому списку допустимых колонок модели.',
      interviewChecklist: [
        'Показать, что GORM Select(string) принимает произвольный SQL',
        'Описать извлечение чужих данных/полей через подзапрос в SELECT',
        'Применить whitelist-фильтрацию для каждого поля',
      ],
    },
  },
  {
    id: 'go-sqli-database-sql-in-03',
    title: 'Go (database/sql): Склейка оператора IN через fmt.Sprintf',
    language: 'go',
    category: 'sqli',
    difficulty: 'junior',
    tags: ['p0-track', 'database/sql', 'in-clause'],
    isVulnerable: true,
    vulnerableLines: [20, 21],
    code: `package storage

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

type Seller struct {
	ID   int64
	Name string
}

func FindSellersByPromoCodes(ctx context.Context, db *sql.DB, codes []string) ([]Seller, error) {
	if len(codes) == 0 {
		return nil, nil
	}

	joined := strings.Join(codes, "','")
	query := fmt.Sprintf("SELECT id, name FROM sellers WHERE promo_code IN ('%s')", joined)

	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sellers []Seller
	for rows.Next() {
		var s Seller
		if err := rows.Scan(&s.ID, &s.Name); err != nil {
			return nil, err
		}
		sellers = append(sellers, s)
	}
	return sellers, rows.Err()
}`,
    hints: [
      'Почему разработчик использовал strings.Join и fmt.Sprintf для оператора IN?',
      'Стандартный database/sql не разворачивает слайсы в IN ($1) автоматически.',
      'Любой элемент слайса codes с одинарной кавычкой выходит за пределы литерала в IN (...).',
    ],
    explanation: {
      rootCause:
        'Склейка элементов слайса codes через strings.Join и fmt.Sprintf вместо генерации плейсхолдеров ($1, $2, ...) позволяет выйти из строкового литерала внутри IN (...).',
      exploitation:
        'Передача в массиве codes элемента "\') OR 1=1--" или UNION-инъекции изменяет логику запроса.',
      fixCode: `// Вариант 1 (PostgreSQL + pq/pgx): ANY($1)
rows, err := db.QueryContext(ctx,
	"SELECT id, name FROM sellers WHERE promo_code = ANY($1)",
	pq.Array(codes),
)

// Вариант 2 (универсальный): генерация $1, $2, ... и []any`,
      fixNotes:
        'Генерируйте отдельный плейсхолдер на каждый элемент слайса (или используйте ANY($1) с pq.Array / pgx в PostgreSQL).',
      interviewChecklist: [
        'Показать выход из строкового литерала в IN (\'%s\')',
        'Предложить WHERE promo_code = ANY($1) для Postgres или динамические плейсхолдеры $1, $2, ...',
      ],
    },
  },
  {
    id: 'go-sqli-gorm-jsonb-04',
    title: 'Go (GORM + PostgreSQL): Интерполяция ключа JSONB-поля в условии фильтрации',
    language: 'go',
    category: 'sqli',
    difficulty: 'middle',
    tags: ['p0-track', 'gorm', 'jsonb', 'postgresql'],
    isVulnerable: true,
    vulnerableLines: [18, 22],
    code: `package catalog

import (
	"context"
	"fmt"

	"gorm.io/gorm"
)

type Item struct {
	ID         uint   \`json:"id"\`
	Title      string \`json:"title"\`
	Attributes string \`json:"attributes"\`
}

func SearchByAttribute(ctx context.Context, db *gorm.DB, attrKey string, attrVal string) ([]Item, error) {
	var items []Item
	condition := fmt.Sprintf("attributes->>'%s' = ?", attrKey)

	err := db.WithContext(ctx).
		Where("is_active = ?", true).
		Where(condition, attrVal).
		Find(&items).Error

	return items, err
}`,
    hints: [
      'Значение attrVal передаётся через плейсхолдер ?, но как формируется сам condition?',
      'Имя ключа JSONB-объекта attrKey подставляется в SQL-строку через fmt.Sprintf.',
      'Закрытие одинарной кавычки в attrKey модифицирует условие WHERE.',
    ],
    explanation: {
      rootCause:
        'Хотя attrVal передаётся через плейсхолдер ?, ключ JSONB (attrKey) интерполируется в SQL-строку через fmt.Sprintf("attributes->>\'%s\' = ?", attrKey).',
      exploitation:
        'Передача attrKey = "color\' = \'red\' OR 1=1 -- " позволяет изменить логику условия WHERE.',
      fixCode: `// Использование параметризованного оператора jsonb_extract_path_text:
err := db.WithContext(ctx).
	Where("is_active = ?", true).
	Where("jsonb_extract_path_text(attributes, ?) = ?", attrKey, attrVal).
	Find(&items).Error`,
      fixNotes:
        'Используйте функцию jsonb_extract_path_text(attributes, ?) с параметризацией ключа (или оператор @> с json.Marshal) и проверяйте attrKey по белому списку/регулярке.',
      interviewChecklist: [
        'Заметить fmt.Sprintf в первом аргументе Where(condition, attrVal)',
        'Показать инъекцию через одинарную кавычку в attrKey',
        'Предложить jsonb_extract_path_text(attributes, ?) или whitelist ключей',
      ],
    },
  },
  {
    id: 'php-sqli-laravel-orderby-05',
    title: 'PHP (Laravel Eloquent): Передача пользовательского параметра в orderBy()',
    language: 'php',
    category: 'sqli',
    difficulty: 'middle',
    tags: ['php', 'laravel', 'eloquent', 'order-by'],
    isVulnerable: true,
    vulnerableLines: [22],
    code: `<?php

namespace App\\Http\\Controllers\\Api;

use App\\Http\\Controllers\\Controller;
use App\\Models\\Advert;
use Illuminate\\Http\\JsonResponse;
use Illuminate\\Http\\Request;

class CatalogController extends Controller
{
    public function index(Request $request): JsonResponse
    {
        $sortBy = (string) $request->query('sort', 'created_at');
        $direction = strtolower((string) $request->query('dir', 'desc'));

        if (!in_array($direction, ['asc', 'desc'], true)) {
            $direction = 'desc';
        }

        $adverts = Advert::where('status', 'published')
            ->orderBy($sortBy, $direction)
            ->paginate(20);

        return response()->json($adverts);
    }
}`,
    hints: [
      'Направление сортировки $direction проверено строго. А первый аргумент orderBy()?',
      'В Laravel Eloquent метод orderBy() поддерживает синтаксис JSON-путей через ->.',
      'Невалидированный $sortBy открывает возможность SQLi через JSON-селекторы.',
    ],
    explanation: {
      rootCause:
        'Проверка $direction создаёт видимость защиты, но первый аргумент orderBy($sortBy, $direction) в Laravel поддерживает синтаксис JSON-путей (->) и не экранирует произвольные выражения.',
      exploitation:
        'Передача в sort конструкции с -> (например, meta->\'$."a")\'...) позволяет внедрить произвольный SQL-код в секцию ORDER BY.',
      fixCode: `$allowedSorts = ['created_at', 'price', 'views_count'];
if (!in_array($sortBy, $allowedSorts, true)) {
    $sortBy = 'created_at';
}`,
      fixNotes:
        'Имя колонки для сортировки должно строго сопоставляться с белым списком допустимых полей модели.',
      interviewChecklist: [
        'Отметить, что валидация $direction не защищает первый аргумент orderBy',
        'Указать на специфику Laravel orderBy() с JSON-оператором ->',
        'Добавить whitelist допустимых полей сортировки',
      ],
    },
  },
  {
    id: 'php-sqli-laravel-whereraw-06',
    title: 'PHP (Laravel Query Builder): Интерполяция переменной внутри whereRaw()',
    language: 'php',
    category: 'sqli',
    difficulty: 'junior',
    tags: ['php', 'laravel', 'whereraw'],
    isVulnerable: true,
    vulnerableLines: [19],
    code: `<?php

namespace App\\Http\\Controllers\\Api;

use App\\Http\\Controllers\\Controller;
use Illuminate\\Http\\JsonResponse;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;

class TransactionController extends Controller
{
    public function list(Request $request): JsonResponse
    {
        $userId = $request->user()->id;
        $minAmount = $request->query('min_amount', '0');

        $rows = DB::table('transactions')
            ->where('user_id', $userId)
            ->whereRaw("amount_cents >= {$minAmount}")
            ->orderByDesc('id')
            ->limit(50)
            ->get();

        return response()->json($rows);
    }
}`,
    hints: [
      'Привязка user_id через where() безопасна. А что с min_amount?',
      'Переменная $minAmount интерполируется прямо в строку внутри whereRaw().',
      'Без параметризации или приведения к int можно обойти фильтр user_id и выполнить SQLi.',
    ],
    explanation: {
      rootCause:
        'Интерполяция пользовательского параметра {$minAmount} прямо в строку SQL внутри whereRaw() передаёт ввод напрямую в парсер SQL.',
      exploitation:
        'Передача min_amount = "0 OR 1=1 -- " или UNION-payload обходит фильтр where("user_id", $userId) и раскрывает транзакции других пользователей.',
      fixCode: `->whereRaw('amount_cents >= ?', [(int) $minAmount])
// или без raw: ->where('amount_cents', '>=', (int) $minAmount)`,
      fixNotes:
        'Используйте обычный ->where("amount_cents", ">=", (int) $minAmount) или позиционный плейсхолдер ? с массивом биндингов в whereRaw.',
      interviewChecklist: [
        'Найти интерполяцию {$minAmount} внутри whereRaw',
        'Заменить на параметризованный whereRaw(\'... >= ?\', [...]) или обычный where()',
      ],
    },
  },
  {
    id: 'php-sqli-pdo-update-keys-07',
    title: 'PHP (PDO): Подстановка ключей JSON-тела в имена колонок при UPDATE',
    language: 'php',
    category: 'sqli',
    difficulty: 'middle',
    tags: ['php', 'pdo', 'update'],
    isVulnerable: true,
    vulnerableLines: [17, 21],
    code: `<?php

declare(strict_types=1);

function updateSellerSettings(PDO $pdo, int $sellerId, string $rawJson): void
{
    $data = json_decode($rawJson, true);
    if (!is_array($data) || empty($data)) {
        throw new InvalidArgumentException('Invalid payload');
    }

    $setParts = [];
    $params = [':seller_id' => $sellerId];

    foreach ($data as $column => $value) {
        $paramName = ':val_' . count($setParts);
        $setParts[] = "$column = $paramName";
        $params[$paramName] = $value;
    }

    $sql = 'UPDATE seller_settings SET ' . implode(', ', $setParts) . ' WHERE seller_id = :seller_id';
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
}`,
    hints: [
      'Значения полей защищены именованными плейсхолдерами :val_0, :val_1... А что подставляется слева от =?',
      'Ключи JSON-объекта ($column) подставляются в текст SQL-запроса как имена колонок без проверки.',
      'Здесь сразу две проблемы: SQLi через имя ключа и Mass Assignment на любые колонки таблицы.',
    ],
    explanation: {
      rootCause:
        'PDO-плейсхолдеры защищают только значения ($value), тогда как ключи пользовательского JSON ($column) подставляются в секцию SET без экранирования и белого списка.',
      exploitation:
        'Передача в JSON ключа вида "notify_email = \'x\', is_verified = 1 WHERE seller_id = 1 -- " позволяет изменить произвольные поля или выполнить SQL-инъекцию.',
      fixCode: `$allowedColumns = ['notify_email', 'timezone', 'payout_schedule'];
foreach ($data as $column => $value) {
    if (!in_array($column, $allowedColumns, true)) {
        continue; // или throw InvalidArgumentException
    }
    $paramName = ':val_' . count($setParts);
    $setParts[] = "$column = $paramName";
    $params[$paramName] = $value;
}`,
      fixNotes:
        'Ограничьте допустимые ключи строгим белым списком (in_array(..., true)) — это одновременно устранит SQLi и Mass Assignment.',
      interviewChecklist: [
        'Показать, что плейсхолдеры защищают значения, но не ключи JSON ($column)',
        'Отметить сопутствующий риск Mass Assignment',
        'Фильтровать ключи по строгому whitelist',
      ],
    },
  },
  {
    id: 'php-sqli-pdo-orderby-08',
    title: 'PHP (PDO): Динамическая сортировка с проверкой только направления ASC/DESC',
    language: 'php',
    category: 'sqli',
    difficulty: 'junior',
    tags: ['php', 'pdo', 'order-by'],
    isVulnerable: true,
    vulnerableLines: [9, 12],
    code: `<?php

declare(strict_types=1);

function fetchAccountInvoices(PDO $pdo, int $accountId, string $orderColumn, string $orderDir): array
{
    $safeDir = strtoupper($orderDir) === 'ASC' ? 'ASC' : 'DESC';

    $sql = "SELECT id, total_amount, created_at 
            FROM invoices 
            WHERE account_id = :account_id 
            ORDER BY $orderColumn $safeDir 
            LIMIT 50";

    $stmt = $pdo->prepare($sql);
    $stmt->execute([':account_id' => $accountId]);

    return $stmt->fetchAll(PDO::FETCH_ASSOC);
}`,
    hints: [
      'Переменная $safeDir приведена к ASC/DESC, а :account_id параметризован.',
      'Обратите внимание на $orderColumn в строке ORDER BY.',
      'PDO не параметризует идентификаторы колонок — $orderColumn попадает в SQL как есть.',
    ],
    explanation: {
      rootCause:
        'Направление сортировки приведено к константам ASC/DESC, но имя столбца $orderColumn подставляется в SQL-строку без проверки.',
      exploitation:
        'Передача произвольного SQL-выражения в $orderColumn (например, (SELECT CASE WHEN ... THEN id ELSE total_amount END)) даёт blind SQLi.',
      fixCode: `$columnMap = [
    'id' => 'id',
    'total_amount' => 'total_amount',
    'created_at' => 'created_at',
];
$safeColumn = $columnMap[$orderColumn] ?? 'created_at';`,
      fixNotes:
        'Выбирайте имя колонки из ассоциативного массива-маппинга с заранее заданными SQL-идентификаторами.',
      interviewChecklist: [
        'Найти неэкранированный $orderColumn в ORDER BY',
        'Заменить на маппинг по белому списку с fallback-значением',
      ],
    },
  },
  {
    id: 'java-sqli-jpa-unsafesort-09',
    title: 'Java (Spring Data JPA): Использование JpaSort.unsafe() для динамической сортировки',
    language: 'java',
    category: 'sqli',
    difficulty: 'middle',
    tags: ['java', 'spring-data-jpa', 'jpasort'],
    isVulnerable: true,
    vulnerableLines: [30],
    code: `package com.marketplace.listings;

import java.util.List;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.JpaSort;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

interface ListingRepository extends JpaRepository<Listing, Long> {
    List<Listing> findByCategoryId(Long categoryId, Sort sort);
}

@RestController
public class ListingSearchController {

    private final ListingRepository listingRepository;

    public ListingSearchController(ListingRepository listingRepository) {
        this.listingRepository = listingRepository;
    }

    @GetMapping("/api/v1/listings")
    public List<Listing> getByCategory(
            @RequestParam Long categoryId,
            @RequestParam(defaultValue = "createdAt") String sortBy,
            @RequestParam(defaultValue = "DESC") Sort.Direction direction
    ) {
        Sort sort = JpaSort.unsafe(direction, sortBy);
        return listingRepository.findByCategoryId(categoryId, sort);
    }
}`,
    hints: [
      'Обычный Sort.by() в Spring Data JPA валидирует имена свойств. А чем отличается JpaSort.unsafe()?',
      'JpaSort.unsafe намеренно отключает проверку символов для поддержки выражений/функций.',
      'Передача пользовательского sortBy в JpaSort.unsafe открывает JPQL/SQL-инъекцию в ORDER BY.',
    ],
    explanation: {
      rootCause:
        'Метод JpaSort.unsafe(direction, sortBy) отключает встроенную проверку символов в именах свойств Spring Data JPA и передаёт sortBy напрямую в JPQL ORDER BY.',
      exploitation:
        'Передача в sortBy выражений/функций СУБД открывает JPQL/SQL-инъекцию в секции сортировки.',
      fixCode: `private static final Set<String> ALLOWED_SORTS = Set.of("createdAt", "price", "title");

String safeSort = ALLOWED_SORTS.contains(sortBy) ? sortBy : "createdAt";
Sort sort = Sort.by(direction, safeSort);`,
      fixNotes:
        'Замените JpaSort.unsafe на обычный Sort.by после проверки имени поля по белому списку допустимых свойств сущности.',
      interviewChecklist: [
        'Понимать разницу между Sort.by (проверяет имена свойств) и JpaSort.unsafe',
        'Указать на JPQL/SQLi через параметр sortBy',
        'Использовать Sort.by + whitelist допустимых полей',
      ],
    },
  },
  {
    id: 'java-sqli-hibernate-jpql-10',
    title: 'Java (Hibernate / EntityManager): Конкатенация фильтра в JPQL-запросе',
    language: 'java',
    category: 'sqli',
    difficulty: 'junior',
    tags: ['java', 'hibernate', 'jpql'],
    isVulnerable: true,
    vulnerableLines: [16, 17],
    code: `package com.marketplace.audit;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.util.List;
import org.springframework.stereotype.Repository;

@Repository
public class AuditEventRepository {

    @PersistenceContext
    private EntityManager entityManager;

    public List<AuditEvent> findEvents(Long tenantId, String eventType) {
        String jpql = "SELECT e FROM AuditEvent e WHERE e.tenantId = :tenantId AND e.eventType = '"
                + eventType + "' ORDER BY e.createdAt DESC";

        return entityManager.createQuery(jpql, AuditEvent.class)
                .setParameter("tenantId", tenantId)
                .setMaxResults(100)
                .getResultList();
    }
}`,
    hints: [
      'tenantId передаётся через setParameter. А как передаётся eventType?',
      'Конкатенация eventType в строку JPQL позволяет выйти за пределы строкового литерала.',
      'Через HQL/JPQL-инъекцию можно обойти фильтр по tenantId или вызывать функции БД.',
    ],
    explanation: {
      rootCause:
        'Смешивание именованного параметра (:tenantId) и строковой конкатенации eventType в одном JPQL-запросе.',
      exploitation:
        'Передача eventType = "LOGIN\' OR 1=1 --" (или подзапросов HQL) обходит изоляцию по tenantId и позволяет обращаться к другим сущностям модели.',
      fixCode: `String jpql = "SELECT e FROM AuditEvent e WHERE e.tenantId = :tenantId AND e.eventType = :eventType ORDER BY e.createdAt DESC";

return entityManager.createQuery(jpql, AuditEvent.class)
        .setParameter("tenantId", tenantId)
        .setParameter("eventType", eventType)
        .setMaxResults(100)
        .getResultList();`,
      fixNotes:
        'Все пользовательские значения в JPQL/HQL должны передаваться исключительно через setParameter.',
      interviewChecklist: [
        'Найти конкатенацию eventType в строке JPQL',
        'Указать на обход фильтра tenantId и доступ к другим сущностям',
        'Передать eventType через .setParameter("eventType", eventType)',
      ],
    },
  },
  {
    id: 'java-sqli-jdbc-table-11',
    title: 'Java (JDBC): Подстановка имени партиции таблицы в SQL-запрос',
    language: 'java',
    category: 'sqli',
    difficulty: 'junior',
    tags: ['java', 'jdbc', 'preparedstatement'],
    isVulnerable: true,
    vulnerableLines: [19],
    code: `package com.marketplace.metrics;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.Map;
import javax.sql.DataSource;

public class RegionalMetricsDao {

    private final DataSource dataSource;

    public RegionalMetricsDao(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public Map<String, Long> loadServiceMetrics(String region, long serviceId) throws SQLException {
        String sql = "SELECT metric_key, metric_value FROM metrics_" + region + " WHERE service_id = ?";
        Map<String, Long> result = new HashMap<>();

        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, serviceId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.put(rs.getString("metric_key"), rs.getLong("metric_value"));
                }
            }
        }
        return result;
    }
}`,
    hints: [
      'PreparedStatement защищает serviceId. А как формируется имя таблицы?',
      'Конкатенация "metrics_" + region происходит до вызова conn.prepareStatement(sql).',
      'Невалидированный параметр region позволяет изменить структуру всего SQL-запроса.',
    ],
    explanation: {
      rootCause:
        'Динамическая сборка имени таблицы из параметра region ("metrics_" + region) выполняется до компиляции запроса через PreparedStatement.',
      exploitation:
        'Передача в region произвольного SQL-фрагмента (например, "eu WHERE 1=1 UNION SELECT ...") позволяет выполнять произвольные запросы к БД.',
      fixCode: `private static final Map<String, String> REGION_TABLES = Map.of(
    "eu", "metrics_eu",
    "us", "metrics_us",
    "ru", "metrics_ru"
);

String tableName = REGION_TABLES.get(region);
if (tableName == null) {
    throw new IllegalArgumentException("Unsupported region");
}
String sql = "SELECT metric_key, metric_value FROM " + tableName + " WHERE service_id = ?";`,
      fixNotes:
        'Выбор партиции или таблицы должен выполняться через словарь сопоставления допустимых регионов с константными именами таблиц.',
      interviewChecklist: [
        'Показать, что PreparedStatement не защищает конкатенацию имени таблицы до prepareStatement()',
        'Предложить Map допустимых регионов -> константные имена таблиц',
      ],
    },
  },
  {
    id: 'ts-sqli-typeorm-orderby-12',
    title: 'TypeScript (TypeORM): Передача пользовательского поля в QueryBuilder.orderBy()',
    language: 'javascript',
    category: 'sqli',
    difficulty: 'junior',
    tags: ['typescript', 'typeorm', 'order-by'],
    isVulnerable: true,
    vulnerableLines: [15],
    code: `import { Request, Response } from 'express';
import { DataSource } from 'typeorm';
import { Advert } from './entities/Advert';

export function createSearchHandler(dataSource: DataSource) {
  return async (req: Request, res: Response) => {
    const category = String(req.query.category || 'electronics');
    const sortBy = String(req.query.sort || 'advert.createdAt');
    const order = req.query.order === 'ASC' ? 'ASC' : 'DESC';

    const items = await dataSource
      .getRepository(Advert)
      .createQueryBuilder('advert')
      .where('advert.category = :category', { category })
      .orderBy(sortBy, order)
      .take(25)
      .getMany();

    res.json(items);
  };
}`,
    hints: [
      'Параметры category и order обработаны безопасно. А что с sortBy?',
      'В TypeORM QueryBuilder первый аргумент orderBy(sortBy, order) не экранируется от произвольных выражений.',
      'Перед вызовом orderBy имя поля нужно проверять по белому списку колонок сущности.',
    ],
    explanation: {
      rootCause:
        'В TypeORM метод where() параметризует значения, но первый аргумент orderBy(sortBy, order) вставляется в результирующий SQL без экранирования.',
      exploitation:
        'Передача в query-параметре sort произвольного SQL-выражения позволяет провести blind SQL-инъекцию в блоке ORDER BY.',
      fixCode: `const ALLOWED_SORTS: Record<string, string> = {
  createdAt: 'advert.createdAt',
  price: 'advert.price',
};
const safeSort = ALLOWED_SORTS[sortBy] ?? 'advert.createdAt';`,
      fixNotes:
        'Сопоставляйте sortBy с белым списком допустимых колонок сущности до передачи в orderBy().',
      interviewChecklist: [
        'Заметить отсутствие валидации sortBy перед вызовом TypeORM orderBy()',
        'Предложить словарь (Record) разрешённых полей сортировки',
      ],
    },
  },
]

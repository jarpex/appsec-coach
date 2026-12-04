import type { Snippet } from '../types/domain'

export const IDOR_SNIPPETS: Snippet[] = [
  {
    id: 'go-idor-receipt-log-01',
    title: 'Go (net/http + sqlx): Ложное чувство безопасности из-за логирования userID',
    language: 'go',
    category: 'idor',
    difficulty: 'junior',
    tags: ['p0-track', 'net/http', 'sqlx'],
    isVulnerable: true,
    vulnerableLines: [38, 39],
    code: `package handlers

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/jmoiron/sqlx"
)

type ReceiptHandler struct {
	db     *sqlx.DB
	logger *slog.Logger
}

type Receipt struct {
	ID        int64  \`db:"id" json:"id"\`
	OrderID   int64  \`db:"order_id" json:"order_id"\`
	Amount    int64  \`db:"amount" json:"amount"\`
	ItemsJSON string \`db:"items_json" json:"items_json"\`
	PdfURL    string \`db:"pdf_url" json:"pdf_url"\`
}

func (h *ReceiptHandler) GetReceipt(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value("auth_user_id").(int64)
	if !ok || userID == 0 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	receiptID := r.PathValue("id")
	h.logger.Info("receipt requested", "user_id", userID, "receipt_id", receiptID)

	var receipt Receipt
	err := h.db.GetContext(
		r.Context(),
		&receipt,
		"SELECT id, order_id, amount, items_json, pdf_url FROM receipts WHERE id = $1",
		receiptID,
	)
	if err != nil {
		http.Error(w, "receipt not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(receipt)
}`,
    hints: [
      'Обратите внимание, как именно используется переменная userID после извлечения из контекста.',
      'Передача userID в h.logger.Info создаёт иллюзию, что он участвует в бизнес-логике, но посмотрите на SQL-запрос.',
      'В запросе SELECT ... FROM receipts WHERE id = $1 отсутствует проверка владельца (user_id = $2).',
    ],
    explanation: {
      rootCause:
        'Идентификатор userID достаётся из контекста авторизации и логируется в h.logger.Info, но в SQL-запросе фильтрация идёт только по id = $1 без проверки владельца чека.',
      exploitation:
        'Любой авторизованный пользователь может перебирать receiptID в пути запроса и выгружать чужие чеки (суммы, позиции заказа, ссылки на PDF).',
      fixCode: `err := h.db.GetContext(
	r.Context(),
	&receipt,
	"SELECT id, order_id, amount, items_json, pdf_url FROM receipts WHERE id = $1 AND user_id = $2",
	receiptID,
	userID,
)`,
      fixNotes:
        'Добавьте условие AND user_id = $2 в SQL-запрос (или JOIN с таблицей заказов для проверки принадлежности связанного заказа) и возвращайте 404 Not Found при отсутствии строки.',
      interviewChecklist: [
        'Заметить, что userID используется только для аутентификации и логирования',
        'Указать на отсутствие фильтрации по user_id в SQL-запросе',
        'Предложить WHERE id = $1 AND user_id = $2 с возвратом 404',
      ],
    },
  },
  {
    id: 'go-idor-nested-photo-02',
    title: 'Go (Gin + GORM): BOLA на вложенном ресурсе при проверке только родителя',
    language: 'go',
    category: 'idor',
    difficulty: 'middle',
    tags: ['p0-track', 'gin', 'gorm'],
    isVulnerable: true,
    vulnerableLines: [39],
    code: `package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Advert struct {
	ID      uint \`gorm:"primaryKey"\`
	OwnerID uint
	Title   string
}

type AdvertPhoto struct {
	ID       uint \`gorm:"primaryKey"\`
	AdvertID uint
	URL      string
}

func DeleteAdvertPhoto(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		currentUserID := c.GetUint("user_id")
		advertID := c.Param("advert_id")
		photoID := c.Param("photo_id")

		var advert Advert
		if err := db.First(&advert, advertID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "advert not found"})
			return
		}

		if advert.OwnerID != currentUserID {
			c.JSON(http.StatusForbidden, gin.H{"error": "access denied"})
			return
		}

		if err := db.Delete(&AdvertPhoto{}, photoID).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete photo"})
			return
		}

		c.Status(http.StatusNoContent)
	}
}`,
    hints: [
      'Владелец родительского объявления (advert.OwnerID == currentUserID) проверяется корректно. А что дальше?',
      'Посмотрите, как удаляется вложенный ресурс AdvertPhoto.',
      'db.Delete(&AdvertPhoto{}, photoID) удаляет фотографию только по первичному ключу photo_id, не проверяя advert_id.',
    ],
    explanation: {
      rootCause:
        'Контроллер проверяет, что родительское объявление advert_id принадлежит текущему пользователю, но затем удаляет фотографию только по её первичному ключу photo_id без проверки связи с advert.ID.',
      exploitation:
        'Атакующий передаёт в URL ID своего собственного объявления (чтобы пройти проверку OwnerID) и ID фотографии из чужого объявления, удаляя чужие медиафайлы.',
      fixCode: `res := db.Where("id = ? AND advert_id = ?", photoID, advert.ID).Delete(&AdvertPhoto{})
if res.Error != nil {
	c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete photo"})
	return
}
if res.RowsAffected == 0 {
	c.JSON(http.StatusNotFound, gin.H{"error": "photo not found"})
	return
}`,
      fixNotes:
        'Всегда привязывайте дочерний ресурс к родителю в условии запроса: db.Where("id = ? AND advert_id = ?", photoID, advert.ID).Delete(&AdvertPhoto{}).',
      interviewChecklist: [
        'Показать разрыв связи между проверенным родителем (advert_id) и удаляемым дочерним объектом (photo_id)',
        'Описать атаку через подстановку своего advert_id и чужого photo_id',
        'Исправить через Where("id = ? AND advert_id = ?", photoID, advert.ID) и проверку RowsAffected',
      ],
    },
  },
  {
    id: 'go-idor-grpc-batch-03',
    title: 'Go (gRPC): Частичный BOLA в batch-методе при проверке первого элемента',
    language: 'go',
    category: 'idor',
    difficulty: 'middle',
    tags: ['p0-track', 'grpc', 'batch'],
    isVulnerable: true,
    vulnerableLines: [31, 35, 39],
    code: `package service

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Order struct {
	ID      int64
	BuyerID int64
	Status  string
	Total   int64
}

type OrderRepository interface {
	GetByID(ctx context.Context, id int64) (*Order, error)
	GetByIDs(ctx context.Context, ids []int64) ([]*Order, error)
}

type OrderServer struct {
	repo OrderRepository
}

func (s *OrderServer) BatchGetOrders(ctx context.Context, callerID int64, orderIDs []int64) ([]*Order, error) {
	if len(orderIDs) == 0 || len(orderIDs) > 50 {
		return nil, status.Error(codes.InvalidArgument, "invalid order_ids length")
	}

	firstOrder, err := s.repo.GetByID(ctx, orderIDs[0])
	if err != nil {
		return nil, status.Error(codes.NotFound, "order not found")
	}
	if firstOrder.BuyerID != callerID {
		return nil, status.Error(codes.PermissionDenied, "not your order")
	}

	orders, err := s.repo.GetByIDs(ctx, orderIDs)
	if err != nil {
		return nil, status.Error(codes.Internal, "storage error")
	}
	return orders, nil
}`,
    hints: [
      'Метод принимает слайс orderIDs, но посмотрите, какие элементы проверяются на принадлежность callerID.',
      'Проверка прав выполняется только для orderIDs[0].',
      'Поставив ID своего заказа первым элементом, атакующий получает остальные заказы через GetByIDs без фильтрации по buyer_id.',
    ],
    explanation: {
      rootCause:
        'Ошибка оптимизации в пакетном методе: авторизация проверяется только на первом элементе массива orderIDs[0], а затем GetByIDs загружает весь список без фильтрации по владельцу.',
      exploitation:
        'Атакующий передаёт orderIDs = [ownOrderID, victimOrderID1, victimOrderID2, ...] — проверка на первом элементе проходит, и сервис возвращает данные чужих заказов.',
      fixCode: `// В репозитории: GetByIDsForBuyer(ctx, orderIDs, callerID)
// SQL: SELECT id, buyer_id, status, total FROM orders WHERE id = ANY($1) AND buyer_id = $2
orders, err := s.repo.GetByIDsForBuyer(ctx, orderIDs, callerID)
if err != nil {
	return nil, status.Error(codes.Internal, "storage error")
}`,
      fixNotes:
        'Проверка buyer_id = callerID должна выполняться на уровне выборки всего батча в БД (WHERE id = ANY($1) AND buyer_id = $2) или для каждого элемента после загрузки.',
      interviewChecklist: [
        'Выявить проверку прав только на orderIDs[0]',
        'Показать вектор эксплуатации через [свой_ID, чужие_ID...]',
        'Перенести фильтрацию buyer_id = callerID в запрос батчевой выборки',
      ],
    },
  },
  {
    id: 'go-idor-echo-bind-04',
    title: 'Go (Echo): Перезапись UserID из JSON-тела после инициализации структуры',
    language: 'go',
    category: 'idor',
    difficulty: 'middle',
    tags: ['p0-track', 'echo', 'binding'],
    isVulnerable: true,
    vulnerableLines: [11, 32],
    code: `package handlers

import (
	"context"
	"net/http"

	"github.com/labstack/echo/v4"
)

type AddressRequest struct {
	UserID  int64  \`json:"user_id"\`
	City    string \`json:"city"\`
	Street  string \`json:"street"\`
	ZipCode string \`json:"zip_code"\`
}

type AddressService interface {
	SaveDefaultAddress(ctx context.Context, req AddressRequest) error
}

func UpdateAddressHandler(svc AddressService) echo.HandlerFunc {
	return func(c echo.Context) error {
		authUserID, ok := c.Get("user_id").(int64)
		if !ok {
			return c.NoContent(http.StatusUnauthorized)
		}

		req := AddressRequest{
			UserID: authUserID,
		}

		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "bad payload"})
		}

		if err := svc.SaveDefaultAddress(c.Request().Context(), req); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "save failed"})
		}

		return c.NoContent(http.StatusOK)
	}
}`,
    hints: [
      'Посмотрите на порядок инициализации req.UserID и вызова c.Bind(&req).',
      'Обратите внимание на struct-тег поля UserID в AddressRequest.',
      'Так как у UserID есть тег json:"user_id", вызов c.Bind(&req) перезапишет доверенный authUserID значением из входящего JSON.',
    ],
    explanation: {
      rootCause:
        'Поле UserID в DTO AddressRequest имеет тег json:"user_id" и инициализируется из сессии ДО вызова c.Bind(&req). При наличии "user_id" в JSON-теле декодер перезаписывает доверенный идентификатор.',
      exploitation:
        'Авторизованный пользователь отправляет {"user_id": 12345, "city": "...", ...} и перезаписывает адрес доставки произвольного пользователя.',
      fixCode: `type AddressRequest struct {
	UserID  int64  \`json:"-"\`
	City    string \`json:"city"\`
	Street  string \`json:"street"\`
	ZipCode string \`json:"zip_code"\`
}`,
      fixNotes:
        'Внутренние поля идентификации должны иметь тег json:"-" (а также form:"-" / query:"-") или передаваться в сервисный слой отдельным аргументом (SaveDefaultAddress(ctx, authUserID, req)), изолированным от DTO запроса.',
      interviewChecklist: [
        'Увидеть перезапись доверенного поля при c.Bind(&req) после инициализации',
        'Указать на тег json:"user_id" в входной DTO-структуре',
        'Использовать json:"-" или передавать authUserID отдельным параметром в сервис',
      ],
    },
  },
  {
    id: 'php-idor-laravel-tenant-05',
    title: 'PHP (Laravel): Межтенантный BOLA в B2B-аккаунте (проверка права вместо компании)',
    language: 'php',
    category: 'idor',
    difficulty: 'middle',
    tags: ['laravel', 'multi-tenant', 'bola'],
    isVulnerable: true,
    vulnerableLines: [20],
    code: `<?php

namespace App\\Http\\Controllers\\Api;

use App\\Http\\Controllers\\Controller;
use App\\Models\\Listing;
use Illuminate\\Http\\JsonResponse;
use Illuminate\\Http\\Request;

class ListingPromotionController extends Controller
{
    public function enableAutoRenew(Request $request, int $listingId): JsonResponse
    {
        $user = $request->user();

        if (!$user || !$user->hasPermissionTo('listings.promote')) {
            return response()->json(['message' => 'Forbidden'], 403);
        }

        $listing = Listing::findOrFail($listingId);
        $listing->auto_renew = true;
        $listing->save();

        return response()->json([
            'id' => $listing->id,
            'auto_renew' => $listing->auto_renew,
        ]);
    }
}`,
    hints: [
      'Здесь проверяется право listings.promote, но достаточно ли этого в мультитенантном B2B-приложении?',
      'Разработчик перепутал проверку полномочия на действие (BFLA) с проверкой владения объектом (BOLA).',
      'Listing::findOrFail($listingId) загружает объявление глобально без привязки к $user->company.',
    ],
    explanation: {
      rootCause:
        'Смешение BFLA и BOLA: менеджер компании A имеет право listings.promote и проходит hasPermissionTo, но модель Listing загружается глобально без ограничения по company_id текущего пользователя.',
      exploitation:
        'Менеджер компании A вызывает эндпоинт с listingId конкурента (компании B) и включает автопродление платных объявлений на чужом аккаунте.',
      fixCode: `$listing = $user->company->listings()->findOrFail($listingId);`,
      fixNotes:
        'Выборка в мультитенантной системе должна идти через отношение тенанта ($user->company->listings()->findOrFail($listingId)) или через Laravel Policy, проверяющую $listing->company_id === $user->company_id.',
      interviewChecklist: [
        'Различить BFLA (право на функцию listings.promote) и BOLA (доступ к чужому объекту)',
        'Показать межтенантный доступ между компаниями A и B',
        'Ограничить выборку отношением тенанта или проверкой company_id',
      ],
    },
  },
  {
    id: 'php-idor-symfony-uuid-06',
    title: 'PHP (Symfony): BOLA при скачивании асинхронного отчета по UUID',
    language: 'php',
    category: 'idor',
    difficulty: 'junior',
    tags: ['symfony', 'uuid'],
    isVulnerable: true,
    vulnerableLines: [18, 23],
    code: `<?php

namespace App\\Controller;

use App\\Repository\\ExportJobRepository;
use Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;
use Symfony\\Component\\HttpFoundation\\BinaryFileResponse;
use Symfony\\Component\\HttpFoundation\\Response;
use Symfony\\Component\\Routing\\Attribute\\Route;

class ExportDownloadController extends AbstractController
{
    #[Route('/api/v1/exports/{jobUuid}/download', methods: ['GET'])]
    public function download(string $jobUuid, ExportJobRepository $repo): Response
    {
        $this->denyAccessUnlessGranted('ROLE_USER');

        $job = $repo->findOneBy(['uuid' => $jobUuid]);
        if (!$job || $job->getStatus() !== 'ready') {
            throw $this->createNotFoundException('Export file is not ready');
        }

        return new BinaryFileResponse($job->getStoragePath());
    }
}`,
    hints: [
      'Считается ли UUIDv4 достаточной защитой от доступа к чужому ресурсу?',
      'Контроллер проверяет только ROLE_USER и статус готовности отчёта, но не его владельца.',
      'UUID может утекать через Referer, логи прокси или историю браузера — нужна явная проверка getOwnerId().',
    ],
    explanation: {
      rootCause:
        'Отсутствует проверка владельца задачи экспорта: разработчик полагается на непредсказуемость UUIDv4 вместо авторизации на уровне объекта.',
      exploitation:
        'При утечке UUID через заголовки Referer, логи прокси-серверов, скриншоты или историю браузера любой авторизованный пользователь может скачать чужой файл отчёта.',
      fixCode: `$job = $repo->findOneBy([
    'uuid' => $jobUuid,
    'ownerId' => $this->getUser()->getId(),
]);
if (!$job || $job->getStatus() !== 'ready') {
    throw $this->createNotFoundException('Export file is not ready');
}`,
      fixNotes:
        'UUID — это защита от простого перебора (defense-in-depth), но не замена авторизации. Всегда сверяйте $job->getOwnerId() === $this->getUser()->getId() (или используйте Symfony Voter).',
      interviewChecklist: [
        'Объяснить, почему UUIDv4 не заменяет проверку прав (утечки через логи, Referer, шаринг)',
        'Добавить проверку ownerId в запрос или Symfony Voter',
      ],
    },
  },
  {
    id: 'php-idor-array-merge-07',
    title: 'PHP: Перезапись идентификатора пользователя через array_merge',
    language: 'php',
    category: 'idor',
    difficulty: 'middle',
    tags: ['php', 'array_merge'],
    isVulnerable: true,
    vulnerableLines: [25, 32],
    code: `<?php

declare(strict_types=1);

session_start();

if (!isset($_SESSION['user_id'])) {
    http_response_code(401);
    exit;
}

$rawBody = file_get_contents('php://input');
$payload = json_decode($rawBody, true);

if (!is_array($payload) || empty($payload['card_token'])) {
    http_response_code(400);
    exit;
}

$defaults = [
    'user_id' => (int) $_SESSION['user_id'],
    'is_default' => 0,
];

$record = array_merge($defaults, $payload);

$pdo = new PDO('pgsql:host=db;dbname=billing', 'app', 'secret');
$stmt = $pdo->prepare(
    'INSERT INTO payout_methods (user_id, card_token, is_default) VALUES (:user_id, :card_token, :is_default)'
);
$stmt->execute([
    ':user_id' => $record['user_id'],
    ':card_token' => $record['card_token'],
    ':is_default' => (int) $record['is_default'],
]);

http_response_code(201);`,
    hints: [
      'Посмотрите на поведение array_merge($defaults, $payload) при совпадении строковых ключей.',
      'Что произойдёт, если клиент передаст в JSON-теле ключ "user_id"?',
      'Второй массив перезаписывает ключи первого: $record["user_id"] возьмётся из $payload вместо $_SESSION["user_id"].',
    ],
    explanation: {
      rootCause:
        'Функция array_merge в PHP перезаписывает строковые ключи первого массива одноимёнными ключами из второго массива ($payload), что позволяет подменить user_id из сессии.',
      exploitation:
        'Атакующий передаёт {"card_token": "tok_evil", "user_id": 42, "is_default": 1} и привязывает свои реквизиты выплаты по умолчанию к аккаунту жертвы.',
      fixCode: `$stmt->execute([
    ':user_id' => (int) $_SESSION['user_id'],
    ':card_token' => (string) $payload['card_token'],
    ':is_default' => !empty($payload['is_default']) ? 1 : 0,
]);`,
      fixNotes:
        'Никогда не смешивайте поля контекста безопасности (user_id, role) с недоверенным массивом пользовательского ввода. Передавайте $_SESSION["user_id"] напрямую в подготовленный запрос.',
      interviewChecklist: [
        'Показать перезапись строковых ключей в array_merge($defaults, $payload)',
        'Описать привязку чужой карты для выплат на аккаунт жертвы',
        'Убрать слияние с $payload и передавать user_id напрямую из $_SESSION',
      ],
    },
  },
  {
    id: 'ts-idor-prisma-reply-08',
    title: 'TypeScript (Express + Prisma): Асимметричный BOLA (чтение закрыто, запись открыта)',
    language: 'javascript',
    category: 'idor',
    difficulty: 'middle',
    tags: ['typescript', 'express', 'prisma'],
    isVulnerable: true,
    vulnerableLines: [19, 20],
    code: `import { Request, Response } from 'express';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

export async function postTicketReply(req: Request, res: Response) {
  const userId = req.user?.id;
  if (!userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const ticketId = Number(req.params.ticketId);
  const { message } = req.body;

  if (typeof message !== 'string' || message.trim().length === 0) {
    return res.status(400).json({ error: 'Empty message' });
  }

  const ticket = await prisma.supportTicket.findUnique({
    where: { id: ticketId },
  });

  if (!ticket) {
    return res.status(404).json({ error: 'Ticket not found' });
  }

  if (ticket.status === 'CLOSED') {
    return res.status(409).json({ error: 'Ticket is closed' });
  }

  const reply = await prisma.ticketMessage.create({
    data: {
      ticketId: ticket.id,
      senderId: userId,
      body: message.trim(),
    },
  });

  return res.status(201).json(reply);
}`,
    hints: [
      'senderId берётся из req.user?.id, но проверена ли связь пользователя с самим тикетом?',
      'Посмотрите на поиск тикета в prisma.supportTicket.findUnique.',
      'Отсутствует проверка ticket.authorId === userId (или роли агента поддержки) перед созданием сообщения.',
    ],
    explanation: {
      rootCause:
        'Асимметричный BOLA: при реализации POST-ручки ответа на тикет разработчик взял senderId из сессии, но забыл проверить, принадлежит ли тикет (ticket.authorId) текущему пользователю.',
      exploitation:
        'Любой авторизованный пользователь может отправлять сообщения в чужие диалоги с поддержкой и перебирать существование/статусы чужих тикетов по кодам ответа 404 и 409.',
      fixCode: `const ticket = await prisma.supportTicket.findFirst({
  where: { id: ticketId, authorId: userId },
});`,
      fixNotes:
        'Проверяйте authorId: userId прямо в запросе к БД (findFirst с составным фильтром) или явно проверяйте права доступа до проверки статуса тикета, чтобы не допускать перебора статусов через 409.',
      interviewChecklist: [
        'Отметить, что взятие senderId из сессии не защищает от записи в чужой тикет',
        'Указать на утечку статуса чужого тикета через 404 vs 409',
        'Добавить authorId: userId в фильтр Prisma (или проверку прав агента)',
      ],
    },
  },
  {
    id: 'ts-idor-nestjs-draft-09',
    title: 'TypeScript (NestJS + TypeORM): Захват чужого черновика при публикации',
    language: 'javascript',
    category: 'idor',
    difficulty: 'middle',
    tags: ['typescript', 'nestjs', 'typeorm'],
    isVulnerable: true,
    vulnerableLines: [19, 20],
    code: `import { Controller, Post, Param, NotFoundException, UseGuards } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { CurrentUser, AuthUser } from '../auth/current-user.decorator';
import { DraftAdvert } from './draft-advert.entity';
import { AdvertService } from './advert.service';

@Controller('api/v1/drafts')
@UseGuards(JwtAuthGuard)
export class DraftController {
  constructor(
    @InjectRepository(DraftAdvert)
    private readonly draftRepo: Repository<DraftAdvert>,
    private readonly advertService: AdvertService,
  ) {}

  @Post(':draftId/publish')
  async publish(@Param('draftId') draftId: string, @CurrentUser() user: AuthUser) {
    const draft = await this.draftRepo.findOne({
      where: { id: draftId },
    });

    if (!draft) {
      throw new NotFoundException('Draft not found');
    }

    return this.advertService.createPublicAdvertFromDraft(draft, user.id);
  }
}`,
    hints: [
      'Публичное объявление создаётся с привязкой к user.id, но откуда берётся сам черновик?',
      'Посмотрите на условие поиска в this.draftRepo.findOne.',
      'В where указано только { id: draftId } без ownerId: user.id.',
    ],
    explanation: {
      rootCause:
        'Исходный черновик загружается из TypeORM только по id: draftId без проверки владельца ownerId: user.id, несмотря на то что новое объявление привязывается к user.id.',
      exploitation:
        'Атакующий перебирает/подбирает draftId чужого неопубликованного черновика, публикует его от своего имени и получает доступ к скрытому содержимому в созданном объявлении.',
      fixCode: `const draft = await this.draftRepo.findOne({
  where: { id: draftId, ownerId: user.id },
});`,
      fixNotes:
        'Добавьте ownerId: user.id в условие findOne (и при необходимости в сервисный метод createPublicAdvertFromDraft как дополнительный инвариант).',
      interviewChecklist: [
        'Показать, что привязка user.id при создании результата не защищает исходный ресурс',
        'Описать сценарий раскрытия/захвата чужого черновика',
        'Добавить ownerId: user.id в TypeORM where',
      ],
    },
  },
  {
    id: 'ts-idor-graphql-cancel-10',
    title: 'TypeScript (GraphQL Resolver): BOLA в мутации с плоским аргументом input',
    language: 'javascript',
    category: 'idor',
    difficulty: 'middle',
    tags: ['typescript', 'graphql', 'bola'],
    isVulnerable: true,
    vulnerableLines: [30, 39, 40],
    code: `import { GraphQLError } from 'graphql';

interface CancelInput {
  reservationId: string;
  reason?: string;
}

interface Context {
  user?: { id: string; role: string };
  db: {
    reservations: {
      findById(id: string): Promise<{ id: string; buyerId: string; status: string } | null>;
      markCancelled(id: string, reason?: string): Promise<void>;
    };
    refunds: {
      initiate(reservationId: string): Promise<void>;
    };
  };
}

export const resolvers = {
  Mutation: {
    cancelReservation: async (_: unknown, args: { input: CancelInput }, ctx: Context) => {
      if (!ctx.user) {
        throw new GraphQLError('Authentication required', {
          extensions: { code: 'UNAUTHENTICATED' },
        });
      }

      const reservation = await ctx.db.reservations.findById(args.input.reservationId);
      if (!reservation) {
        throw new GraphQLError('Reservation not found');
      }

      if (reservation.status !== 'ACTIVE') {
        throw new GraphQLError('Reservation cannot be cancelled');
      }

      await ctx.db.reservations.markCancelled(reservation.id, args.input.reason);
      await ctx.db.refunds.initiate(reservation.id);

      return { success: true };
    },
  },
};`,
    hints: [
      'В GraphQL-мутации проверяется ctx.user — но проверяется ли связь ctx.user.id с найденной бронью?',
      'Посмотрите на поля объекта reservation в интерфейсе Context: там есть buyerId.',
      'Отсутствует проверка reservation.buyerId === ctx.user.id перед отменой и инициацией возврата.',
    ],
    explanation: {
      rootCause:
        'Резолвер GraphQL-мутации принимает плоский аргумент input.reservationId, проверяет только факт аутентификации ctx.user и статус брони, но не сверяет reservation.buyerId === ctx.user.id.',
      exploitation:
        'Любой авторизованный пользователь может отменить чужую активную бронь и инициировать возврат средств.',
      fixCode: `if (reservation.buyerId !== ctx.user.id) {
  throw new GraphQLError('Forbidden', {
    extensions: { code: 'FORBIDDEN' },
  });
}`,
      fixNotes:
        'Проверяйте владение объектом (reservation.buyerId === ctx.user.id) внутри резолвера или ещё лучше — передавайте ctx.user.id в метод репозитория/сервиса findByIdAndBuyer(id, ctx.user.id).',
      interviewChecklist: [
        'Отметить типичную для GraphQL проблему плоских мутаций без родительского узла',
        'Показать отсутствие сверки reservation.buyerId !== ctx.user.id',
        'Добавить проверку владельца до проверки статуса ACTIVE',
      ],
    },
  },
  {
    id: 'java-idor-spring-preauth-11',
    title: 'Java (Spring Boot): Обход @PreAuthorize на родительском ID в URL',
    language: 'java',
    category: 'idor',
    difficulty: 'middle',
    tags: ['java', 'spring-boot', 'preauthorize'],
    isVulnerable: true,
    vulnerableLines: [26, 27],
    code: `package com.marketplace.notifications;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/users/{userId}/saved-searches")
public class SavedSearchController {

    private final SavedSearchRepository savedSearchRepository;

    public SavedSearchController(SavedSearchRepository savedSearchRepository) {
        this.savedSearchRepository = savedSearchRepository;
    }

    @DeleteMapping("/{searchId}")
    @PreAuthorize("#userId == authentication.principal.id")
    public ResponseEntity<Void> deleteSavedSearch(
            @PathVariable Long userId,
            @PathVariable Long searchId
    ) {
        savedSearchRepository.findById(searchId)
                .ifPresent(savedSearchRepository::delete);

        return ResponseEntity.noContent().build();
    }
}`,
    hints: [
      '@PreAuthorize честно проверяет {userId} из URL. Можно ли обойти это при удалении searchId?',
      'Связаны ли как-то userId и searchId внутри метода deleteSavedSearch?',
      'savedSearchRepository.findById(searchId) не проверяет, принадлежит ли поиск указанному userId.',
    ],
    explanation: {
      rootCause:
        'Аннотация @PreAuthorize проверяет только совпадение {userId} из URL с ID текущего пользователя, но внутри метода deleteSavedSearch удаление выполняется по searchId без проверки связи с userId.',
      exploitation:
        'Атакующий подставляет свой собственный userId в первую часть пути (/api/v1/users/{myId}/saved-searches/{victimSearchId}), успешно проходит Spring Security и удаляет чужой сохранённый поиск.',
      fixCode: `savedSearchRepository.findByIdAndUserId(searchId, userId)
        .ifPresent(savedSearchRepository::delete);`,
      fixNotes:
        'Используйте метод репозитория с обоими идентификаторами (findByIdAndUserId / deleteByIdAndUserId) или проверяйте владельца внутри сущности.',
      interviewChecklist: [
        'Объяснить, почему @PreAuthorize по {userId} даёт ложное чувство безопасности',
        'Показать подстановку своего userId и чужого searchId в URL',
        'Заменить findById(searchId) на findByIdAndUserId(searchId, userId)',
      ],
    },
  },
  {
    id: 'java-idor-spring-shop-12',
    title: 'Java (Spring Boot): BOLA в аналитическом эндпоинте через параметр shopId',
    language: 'java',
    category: 'idor',
    difficulty: 'junior',
    tags: ['java', 'spring-boot', 'analytics'],
    isVulnerable: true,
    vulnerableLines: [32],
    code: `package com.marketplace.analytics;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/analytics")
public class SalesReportController {

    private final AnalyticsExportService exportService;

    public SalesReportController(AnalyticsExportService exportService) {
        this.exportService = exportService;
    }

    @GetMapping("/sales.csv")
    public ResponseEntity<byte[]> exportSalesReport(
            @RequestParam Long shopId,
            @AuthenticationPrincipal SellerPrincipal principal
    ) {
        if (principal == null || !principal.isVerifiedSeller()) {
            throw new AccessDeniedException("Verified seller account required");
        }

        byte[] csvData = exportService.generateShopSalesCsv(shopId);

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=sales.csv")
                .contentType(MediaType.TEXT_PLAIN)
                .body(csvData);
    }
}`,
    hints: [
      'Проверка principal.isVerifiedSeller() подтверждает статус продавца. А чей именно магазин передан в shopId?',
      'Нет связи между principal и параметром запроса shopId.',
      'Любой верифицированный продавец может запросить выгрузку продаж по чужому shopId.',
    ],
    explanation: {
      rootCause:
        'Проверка principal.isVerifiedSeller() проверяет только роль/статус аккаунта (BFLA), но не связывает текущего продавца с запрашиваемым магазином shopId (BOLA).',
      exploitation:
        'Любой верифицированный продавец на маркетплейсе подставляет чужой shopId в query-параметр и скачивает финансовую статистику продаж конкурентов.',
      fixCode: `if (!shopRepository.existsByIdAndOwnerId(shopId, principal.getUserId())) {
    throw new AccessDeniedException("Access to shop denied");
}
byte[] csvData = exportService.generateShopSalesCsv(shopId);`,
      fixNotes:
        'Контроллер или сервис обязан проверять владение магазином через shopRepository.existsByIdAndOwnerId(shopId, principal.getUserId()) (или через @PreAuthorize с custom permission evaluator).',
      interviewChecklist: [
        'Различить проверку статуса продавца (isVerifiedSeller) и владения магазином (shopId)',
        'Показать утечку коммерческой статистики конкурентов',
        'Добавить проверку existsByIdAndOwnerId(shopId, principal.getUserId())',
      ],
    },
  },
]

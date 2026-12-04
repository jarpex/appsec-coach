import type { Snippet } from '../types/domain'

export const MASS_ASSIGNMENT_SNIPPETS: Snippet[] = [
  {
    id: 'go-mass-gin-gorm-01',
    title: 'Go (Gin + GORM): Биндинг JSON-запроса напрямую в модель базы данных',
    language: 'go',
    category: 'mass-assignment',
    difficulty: 'junior',
    tags: ['go', 'gin', 'gorm', 'struct-tags'],
    isVulnerable: true,
    vulnerableLines: [14, 15, 21],
    code: `package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type User struct {
	ID       uint   \`gorm:"primaryKey" json:"id"\`
	Email    string \`gorm:"uniqueIndex" json:"email"\`
	FullName string \`json:"full_name"\`
	Role     string \`gorm:"default:buyer" json:"role"\`
	IsBanned bool   \`gorm:"default:false" json:"is_banned"\`
}

func RegisterUser(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		var user User
		if err := c.ShouldBindJSON(&user); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}

		if err := db.Create(&user).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create user"})
			return
		}

		c.JSON(http.StatusCreated, user)
	}
}`,
    hints: [
      'Какие поля структуры User имеют теги json:"..."?',
      'c.ShouldBindJSON(&user) декодирует JSON прямо в модель БД, включая Role и IsBanned.',
      'При регистрации пользователь может передать {"role": "admin"} и перезаписать дефолт.',
    ],
    explanation: {
      rootCause:
        'Использование общей модели БД User для входящего JSON-биндинга (ShouldBindJSON) позволяет клиенту задать привилегированные поля Role, IsBanned или ID.',
      exploitation:
        'Передача {"email":"a@b.c","full_name":"X","role":"admin"} при регистрации создаёт пользователя с ролью администратора.',
      fixCode: `type RegisterUserDTO struct {
	Email    string \`json:"email" binding:"required,email"\`
	FullName string \`json:"full_name" binding:"required"\`
}
// + тег json:"-" на привилегированных полях модели`,
      fixNotes:
        'Принимайте входные данные в отдельную DTO-структуру только с разрешёнными полями, а привилегированные поля модели помечайте json:"-".',
      interviewChecklist: [
        'Заметить биндинг JSON прямо в GORM-модель со служебными полями',
        'Разделить входную DTO и модель БД + теги json:"-"',
      ],
    },
  },
  {
    id: 'go-mass-echo-updates-map-02',
    title: 'Go (Echo + GORM): Обновление записи через Updates(map[string]any) из тела запроса',
    language: 'go',
    category: 'mass-assignment',
    difficulty: 'middle',
    tags: ['go', 'echo', 'gorm', 'updates'],
    isVulnerable: true,
    vulnerableLines: [23, 29],
    code: `package handlers

import (
	"net/http"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type SellerProfile struct {
	ID              uint   \`gorm:"primaryKey"\`
	UserID          uint   \`gorm:"uniqueIndex"\`
	ShopDescription string
	IsVerified      bool
	CommissionRate  int
}

func PatchSellerProfile(db *gorm.DB) echo.HandlerFunc {
	return func(c echo.Context) error {
		userID := c.Get("user_id").(uint)

		var updates map[string]any
		if err := c.Bind(&updates); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "bad json"})
		}

		if err := db.Model(&SellerProfile{}).
			Where("user_id = ?", userID).
			Updates(updates).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "update failed"})
		}

		return c.NoContent(http.StatusOK)
	}
}`,
    hints: [
      'Как GORM Updates(map[string]any) обрабатывает ключи переданной мапы?',
      'GORM обновляет любые колонки таблицы, совпадающие с ключами JSON-объекта.',
      'Продавец может отправить {"is_verified": true, "commission_rate": 0} (а также user_id!).',
    ],
    explanation: {
      rootCause:
        'Передача нефильтрованной map[string]any из c.Bind(&updates) в GORM Updates() позволяет перезаписать любые колонки таблицы SellerProfile.',
      exploitation:
        'Продавец отправляет {"is_verified": true, "commission_rate": 0}, получая статус верификации и нулевую комиссию.',
      fixCode: `type PatchSellerDTO struct {
	ShopDescription *string \`json:"shop_description"\`
}
// и в GORM передавать только разрешённые поля (или .Select("shop_description"))`,
      fixNotes:
        'Не передавайте сырую map[string]any от клиента в Updates(); декодируйте в строгий DTO или переносите только явно разрешённые ключи.',
      interviewChecklist: [
        'Указать на опасность Updates(map[string]any) из тела запроса',
        'Заменить на DTO / белый список ключей + .Select(...)',
      ],
    },
  },
  {
    id: 'go-mass-json-decode-existing-03',
    title: 'Go (net/http + encoding/json): Декодирование JSON поверх загруженной структуры',
    language: 'go',
    category: 'mass-assignment',
    difficulty: 'middle',
    tags: ['go', 'encoding/json', 'net/http'],
    isVulnerable: true,
    vulnerableLines: [13, 14, 20],
    code: `package adverts

import (
	"encoding/json"
	"net/http"
)

type Advert struct {
	ID               int64  \`json:"id"\`
	OwnerID          int64  \`json:"owner_id"\`
	Title            string \`json:"title"\`
	Price            int64  \`json:"price"\`
	ModerationStatus string \`json:"moderation_status"\`
	IsPromoted       bool   \`json:"is_promoted"\`
}

func UpdateAdvertHandler(w http.ResponseWriter, r *http.Request, existing Advert) {
	existing.ModerationStatus = "pending"

	if err := json.NewDecoder(r.Body).Decode(&existing); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	saveAdvertToStorage(existing)
	w.WriteHeader(http.StatusOK)
}

func saveAdvertToStorage(a Advert) {}`,
    hints: [
      'Обратите внимание на порядок: сначала existing.ModerationStatus = "pending", затем json.NewDecoder(r.Body).Decode(&existing).',
      'Поля ModerationStatus, IsPromoted, OwnerID и ID имеют публичные json-теги.',
      'Входящий JSON перезапишет ModerationStatus обратно на "approved" и выставит IsPromoted: true.',
    ],
    explanation: {
      rootCause:
        'Декодирование JSON непосредственно поверх существующей модели existing перезаписывает служебные поля (moderation_status, is_promoted, owner_id, id) уже после установки "pending".',
      exploitation:
        'Атакующий передаёт {"moderation_status": "approved", "is_promoted": true}, обходя модерацию и оплату продвижения.',
      fixCode: `type UpdateAdvertInput struct {
	Title string \`json:"title"\`
	Price int64  \`json:"price"\`
}
var in UpdateAdvertInput
// Decode(&in), затем явное копирование existing.Title = in.Title; existing.Price = in.Price`,
      fixNotes:
        'Декодируйте запрос в отдельную структуру UpdateAdvertInput только с редактируемыми полями и явно копируйте их в existing.',
      interviewChecklist: [
        'Увидеть перезапись служебных полей при Decode(&existing)',
        'Ввести отдельный UpdateAdvertInput DTO и явное копирование полей',
      ],
    },
  },
  {
    id: 'php-mass-laravel-guarded-04',
    title: 'PHP (Laravel Eloquent): Отключение защиты через $guarded = [] и $request->all()',
    language: 'php',
    category: 'mass-assignment',
    difficulty: 'junior',
    tags: ['php', 'laravel', 'eloquent', 'guarded'],
    isVulnerable: true,
    vulnerableLines: [9, 24],
    code: `<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class User extends Model
{
    protected $guarded = [];
}

// App\\Http\\Controllers\\Api\\ProfileController.php
namespace App\\Http\\Controllers\\Api;

use App\\Http\\Controllers\\Controller;
use Illuminate\\Http\\JsonResponse;
use Illuminate\\Http\\Request;

class ProfileController extends Controller
{
    public function update(Request $request): JsonResponse
    {
        $user = $request->user();
        $user->update($request->all());

        return response()->json($user);
    }
}`,
    hints: [
      'Что делает свойство protected $guarded = []; в Eloquent-модели?',
      'Оно отключает защиту от массового присваивания для всех колонок таблицы.',
      'А $request->all() передаёт в update() все параметры из JSON/формы и query-строки.',
    ],
    explanation: {
      rootCause:
        'Пустой $guarded = [] полностью отключает защиту Eloquent от Mass Assignment, а $request->all() передаёт в $user->update() все входные параметры.',
      exploitation:
        'Пользователь передаёт {"is_admin": 1, "balance": 50000} при обновлении профиля и получает права администратора / баланс.',
      fixCode: `// В модели User:
protected $fillable = ['name', 'city', 'phone'];
// В контроллере:
$user->update($request->only(['name', 'city', 'phone']));`,
      fixNotes:
        'Явно перечисляйте безопасные поля в $fillable модели и передавайте в update() только $request->only([...]) или $request->validated().',
      interviewChecklist: [
        'Указать на опасную связку $guarded = [] + $request->all()',
        'Предложить $fillable в модели и $request->validated() / only() в контроллере',
      ],
    },
  },
  {
    id: 'php-mass-laravel-formrequest-all-05',
    title: 'PHP (Laravel): Валидация через FormRequest с последующей передачей $request->all()',
    language: 'php',
    category: 'mass-assignment',
    difficulty: 'middle',
    tags: ['php', 'laravel', 'formrequest'],
    isVulnerable: true,
    vulnerableLines: [14],
    code: `<?php

namespace App\\Http\\Controllers\\Api;

use App\\Http\\Controllers\\Controller;
use App\\Http\\Requests\\StoreAdvertRequest;
use App\\Models\\Advert;
use Illuminate\\Http\\JsonResponse;

class AdvertController extends Controller
{
    public function store(StoreAdvertRequest $request): JsonResponse
    {
        $advert = new Advert($request->all());
        $advert->seller_id = $request->user()->id;
        $advert->save();

        return response()->json($advert, 201);
    }
}`,
    hints: [
      'StoreAdvertRequest провалидировал описанные в rules() поля. А что возвращает $request->all()?',
      '$request->all() возвращает ВСЕ поля запроса, включая те, которых нет в rules()!',
      'Вместо $request->all() в Laravel нужно передавать $request->validated().',
    ],
    explanation: {
      rootCause:
        'Передача $request->all() вместо $request->validated() после FormRequest-валидации включает все невалидированные поля из запроса (и если они есть в $fillable модели, они запишутся в БД).',
      exploitation:
        'Если в $fillable модели Advert присутствуют status или tariff_plan (например, для админки), пользователь подставляет их при создании объявления.',
      fixCode: `$advert = new Advert($request->validated());`,
      fixNotes:
        'Всегда используйте $request->validated() (или $request->safe()->only([...])) вместо $request->all().',
      interviewChecklist: [
        'Отличить $request->all() от $request->validated() в Laravel FormRequest',
        'Заменить на $request->validated()',
      ],
    },
  },
  {
    id: 'php-mass-symfony-populate-06',
    title: 'PHP (Symfony Serializer + Doctrine): Десериализация JSON напрямую в Entity',
    language: 'php',
    category: 'mass-assignment',
    difficulty: 'middle',
    tags: ['php', 'symfony', 'doctrine', 'serializer'],
    isVulnerable: true,
    vulnerableLines: [25, 29],
    code: `<?php

namespace App\\Controller\\Api;

use App\\Entity\\Account;
use Doctrine\\ORM\\EntityManagerInterface;
use Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;
use Symfony\\Component\\HttpFoundation\\JsonResponse;
use Symfony\\Component\\HttpFoundation\\Request;
use Symfony\\Component\\Routing\\Attribute\\Route;
use Symfony\\Component\\Serializer\\Normalizer\\AbstractNormalizer;
use Symfony\\Component\\Serializer\\SerializerInterface;

class AccountSettingsController extends AbstractController
{
    #[Route('/api/v1/account/settings', methods: ['PUT'])]
    public function updateSettings(
        Request $request,
        SerializerInterface $serializer,
        EntityManagerInterface $em
    ): JsonResponse {
        /** @var Account $account */
        $account = $this->getUser();

        $serializer->deserialize(
            $request->getContent(),
            Account::class,
            'json',
            [AbstractNormalizer::OBJECT_TO_POPULATE => $account]
        );

        $em->flush();
        return $this->json(['status' => 'updated']);
    }
}`,
    hints: [
      'Что делает Symfony Serializer с опцией OBJECT_TO_POPULATE?',
      'Он вызывает все публичные сеттеры сущности Account для каждого ключа из JSON-тела.',
      'Если у Account есть setRoles() или setCreditLimit(), клиент сможет их вызвать. Нужен DTO или AbstractNormalizer::ATTRIBUTES.',
    ],
    explanation: {
      rootCause:
        'Symfony Serializer с OBJECT_TO_POPULATE на Doctrine Entity вызывает любые публичные сеттеры/свойства сущности Account по ключам из входящего JSON.',
      exploitation:
        'Отправка {"roles": ["ROLE_ADMIN"]} или {"internalCreditLimit": 1000000} перезаписывает привилегированные поля аккаунта.',
      fixCode: `$serializer->deserialize(
    $request->getContent(),
    Account::class,
    'json',
    [
        AbstractNormalizer::OBJECT_TO_POPULATE => $account,
        AbstractNormalizer::ATTRIBUTES => ['displayName', 'timezone'],
    ]
);
// или десериализация в отдельный DTO-класс`,
      fixNotes:
        'Ограничивайте поля через AbstractNormalizer::ATTRIBUTES (или группы сериализации #[Groups]), либо десериализуйте запрос в отдельный DTO-класс.',
      interviewChecklist: [
        'Понимать риск OBJECT_TO_POPULATE на Doctrine Entity',
        'Добавить AbstractNormalizer::ATTRIBUTES или отдельный DTO',
      ],
    },
  },
  {
    id: 'ts-mass-prisma-spread-07',
    title: 'TypeScript (Express + Prisma): Передача ...req.body в prisma.user.update',
    language: 'javascript',
    category: 'mass-assignment',
    difficulty: 'junior',
    tags: ['typescript', 'express', 'prisma'],
    isVulnerable: true,
    vulnerableLines: [12],
    code: `import { Request, Response } from 'express';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

export async function updateProfile(req: Request, res: Response) {
  const userId = req.user!.id;

  const updatedUser = await prisma.user.update({
    where: { id: userId },
    data: {
      ...req.body,
      updatedAt: new Date(),
    },
  });

  return res.json({
    id: updatedUser.id,
    displayName: updatedUser.displayName,
    role: updatedUser.role,
  });
}`,
    hints: [
      'Что может содержаться внутри ...req.body при передаче в Prisma data?',
      'Любые поля модели User из schema.prisma (role, isVerified, walletBalance).',
      'Извлекайте только разрешённые поля явно (через Zod-схему).',
    ],
    explanation: {
      rootCause:
        'Spread-оператор ...req.body в prisma.user.update({ data: ... }) передаёт произвольные поля из тела запроса напрямую в ORM.',
      exploitation:
        'Отправка {"displayName": "Test", "role": "ADMIN"} повышает права текущего пользователя.',
      fixCode: `const { displayName, bio } = UpdateProfileSchema.parse(req.body);
const updatedUser = await prisma.user.update({
  where: { id: userId },
  data: { displayName, bio, updatedAt: new Date() },
});`,
      fixNotes:
        'В data должны попадать только явно извлечённые и провалидированные поля (например, через Zod .strict()/.strip()).',
      interviewChecklist: [
        'Найти ...req.body в prisma.user.update',
        'Заменить на явный whitelist полей через Zod',
      ],
    },
  },
  {
    id: 'ts-mass-nestjs-partial-08',
    title: 'TypeScript (NestJS + TypeORM): Прием Entity в @Body() и слияние через Object.assign',
    language: 'javascript',
    category: 'mass-assignment',
    difficulty: 'middle',
    tags: ['typescript', 'nestjs', 'typeorm', 'validationpipe'],
    isVulnerable: true,
    vulnerableLines: [16, 18, 19],
    code: `import { Body, Controller, Patch, Req, UseGuards } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { SellerStore } from './seller-store.entity';

@Controller('api/v1/stores')
@UseGuards(JwtAuthGuard)
export class StoreController {
  constructor(
    @InjectRepository(SellerStore)
    private readonly storeRepo: Repository<SellerStore>,
  ) {}

  @Patch('my')
  async updateMyStore(@Req() req: any, @Body() payload: Partial<SellerStore>) {
    const store = await this.storeRepo.findOneByOrFail({ ownerId: req.user.id });
    Object.assign(store, payload);
    return this.storeRepo.save(store);
  }
}`,
    hints: [
      'Почему NestJS ValidationPipe не защитит параметр @Body() payload: Partial<SellerStore>?',
      'Partial<T> и интерфейсы TypeScript стираются при компиляции в JS, поэтому class-validator не видит метаданных.',
      'Object.assign(store, payload) перезапишет любые поля сущности (rating, isVerified, ownerId).',
    ],
    explanation: {
      rootCause:
        'Utility-тип Partial<SellerStore> стирается при компиляции TS, отключая фильтрацию ValidationPipe, а Object.assign(store, payload) копирует все ключи JSON в TypeORM-сущность.',
      exploitation:
        'Продавец отправляет {"isVerified": true, "rating": 5.0, "ownerId": ...} и изменяет защищённые поля магазина.',
      fixCode: `// Создать явный класс UpdateStoreDto с декораторами @IsString() / @IsOptional()
// Включить app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }))
// и явно присваивать только разрешённые поля DTO`,
      fixNotes:
        'Используйте явный DTO-класс с class-validator, ValidationPipe({ whitelist: true }) и явное присваивание разрешённых полей.',
      interviewChecklist: [
        'Понимать, что Partial<Entity> стирается в runtime и обходит ValidationPipe',
        'Заменить на DTO-класс + ValidationPipe({ whitelist: true })',
      ],
    },
  },
  {
    id: 'ts-mass-mongoose-set-09',
    title: 'TypeScript (Node.js + Mongoose): Обновление документа через { $set: req.body }',
    language: 'javascript',
    category: 'mass-assignment',
    difficulty: 'junior',
    tags: ['typescript', 'nodejs', 'mongoose', 'mongodb'],
    isVulnerable: true,
    vulnerableLines: [18],
    code: `import { Request, Response } from 'express';
import mongoose from 'mongoose';

const UserSchema = new mongoose.Schema({
  username: { type: String, required: true },
  bio: { type: String, default: '' },
  isModerator: { type: Boolean, default: false },
  subscriptionTier: { type: String, default: 'free' },
});

const UserModel = mongoose.model('User', UserSchema);

export async function editAccountBio(req: Request, res: Response) {
  const userId = req.user!.id;

  const doc = await UserModel.findByIdAndUpdate(
    userId,
    { $set: req.body },
    { new: true, runValidators: true },
  );

  return res.json(doc);
}`,
    hints: [
      'Что позволяет изменить { $set: req.body } в Mongoose?',
      'Любое поле, описанное в UserSchema, включая isModerator и subscriptionTier.',
      'Сформируйте объект $set вручную только из разрешённых полей (bio).',
    ],
    explanation: {
      rootCause:
        'Передача req.body целиком в оператор $set позволяет клиенту модифицировать любые поля схемы MongoDB (isModerator, subscriptionTier).',
      exploitation:
        'Запрос {"bio": "hi", "isModerator": true, "subscriptionTier": "enterprise"} повышает права и тариф.',
      fixCode: `const bio = typeof req.body?.bio === 'string' ? req.body.bio.slice(0, 500) : '';
const doc = await UserModel.findByIdAndUpdate(
  userId,
  { $set: { bio } },
  { new: true, runValidators: true },
);`,
      fixNotes:
        'Формируйте объект для $set вручную исключительно из явно разрешённых и проверенных свойств.',
      interviewChecklist: [
        'Найти { $set: req.body } в Mongoose findByIdAndUpdate',
        'Явно указать { $set: { bio } }',
      ],
    },
  },
  {
    id: 'java-mass-spring-entity-10',
    title: 'Java (Spring Boot + Spring Data JPA): Прием @RequestBody напрямую в @Entity',
    language: 'java',
    category: 'mass-assignment',
    difficulty: 'junior',
    tags: ['java', 'spring-boot', 'jpa', 'requestbody'],
    isVulnerable: true,
    vulnerableLines: [41],
    code: `package com.marketplace.users;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@Entity
class PlatformUser {
    @Id
    @GeneratedValue
    private Long id;
    private String email;
    private String displayName;
    private String role = "USER";
    private boolean verifiedSeller = false;

    public Long getId() { return id; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getDisplayName() { return displayName; }
    public void setDisplayName(String displayName) { this.displayName = displayName; }
    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }
    public boolean isVerifiedSeller() { return verifiedSeller; }
    public void setVerifiedSeller(boolean verifiedSeller) { this.verifiedSeller = verifiedSeller; }
}

interface PlatformUserRepository extends JpaRepository<PlatformUser, Long> {}

@RestController
public class UserSignupController {

    private final PlatformUserRepository userRepository;

    public UserSignupController(PlatformUserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @PostMapping("/api/v1/signup")
    public ResponseEntity<PlatformUser> signup(@RequestBody PlatformUser newUser) {
        PlatformUser saved = userRepository.save(newUser);
        return ResponseEntity.ok(saved);
    }
}`,
    hints: [
      'Что принимает параметр @RequestBody в методе signup?',
      'Jackson заполняет все поля @Entity PlatformUser, для которых есть сеттеры (включая setRole и setVerifiedSeller).',
      'Используйте отдельный DTO / Java record (SignupRequest) и явный маппинг.',
    ],
    explanation: {
      rootCause:
        'Использование JPA-сущности PlatformUser в качестве @RequestBody позволяет Jackson задать привилегированные поля role и verifiedSeller при регистрации.',
      exploitation:
        'POST /api/v1/signup с {"email":"x@y.z","role":"ADMIN","verifiedSeller":true} создаёт администратора.',
      fixCode: `public record SignupRequest(String email, String displayName) {}
// В контроллере принимать @RequestBody SignupRequest req и создавать PlatformUser вручную`,
      fixNotes:
        'Контроллеры Spring должны принимать выделенные DTO-классы или Java record с ограниченным набором полей и явно маппить их в @Entity.',
      interviewChecklist: [
        'Найти @RequestBody PlatformUser (JPA @Entity) в контроллере',
        'Заменить на отдельный DTO / Java record',
      ],
    },
  },
  {
    id: 'java-mass-spring-modelattribute-11',
    title: 'Java (Spring MVC): Автоматический биндинг параметров формы через @ModelAttribute',
    language: 'java',
    category: 'mass-assignment',
    difficulty: 'middle',
    tags: ['java', 'spring-mvc', 'modelattribute'],
    isVulnerable: true,
    vulnerableLines: [27],
    code: `package com.marketplace.billing;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;

@Controller
public class BillingProfileController {

    public static class BillingAccountForm {
        private String companyName;
        private String taxId;
        private int personalDiscountPercent = 0;

        public String getCompanyName() { return companyName; }
        public void setCompanyName(String companyName) { this.companyName = companyName; }
        public String getTaxId() { return taxId; }
        public void setTaxId(String taxId) { this.taxId = taxId; }
        public int getPersonalDiscountPercent() { return personalDiscountPercent; }
        public void setPersonalDiscountPercent(int personalDiscountPercent) {
            this.personalDiscountPercent = personalDiscountPercent;
        }
    }

    @PostMapping("/billing/profile")
    public String saveBillingProfile(@ModelAttribute BillingAccountForm form) {
        persistBillingAccount(form);
        return "redirect:/billing/profile?saved=1";
    }

    private void persistBillingAccount(BillingAccountForm form) {}
}`,
    hints: [
      'Как работает аннотация @ModelAttribute в Spring MVC?',
      'Spring WebDataBinder привязывает любые параметры формы/query к одноимённым сеттерам объекта, даже если поля нет в HTML-форме.',
      'Передача personalDiscountPercent=100 установит 100% скидку. Нужен чистый DTO или @InitBinder с setAllowedFields.',
    ],
    explanation: {
      rootCause:
        '@ModelAttribute автоматически привязывает все параметры POST-формы или query-строки к сеттерам BillingAccountForm, включая setPersonalDiscountPercent.',
      exploitation:
        'Добавление параметра personalDiscountPercent=100 в POST /billing/profile выставляет максимальную скидку.',
      fixCode: `// Убрать personalDiscountPercent из BillingAccountForm
// либо настроить @InitBinder:
@InitBinder
public void initBinder(WebDataBinder binder) {
    binder.setAllowedFields("companyName", "taxId");
}`,
      fixNotes:
        'Удалите привилегированные поля из класса формы или настройте @InitBinder с binder.setAllowedFields(...).',
      interviewChecklist: [
        'Понимать риск Spring @ModelAttribute (автобиндинг к сеттерам)',
        'Предложить отдельный DTO без привилегированных полей или @InitBinder setAllowedFields',
      ],
    },
  },
  {
    id: 'python-mass-fastapi-setattr-12',
    title: 'Python (FastAPI + SQLAlchemy): Динамическое присваивание атрибутов ORM-модели через setattr',
    language: 'python',
    category: 'mass-assignment',
    difficulty: 'middle',
    tags: ['python', 'fastapi', 'sqlalchemy', 'pydantic'],
    isVulnerable: true,
    vulnerableLines: [20, 33],
    code: `from fastapi import Depends, FastAPI
from pydantic import BaseModel
from sqlalchemy import Boolean, Column, Integer, String
from sqlalchemy.orm import Session, declarative_base

Base = declarative_base()
app = FastAPI()


class UserORM(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String)
    city = Column(String)
    is_superuser = Column(Boolean, default=False)
    credit_balance = Column(Integer, default=0)


class UserPatchPayload(BaseModel):
    model_config = {"extra": "allow"}
    city: str | None = None


@app.patch("/api/v1/users/me")
def patch_current_user(
    payload: UserPatchPayload,
    db: Session = Depends(lambda: None),
    current_user: UserORM = Depends(lambda: None),
):
    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        if hasattr(current_user, field):
            setattr(current_user, field, value)

    db.commit()
    return {"status": "ok"}`,
    hints: [
      'Посмотрите на model_config = {"extra": "allow"} в UserPatchPayload и цикл setattr(...).',
      'extra="allow" пропускает любые ключи JSON, а hasattr(current_user, field) вернёт True для всех колонок UserORM!',
      'Клиент может передать {"is_superuser": true, "credit_balance": 100000}.',
    ],
    explanation: {
      rootCause:
        'Связка Pydantic extra="allow" и динамического setattr(current_user, field, value) позволяет изменить любой атрибут ORM-модели UserORM.',
      exploitation:
        'PATCH /api/v1/users/me с {"is_superuser": true, "credit_balance": 999999} даёт права суперпользователя и баланс.',
      fixCode: `class UserPatchPayload(BaseModel):
    model_config = {"extra": "forbid"}
    city: str | None = None

# и явное присваивание:
if payload.city is not None:
    current_user.city = payload.city`,
      fixNotes:
        'Запрещайте лишние поля в Pydantic (extra="forbid") и обновляйте только явно разрешённые поля без динамического setattr.',
      interviewChecklist: [
        'Найти связку extra="allow" + setattr в SQLAlchemy ORM',
        'Заменить на extra="forbid" и явное обновление разрешённых полей',
      ],
    },
  },
]

import type { Snippet } from '../types/domain'

export const BFLA_SNIPPETS: Snippet[] = [
  {
    id: 'go-bfla-gin-delete-user-01',
    title: 'Go (Gin): Удаление любого пользователя без проверки роли администратора',
    language: 'go',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['go', 'gin', 'bfla', 'rbac'],
    isVulnerable: true,
    vulnerableLines: [14, 27],
    code: `package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func RegisterRoutes(r *gin.Engine, authMiddleware gin.HandlerFunc, userSvc UserService) {
	api := r.Group("/api/v1")
	api.Use(authMiddleware)
	{
		api.GET("/users/me", getCurrentProfile(userSvc))
		api.DELETE("/users/:id", deleteUserAccount(userSvc))
	}
}

func deleteUserAccount(userSvc UserService) gin.HandlerFunc {
	return func(c *gin.Context) {
		currentUserID := c.GetString("user_id")
		if currentUserID == "" {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		targetID := c.Param("id")
		if err := userSvc.HardDelete(c.Request.Context(), targetID); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "delete failed"})
			return
		}
		c.Status(http.StatusNoContent)
	}
}`,
    hints: [
      'authMiddleware проверяет аутентификацию, но кто имеет право вызывать DELETE /users/:id?',
      'В deleteUserAccount нет ни проверки роли admin, ни проверки совпадения targetID == currentUserID.',
      'Добавьте RBAC middleware requireRole("admin") на административные маршруты.',
    ],
    explanation: {
      rootCause:
        'Маршрут DELETE /api/v1/users/:id защищён только проверкой аутентификации (authMiddleware), но не проверяет роль администратора (BFLA).',
      exploitation:
        'Любой авторизованный пользователь вызывает DELETE /api/v1/users/42 и удаляет чужие аккаунты.',
      fixCode: `admin := api.Group("/admin", requireRole("admin"))
admin.DELETE("/users/:id", deleteUserAccount(userSvc))`,
      fixNotes:
        'Навесьте middleware проверки роли (requireRole("admin")) на привилегированный эндпоинт DELETE /users/:id.',
      interviewChecklist: [
        'Различить аутентификацию (authMiddleware) и авторизацию функции (RBAC)',
        'Добавить requireRole("admin") на DELETE /users/:id',
      ],
    },
  },
  {
    id: 'python-bfla-fastapi-assign-role-02',
    title: 'Python (FastAPI): Назначение роли пользователю без проверки прав администратора',
    language: 'python',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['python', 'fastapi', 'bfla', 'rbac'],
    isVulnerable: true,
    vulnerableLines: [10, 20],
    code: `from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

router = APIRouter(prefix="/api/v1")

class RoleUpdateRequest(BaseModel):
    user_id: int
    new_role: str

@router.post("/users/assign-role")
async def assign_user_role(
    payload: RoleUpdateRequest,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    target = db.query(User).filter(User.id == payload.user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")

    target.role = payload.new_role
    db.commit()
    return {"status": "updated", "user_id": target.id, "role": target.role}`,
    hints: [
      'Зависимость get_current_active_user проверяет только, что пользователь залогинен и активен.',
      'Внутри assign_user_role никак не проверяется current_user.role.',
      'Любой пользователь может вызвать POST /api/v1/users/assign-role со своим user_id и new_role="admin".',
    ],
    explanation: {
      rootCause:
        'Эндпоинт /users/assign-role использует зависимость get_current_active_user без проверки роли администратора (и без валидации допустимых ролей).',
      exploitation:
        'Обычный пользователь отправляет {"user_id": <свой_id>, "new_role": "admin"} и повышает свои привилегии (Privilege Escalation).',
      fixCode: `def require_admin(current_user: User = Depends(get_current_active_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return current_user`,
      fixNotes:
        'Используйте зависимость Depends(require_admin) и ограничивайте new_role белым списком (Literal / Enum).',
      interviewChecklist: [
        'Заметить отсутствие проверки роли current_user в /users/assign-role',
        'Добавить Depends(require_admin) и Enum/whitelist для new_role',
      ],
    },
  },
  {
    id: 'js-bfla-express-approve-payout-03',
    title: 'Node.js (Express): Забытый middleware requireAdmin на ручке подтверждения выплаты',
    language: 'javascript',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['javascript', 'express', 'bfla', 'middleware'],
    isVulnerable: true,
    vulnerableLines: [11, 12],
    code: `const express = require("express");
const router = express.Router();
const { verifyJwt, requireAdmin } = require("../middleware/auth");
const billingService = require("../services/billing");

router.get("/admin/payouts", verifyJwt, requireAdmin, async (req, res) => {
  const payouts = await billingService.listAllPayouts();
  res.json(payouts);
});

router.post("/admin/payouts/:payoutId/approve", verifyJwt, async (req, res) => {
  const result = await billingService.approvePayout(req.params.payoutId, req.user.id);
  res.json(result);
});

module.exports = router;`,
    hints: [
      'Сравните цепочку middleware в GET /admin/payouts и POST /admin/payouts/:payoutId/approve.',
      'На POST-ручке забыли указать middleware requireAdmin!',
      'Вынесите router.use("/admin", verifyJwt, requireAdmin) на уровень группы маршрутов.',
    ],
    explanation: {
      rootCause:
        'На административном маршруте POST /admin/payouts/:payoutId/approve указан только verifyJwt, но пропущен requireAdmin.',
      exploitation:
        'Любой авторизованный пользователь может подтвердить выплату (approvePayout) по её ID.',
      fixCode: `router.use("/admin", verifyJwt, requireAdmin);
// или добавить requireAdmin вторым middleware в router.post(...)`,
      fixNotes:
        'Применяйте verifyJwt и requireAdmin централизованно ко всему префиксу /admin через router.use("/admin", verifyJwt, requireAdmin).',
      interviewChecklist: [
        'Найти пропущенный requireAdmin на POST /admin/payouts/:payoutId/approve',
        'Предложить централизованный router.use("/admin", verifyJwt, requireAdmin)',
      ],
    },
  },
  {
    id: 'java-bfla-spring-flush-cache-04',
    title: 'Java (Spring Boot): @PreAuthorize("isAuthenticated()") на уровне всего контроллера',
    language: 'java',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['java', 'spring-boot', 'bfla', 'preauthorize'],
    isVulnerable: true,
    vulnerableLines: [9, 23],
    code: `package com.example.platform.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/system")
@PreAuthorize("isAuthenticated()")
public class SystemMaintenanceController {

    private final CacheService cacheService;

    public SystemMaintenanceController(CacheService cacheService) {
        this.cacheService = cacheService;
    }

    @GetMapping("/health")
    public ResponseEntity<String> health() {
        return ResponseEntity.ok("OK");
    }

    @PostMapping("/cache/flush-all")
    public ResponseEntity<Void> flushAllCaches() {
        cacheService.evictAllRegions();
        return ResponseEntity.noContent().build();
    }
}`,
    hints: [
      'На классе висит аннотация @PreAuthorize("isAuthenticated()"). Достаточно ли её для flushAllCaches()?',
      'isAuthenticated() проверяет только факт входа, а не роль ADMIN / OPS.',
      'На метод flushAllCaches() необходимо повесить @PreAuthorize("hasRole(\'ADMIN\')").',
    ],
    explanation: {
      rootCause:
        'Аннотация @PreAuthorize("isAuthenticated()") на уровне контроллера разрешает любому авторизованному пользователю вызывать административный метод flushAllCaches().',
      exploitation:
        'Обычный пользователь отправляет POST /api/v1/system/cache/flush-all и вызывает деградацию производительности (DoS на БД) сбросом всех кешей.',
      fixCode: `@PostMapping("/cache/flush-all")
@PreAuthorize("hasRole('ADMIN')")
public ResponseEntity<Void> flushAllCaches() { ... }`,
      fixNotes:
        'Явно ограничивайте административные методы через @PreAuthorize("hasRole(\'ADMIN\')") (или выделяйте их в отдельный админ-контроллер).',
      interviewChecklist: [
        'Понимать, что @PreAuthorize("isAuthenticated()") не проверяет роль',
        'Добавить @PreAuthorize("hasRole(\'ADMIN\')") на flushAllCaches()',
      ],
    },
  },
  {
    id: 'cs-bfla-aspnet-export-csv-05',
    title: 'C# (ASP.NET Core): Атрибут [Authorize] без Roles на массовой выгрузке клиентов',
    language: 'csharp',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['csharp', 'aspnet', 'bfla', 'authorize'],
    isVulnerable: true,
    vulnerableLines: [6, 23],
    code: `using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/v1/customers")]
[Authorize]
public class CustomersController : ControllerBase
{
    private readonly ICustomerRepository _repo;

    public CustomersController(ICustomerRepository repo)
    {
        _repo = repo;
    }

    [HttpGet("profile")]
    public IActionResult GetOwnProfile()
    {
        var userId = User.FindFirst("sub")?.Value;
        return Ok(_repo.GetById(userId));
    }

    [HttpGet("export-csv")]
    public async Task<IActionResult> ExportAllCustomersCsv()
    {
        var csvBytes = await _repo.DumpAllCustomersCsvAsync();
        return File(csvBytes, "text/csv", "customers_full.csv");
    }
}`,
    hints: [
      'Атрибут [Authorize] на контроллере разрешает доступ любому авторизованному пользователю.',
      'Метод ExportAllCustomersCsv() выгружает базу ВСЕХ клиентов, но не имеет [Authorize(Roles = "Admin")].',
      'Любой клиент может скачать customers_full.csv (массовая утечка ПДн).',
    ],
    explanation: {
      rootCause:
        'Общий атрибут [Authorize] на уровне контроллера защищает GetOwnProfile(), но оставляет административный ExportAllCustomersCsv() доступным любому залогиненному пользователю.',
      exploitation:
        'Обычный покупатель вызывает GET /api/v1/customers/export-csv и скачивает CSV со всей базой клиентов.',
      fixCode: `[HttpGet("export-csv")]
[Authorize(Roles = "Admin,SupportLead")]
public async Task<IActionResult> ExportAllCustomersCsv() { ... }`,
      fixNotes:
        'Добавьте [Authorize(Roles = "...")] или [Authorize(Policy = "...")] на привилегированный action ExportAllCustomersCsv.',
      interviewChecklist: [
        'Различить [Authorize] и [Authorize(Roles = "...")]',
        'Ограничить ExportAllCustomersCsv административной ролью',
      ],
    },
  },
  {
    id: 'php-bfla-laravel-remove-member-06',
    title: 'PHP (Laravel): Проверка членства в организации без проверки роли внутри организации',
    language: 'php',
    category: 'bfla',
    difficulty: 'middle',
    tags: ['php', 'laravel', 'bfla', 'rbac'],
    isVulnerable: true,
    vulnerableLines: [16, 20],
    code: `<?php

namespace App\\Http\\Controllers;

use App\\Models\\Organization;
use App\\Models\\User;
use Illuminate\\Http\\Request;

class OrganizationMemberController extends Controller
{
    public function removeMember(Request $request, int $orgId, int $memberId)
    {
        $actor = $request->user();
        $org = Organization::findOrFail($orgId);

        if (!$org->members()->where('user_id', $actor->id)->exists()) {
            return response()->json(['error' => 'Not a member of organization'], 403);
        }

        $org->members()->detach($memberId);
        return response()->json(['status' => 'removed']);
    }
}`,
    hints: [
      'Контроллер честно проверяет, что $actor состоит в организации $org (нет межтенантного IDOR).',
      'Но проверяется ли роль $actor внутри организации (owner / admin vs обычный viewer/member)?',
      'Обычный участник организации может удалить владельца или любого другого коллегу!',
    ],
    explanation: {
      rootCause:
        'Проверяется только факт принадлежности к организации (exists()), но не проверяется функциональная роль участника (owner/admin) для операции удаления.',
      exploitation:
        'Рядовой сотрудник с ролью viewer/member вызывает removeMember и удаляет администраторов и владельца организации.',
      fixCode: `$membership = $org->members()->where('user_id', $actor->id)->first();
if (!$membership || !in_array($membership->pivot->role, ['owner', 'admin'], true)) {
    return response()->json(['error' => 'Forbidden'], 403);
}`,
      fixNotes:
        'Проверяйте не только членство в организации, но и роль/право на действие (через pivot-роль или Laravel Policy).',
      interviewChecklist: [
        'Увидеть, что exists() защищает от межтенантного доступа, но не от BFLA внутри тенанта',
        'Проверить роль actor внутри организации (owner/admin)',
      ],
    },
  },
  {
    id: 'python-bfla-django-delete-audit-07',
    title: 'Python (Django): Проверка is_staff только для GET при открытом DELETE',
    language: 'python',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['python', 'django', 'bfla', 'http-methods'],
    isVulnerable: true,
    vulnerableLines: [17, 18],
    code: `import json
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from .models import AuditLog

@login_required
@require_http_methods(["GET", "DELETE"])
def audit_logs_endpoint(request):
    if request.method == "GET":
        if not request.user.is_staff:
            return JsonResponse({"error": "Forbidden"}, status=403)
        logs = list(AuditLog.objects.values("id", "action", "created_at")[:100])
        return JsonResponse({"logs": logs})

    if request.method == "DELETE":
        AuditLog.objects.all().delete()
        return JsonResponse({"status": "cleared"})`,
    hints: [
      'В ветке GET проверяется request.user.is_staff.',
      'А в ветке DELETE?',
      'Любой авторизованный пользователь (@login_required) может отправить DELETE и удалить все AuditLog!',
    ],
    explanation: {
      rootCause:
        'Проверка прав request.user.is_staff размещена только внутри ветки GET, а ветка DELETE защищена лишь декоратором @login_required.',
      exploitation:
        'Обычный авторизованный пользователь отправляет DELETE-запрос и стирает весь журнал аудита безопасности.',
      fixCode: `if not request.user.is_staff:
    return JsonResponse({"error": "Forbidden"}, status=403)
# вынести проверку до ветвления GET/DELETE (и для DELETE требовать is_superuser)`,
      fixNotes:
        'Выносите проверку прав доступа (is_staff / is_superuser / @permission_required) до ветвления по HTTP-методам.',
      interviewChecklist: [
        'Найти незащищённую ветку DELETE',
        'Вынести проверку прав до if request.method == ...',
      ],
    },
  },
  {
    id: 'ts-bfla-graphql-ratelimit-08',
    title: 'TypeScript (GraphQL / Apollo): Мутация изменения глобального лимита без проверки роли',
    language: 'javascript',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['typescript', 'graphql', 'apollo', 'bfla'],
    isVulnerable: true,
    vulnerableLines: [5, 12],
    code: `import { GraphQLError } from "graphql";

export const resolvers = {
  Mutation: {
    updateGlobalRateLimit: async (_: unknown, args: { rpm: number }, context: AppContext) => {
      if (!context.user) {
        throw new GraphQLError("Authentication required", {
          extensions: { code: "UNAUTHENTICATED" },
        });
      }

      await context.configRepo.set("global_rate_limit_rpm", args.rpm);
      return { success: true, rpm: args.rpm };
    },
  },
};`,
    hints: [
      'В резолвере мутации updateGlobalRateLimit проверяется if (!context.user).',
      'Но не проверяется роль пользователя (context.user.role).',
      'Любой залогиненный пользователь может выставить global_rate_limit_rpm = 1 и положить всю платформу (DoS).',
    ],
    explanation: {
      rootCause:
        'GraphQL-мутация updateGlobalRateLimit проверяет только аутентификацию (!context.user), но не проверяет административную роль.',
      exploitation:
        'Любой пользователь вызывает мутацию updateGlobalRateLimit(rpm: 1) и парализует работу API.',
      fixCode: `if (context.user.role !== "ADMIN") {
  throw new GraphQLError("Forbidden", { extensions: { code: "FORBIDDEN" } });
}`,
      fixNotes:
        'Проверяйте роль/права в начале каждого GraphQL-резолвера (или через auth-директиву / shield middleware).',
      interviewChecklist: [
        'Увидеть проверку только !context.user в административной мутации',
        'Добавить проверку роли ADMIN (FORBIDDEN)',
      ],
    },
  },
  {
    id: 'go-bfla-gateway-header-09',
    title: 'Go (net/http): Доверие клиентскому заголовку X-Gateway-User-Role без изоляции',
    language: 'go',
    category: 'bfla',
    difficulty: 'middle',
    tags: ['go', 'net/http', 'header-spoofing', 'bfla'],
    isVulnerable: true,
    vulnerableLines: [14, 15],
    code: `package api

import (
	"encoding/json"
	"net/http"
)

func SuspendTenantHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	gatewayRole := r.Header.Get("X-Gateway-User-Role")
	if gatewayRole != "superadmin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	var req struct {
		TenantID string \`json:"tenant_id"\`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	suspendTenant(req.TenantID)
	w.WriteHeader(http.StatusOK)
}`,
    hints: [
      'Откуда сервис берёт роль пользователя для критичной операции suspendTenant?',
      'Заголовок X-Gateway-User-Role берётся прямо из входящего HTTP-запроса без криптографической проверки.',
      'Если сервис доступен напрямую (внутри сети/пода или при ошибке очистки заголовка на шлюзе), любой может подделать X-Gateway-User-Role: superadmin.',
    ],
    explanation: {
      rootCause:
        'Сервис слепо доверяет незащищённому HTTP-заголовку X-Gateway-User-Role вместо криптографической проверки подписанного токена (JWT / mTLS).',
      exploitation:
        'При обращении в обход API-шлюза (или при отсутствии принудительной перезаписи заголовка на прокси) атакующий передаёт X-Gateway-User-Role: superadmin и блокирует любого тенанта.',
      fixCode: `// Проверять подписанный внутренний JWT / mTLS-идентификацию от шлюза, а не сырой заголовок X-Gateway-User-Role`,
      fixNotes:
        'Используйте Zero-Trust авторизацию на самом сервисе (проверка подписанного JWT с ролью, mTLS, HMAC-подпись контекста от шлюза), а не сырые заголовки.',
      interviewChecklist: [
        'Указать на опасность доверия сырому заголовку X-Gateway-User-Role',
        'Предложить проверку подписанного JWT / mTLS на уровне микросервиса',
      ],
    },
  },
  {
    id: 'ts-bfla-react-frontend-only-10',
    title: 'TypeScript (React): Скрытие кнопки в UI как единственная защита админ-эндпоинта',
    language: 'javascript',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['typescript', 'react', 'frontend-auth', 'bfla'],
    isVulnerable: true,
    vulnerableLines: [13, 18],
    code: `import React from "react";

interface User {
  id: string;
  email: string;
  role: "user" | "admin";
}

export const UserManagementToolbar: React.FC<{ currentUser: User; targetUserId: string }> = ({
  currentUser,
  targetUserId,
}) => {
  if (currentUser.role !== "admin") {
    return null;
  }

  const handlePromote = async () => {
    await fetch(\`/api/v1/users/\${targetUserId}/promote\`, {
      method: "POST",
      headers: {
        Authorization: \`Bearer \${localStorage.getItem("access_token")}\`,
        "Content-Type": "application/json",
      },
    });
  };

  return <button onClick={handlePromote}>Promote to Admin</button>;
};`,
    hints: [
      'В React-компоненте есть проверка if (currentUser.role !== "admin") return null;.',
      'Скрывает ли это сам эндпоинт POST /api/v1/users/:id/promote от прямого вызова через curl?',
      'Проверка ролей на фронтенде — только UX; авторизация должна быть на бэкенде (плюс хранение access_token в localStorage уязвимо к XSS).',
    ],
    explanation: {
      rootCause:
        'Ограничение видимости кнопки в React не защищает серверный API: если бэкенд полагается на то, что обычный пользователь не видит кнопку в UI, эндпоинт /promote остаётся открытым (BFLA).',
      exploitation:
        'Злоумышленник смотрит URL в JS-бандле и напрямую вызывает POST /api/v1/users/{id}/promote со своим токеном.',
      fixCode: `// На бэкенде: обязательная проверка роли admin (RBAC) на POST /api/v1/users/:id/promote
// На фронтенде: воспринимать проверку currentUser.role только как UX-скрытие UI`,
      fixNotes:
        'Авторизация и проверка ролей должны принудительно выполняться на сервере (бэкенде) для каждого эндпоинта; UI-проверка служит только для интерфейса.',
      interviewChecklist: [
        'Пояснить, что скрытие кнопки в React не является контролем доступа',
        'Указать на необходимость серверного RBAC на /promote',
      ],
    },
  },
  {
    id: 'python-bfla-nginx-flask-trailing-slash-11',
    title: 'Nginx + Python (Flask): Обход ACL на API-шлюзе через завершающий слеш /',
    language: 'python',
    category: 'bfla',
    difficulty: 'senior',
    tags: ['python', 'flask', 'nginx', 'bfla', 'path-normalization'],
    isVulnerable: true,
    vulnerableLines: [2, 19, 22],
    code: `# nginx.conf
location = /api/v1/admin/users {
    allow 10.0.0.0/8;
    deny all;
    proxy_pass http://flask_backend;
}

location /api/v1/ {
    proxy_pass http://flask_backend;
}

# app.py
from flask import Flask, jsonify
from flask_jwt_extended import jwt_required

app = Flask(__name__)

@app.route("/api/v1/admin/users", methods=["GET"])
@app.route("/api/v1/admin/users/", methods=["GET"])
@jwt_required()
def list_all_users():
    return jsonify(UserService.get_all_users_with_emails())`,
    hints: [
      'Сравните правило Nginx location = /api/v1/admin/users и маршруты в Flask app.py.',
      'location = ... в Nginx требует точного совпадения без завершающего слеша!',
      'Запрос GET /api/v1/admin/users/ попадёт в общий location /api/v1/ (минуя allow/deny), а Flask примет его и вернёт всех пользователей (@jwt_required не проверяет роль admin)!',
    ],
    explanation: {
      rootCause:
        'Несогласованность маршрутизации между Nginx (точное совпадение location = /api/v1/admin/users) и Flask (@app.route("/api/v1/admin/users/")) в сочетании с отсутствием проверки роли admin в самом Flask.',
      exploitation:
        'Любой авторизованный пользователь запрашивает GET /api/v1/admin/users/ — Nginx пропускает его через location /api/v1/, а Flask отдаёт список всех пользователей.',
      fixCode: `# В Nginx: location ^~ /api/v1/admin/ { allow 10.0.0.0/8; deny all; ... }
# В Flask: обязательная проверка роли admin внутри list_all_users() (Defense in Depth)`,
      fixNotes:
        'Проверяйте роли непосредственно в коде приложения (не полагайтесь только на ACL в Nginx) и используйте префиксные правила location ^~ /api/v1/admin/.',
      interviewChecklist: [
        'Найти расхождение Nginx location = /api/v1/admin/users vs Flask .../users/',
        'Указать на отсутствие проверки роли в Flask (@jwt_required недостаточно)',
      ],
    },
  },
  {
    id: 'js-bfla-express-method-only-12',
    title: 'JavaScript (Express middleware): Проверка роли только для GET при открытом DELETE',
    language: 'javascript',
    category: 'bfla',
    difficulty: 'middle',
    tags: ['javascript', 'express', 'bfla', 'http-methods'],
    isVulnerable: true,
    vulnerableLines: [7, 19],
    code: `const express = require("express");
const app = express();

app.use(authenticateToken);

app.use((req, res, next) => {
  if (req.path.startsWith("/api/v1/staff") && req.method === "GET") {
    if (req.user.role !== "staff" && req.user.role !== "admin") {
      return res.status(403).json({ error: "Staff access required" });
    }
  }
  next();
});

app.get("/api/v1/staff/tickets", (req, res) => {
  res.json(ticketStore.listAll());
});

app.delete("/api/v1/staff/tickets/:id", (req, res) => {
  ticketStore.deleteById(req.params.id);
  res.sendStatus(204);
});`,
    hints: [
      'Посмотрите на условие в middleware: req.path.startsWith("/api/v1/staff") && req.method === "GET".',
      'Что будет, если обычный пользователь отправит DELETE /api/v1/staff/tickets/123?',
      'Middleware пропустит запрос (т.к. метод DELETE != GET), и тикет удалится! (Плюс path без нормализации можно обойти через /api/v1/../api/v1/staff).',
    ],
    explanation: {
      rootCause:
        'Middleware проверяет роль staff/admin только при req.method === "GET", оставляя маршрут DELETE /api/v1/staff/tickets/:id доступным любому пользователю.',
      exploitation:
        'Обычный пользователь отправляет DELETE /api/v1/staff/tickets/123 и удаляет любые тикеты поддержки.',
      fixCode: `app.use("/api/v1/staff", (req, res, next) => {
  if (req.user.role !== "staff" && req.user.role !== "admin") {
    return res.status(403).json({ error: "Staff access required" });
  }
  next();
});`,
      fixNotes:
        'Уберите фильтр && req.method === "GET" и привязывайте middleware авторизации ко всем методам префикса /api/v1/staff.',
      interviewChecklist: [
        'Найти условие && req.method === "GET" в authz middleware',
        'Убрать ограничение по методу и защитить все методы /api/v1/staff',
      ],
    },
  },
  {
    id: 'kotlin-bfla-ktor-disable-2fa-13',
    title: 'Kotlin (Ktor - Mobile BFF): Отключение 2FA любого аккаунта без проверки роли или владельца',
    language: 'kotlin',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['kotlin', 'ktor', 'bfla', '2fa'],
    isVulnerable: true,
    vulnerableLines: [13, 20],
    code: `package com.example.mobileapi.routes

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

fun Route.mobileSecurityRoutes(accountService: AccountService) {
    authenticate("mobile-jwt") {
        delete("/api/mobile/v1/accounts/{targetId}/2fa") {
            val principal = call.principal<JWTPrincipal>()
                ?: return@delete call.respond(HttpStatusCode.Unauthorized)

            val targetId = call.parameters["targetId"]
                ?: return@delete call.respond(HttpStatusCode.BadRequest)

            accountService.disableTwoFactor(targetId)
            call.respond(HttpStatusCode.OK, mapOf("2fa_enabled" to false))
        }
    }
}`,
    hints: [
      'authenticate("mobile-jwt") проверяет валидность JWT. А кто может отключить 2FA для {targetId}?',
      'principal.subject и роль из JWT вообще не сверяются с targetId!',
      'Любой пользователь мобильного приложения может отключить 2FA любому другому аккаунту.',
    ],
    explanation: {
      rootCause:
        'Роут DELETE /api/mobile/v1/accounts/{targetId}/2fa проверяет только наличие JWT, не проверяя ни роль поддержки/администратора, ни совпадение principal.subject == targetId.',
      exploitation:
        'Авторизованный пользователь отправляет DELETE с чужим targetId и отключает двухфакторную аутентификацию жертвы.',
      fixCode: `val callerId = principal.subject
val isAdmin = principal.payload.getClaim("role").asString() == "admin"
if (callerId != targetId && !isAdmin) {
    return@delete call.respond(HttpStatusCode.Forbidden)
}`,
      fixNotes:
        'Проверяйте права администратора или совпадение callerId == targetId (и требуйте повторного подтверждения паролем/OTP для отключения 2FA).',
      interviewChecklist: [
        'Заметить отсутствие проверки роли и callerId в Ktor-роуте',
        'Добавить проверку прав доступа до disableTwoFactor(targetId)',
      ],
    },
  },
  {
    id: 'swift-bfla-ios-client-check-14',
    title: 'Swift (iOS): Проверка флага isModerator только на клиенте перед запросом к API',
    language: 'swift',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['swift', 'ios', 'client-auth', 'bfla'],
    isVulnerable: true,
    vulnerableLines: [13, 17],
    code: `import Foundation

final class ModerationViewModel: ObservableObject {
    private let session: UserSession
    private let apiClient: APIClient

    init(session: UserSession, apiClient: APIClient) {
        self.session = session
        self.apiClient = apiClient
    }

    func banUser(userId: String) async throws {
        guard session.currentUser?.isModerator == true else {
            return
        }

        var request = URLRequest(url: URL(string: "https://api.example.com/v1/moderation/ban")!)
        request.httpMethod = "POST"
        request.setValue("Bearer \\(session.accessToken)", forHTTPHeaderField: "Authorization")
        request.httpBody = try JSONEncoder().encode(["target_user_id": userId])

        _ = try await apiClient.send(request)
    }
}`,
    hints: [
      'В iOS-приложении есть guard session.currentUser?.isModerator == true.',
      'Надежна ли клиентская проверка в мобильном приложении?',
      'Атакующий может перехватить запрос через прокси или декомпилировать бинарник и вызвать /v1/moderation/ban напрямую (если на сервере нет проверки роли, это BFLA).',
    ],
    explanation: {
      rootCause:
        'Полагаться на проверку isModerator на клиенте (в iOS-приложении) небезопасно: клиентский код и запросы полностью контролируются пользователем.',
      exploitation:
        'Злоумышленник извлекает эндпоинт /v1/moderation/ban из бинарника iOS-приложения и вызывает его напрямую через curl/Burp Suite со своим accessToken.',
      fixCode: `// Авторизация и проверка роли модератора должна выполняться на сервере (бэкенде) для /v1/moderation/ban`,
      fixNotes:
        'Сервер обязан самостоятельно проверять роль модератора по токену/БД на эндпоинте /v1/moderation/ban; клиентский guard — только UX.',
      interviewChecklist: [
        'Пояснить, что клиентская проверка в мобильном приложении легко обходится',
        'Требовать принудительный RBAC на сервере',
      ],
    },
  },
  {
    id: 'swift-bfla-vapor-approve-refund-15',
    title: 'Swift (Vapor): Одобрение возврата средств обычным пользователем',
    language: 'swift',
    category: 'bfla',
    difficulty: 'middle',
    tags: ['swift', 'vapor', 'bfla'],
    isVulnerable: true,
    vulnerableLines: [13, 19],
    code: `import Vapor

func routes(_ app: Application) throws {
    let protected = app.grouped(UserBearerAuthenticator(), User.guardMiddleware())

    protected.get("api", "v1", "orders") { req async throws -> [Order] in
        let user = try req.auth.require(User.self)
        return try await Order.query(on: req.db)
            .filter(\\.\\$userID == user.requireID())
            .all()
    }

    protected.post("api", "v1", "refunds", ":refundID", "approve") { req async throws -> HTTPStatus in
        _ = try req.auth.require(User.self)
        guard let refundID = req.parameters.get("refundID", as: UUID.self),
              let refund = try await Refund.find(refundID, on: req.db) else {
            throw Abort(.notFound)
        }
        refund.status = "approved"
        try await refund.save(on: req.db)
        return .ok
    }
}`,
    hints: [
      'Маршруты сгруппированы под UserBearerAuthenticator() и User.guardMiddleware().',
      'Посмотрите на второй роут: POST /api/v1/refunds/:refundID/approve.',
      '_ = try req.auth.require(User.self) проверяет только аутентификацию, но не роль администратора/финансиста!',
    ],
    explanation: {
      rootCause:
        'Групповой middleware проверяет только аутентификацию User, но не роль оператора/администратора на финансовой ручке одобрения возврата.',
      exploitation:
        'Любой авторизованный пользователь вызывает POST /api/v1/refunds/{id}/approve и одобряет возврат средств самому себе.',
      fixCode: `let user = try req.auth.require(User.self)
guard user.role == .financeAdmin else { throw Abort(.forbidden) }`,
      fixNotes:
        'Добавьте middleware проверки роли (или guard user.role == .financeAdmin) для административных маршрутов в Vapor.',
      interviewChecklist: [
        'Найти _ = try req.auth.require(User.self) без проверки роли',
        'Добавить проверку роли или отдельный AdminRoleMiddleware',
      ],
    },
  },
  {
    id: 'go-bfla-grpc-interceptor-16',
    title: 'Go (gRPC Interceptor): Аутентификация без проверки прав на вызываемый метод',
    language: 'go',
    category: 'bfla',
    difficulty: 'middle',
    tags: ['go', 'grpc', 'interceptor', 'bfla'],
    isVulnerable: true,
    vulnerableLines: [29, 30],
    code: `package rpc

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func AuthUnaryInterceptor(verifier TokenVerifier) grpc.UnaryServerInterceptor {
	return func(
		ctx context.Context,
		req interface{},
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (interface{}, error) {
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok || len(md.Get("authorization")) == 0 {
			return nil, status.Error(codes.Unauthenticated, "missing token")
		}

		claims, err := verifier.Verify(md.Get("authorization")[0])
		if err != nil {
			return nil, status.Error(codes.Unauthenticated, "invalid token")
		}

		ctx = context.WithValue(ctx, "user_id", claims.Subject)
		return handler(ctx, req)
	}
}`,
    hints: [
      'Интерсептор проверяет токен и кладёт user_id в контекст.',
      'Передаются ли в контекст роли/scopes или проверяется ли info.FullMethod?',
      'Если в том же gRPC-сервере есть административные RPC-методы, любой валидный токен получит к ним доступ без проверки прав на info.FullMethod!',
    ],
    explanation: {
      rootCause:
        'AuthUnaryInterceptor выполняет только аутентификацию и пробрасывает user_id, не проверяя права/роли для вызываемого RPC-метода (info.FullMethod) и не передавая роли в контекст.',
      exploitation:
        'Клиент с обычным токеном вызывает привилегированный gRPC-метод (например, /admin.AdminService/DeleteAll), минуя авторизацию.',
      fixCode: `// Передавать claims.Roles в контекст и проверять матрицу прав по info.FullMethod:
if !authorizer.CanCall(claims.Roles, info.FullMethod) {
	return nil, status.Error(codes.PermissionDenied, "insufficient permissions")
}`,
      fixNotes:
        'Реализуйте авторизационный интерсептор (или проверку внутри каждого RPC-метода) по таблице соответствия ролей и info.FullMethod с возвратом codes.PermissionDenied.',
      interviewChecklist: [
        'Отметить, что AuthUnaryInterceptor делает только AuthN, но не AuthZ по info.FullMethod',
        'Добавить RBAC-интерсептор с codes.PermissionDenied',
      ],
    },
  },
  {
    id: 'rust-bfla-actix-feature-flag-17',
    title: 'Rust (Actix-web): Изменение внутренних feature-флагов без проверки роли',
    language: 'rust',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['rust', 'actix-web', 'bfla'],
    isVulnerable: true,
    vulnerableLines: [16, 17],
    code: `use actix_web::{post, web, HttpResponse, Responder};
use serde::Deserialize;

#[derive(Deserialize)]
pub struct FeatureFlagPayload {
    pub key: String,
    pub enabled: bool,
}

#[post("/api/v1/internal/feature-flags")]
pub async fn set_feature_flag(
    user: AuthenticatedUser,
    payload: web::Json<FeatureFlagPayload>,
    store: web::Data<FlagStore>,
) -> impl Responder {
    let _ = user.user_id;
    store.update(&payload.key, payload.enabled).await;
    HttpResponse::Ok().finish()
}`,
    hints: [
      'Экстрактор AuthenticatedUser подтверждает, что пользователь вошёл в систему.',
      'Обратите внимание на строку let _ = user.user_id; — проверяются ли права на изменение feature-флагов?',
      'Нужен специализированный экстрактор AdminUser (или проверка роли в handler).',
    ],
    explanation: {
      rootCause:
        'Эндпоинт /api/v1/internal/feature-flags принимает любого AuthenticatedUser и игнорирует его роль (let _ = user.user_id;).',
      exploitation:
        'Любой авторизованный пользователь включает или отключает произвольные feature-флаги на всей платформе.',
      fixCode: `pub async fn set_feature_flag(
    admin: AdminUser, // экстрактор, проверяющий роль Admin и возвращающий 403 Forbidden
    payload: web::Json<FeatureFlagPayload>,
    store: web::Data<FlagStore>,
) -> impl Responder { ... }`,
      fixNotes:
        'Используйте типобезопасный экстрактор AdminUser в Actix-web, который проверяет роль администратора и возвращает 403 Forbidden.',
      interviewChecklist: [
        'Найти let _ = user.user_id; на административной ручке',
        'Заменить экстрактор AuthenticatedUser на AdminUser',
      ],
    },
  },
  {
    id: 'cpp-bfla-grpc-maintenance-18',
    title: 'C++ (gRPC Microservice): Переключение режима обслуживания любым валидным сервисным токеном',
    language: 'cpp',
    category: 'bfla',
    difficulty: 'middle',
    tags: ['cpp', 'grpc', 'bfla', 'service-auth'],
    isVulnerable: true,
    vulnerableLines: [11, 15],
    code: `#include <grpcpp/grpcpp.h>
#include "admin_control.grpc.pb.h"

class AdminControlServiceImpl final : public admin::AdminControl::Service {
public:
    grpc::Status SetMaintenanceMode(
        grpc::ServerContext* context,
        const admin::MaintenanceRequest* request,
        admin::MaintenanceResponse* response) override {
        CallerIdentity caller;
        if (!VerifyServiceToken(context, &caller)) {
            return grpc::Status(grpc::StatusCode::UNAUTHENTICATED, "Invalid service token");
        }

        system_state_->SetMaintenance(request->enabled());
        response->set_active(request->enabled());
        return grpc::Status::OK;
    }

private:
    SystemState* system_state_;
};`,
    hints: [
      'VerifyServiceToken(context, &caller) заполняет структуру caller и проверяет подпись токена.',
      'Проверяется ли дальше, какой именно сервис или роль (caller.HasScope / caller.service_name) вызывает SetMaintenanceMode?',
      'Любой скомпрометированный или второстепенный микросервис может перевести систему в режим обслуживания (DoS).',
    ],
    explanation: {
      rootCause:
        'Метод SetMaintenanceMode проверяет только валидность сервисного токена (UNAUTHENTICATED), но не проверяет полномочия caller для административной операции.',
      exploitation:
        'Любой клиент или второстепенный сервис с валидным токеном вызывает SetMaintenanceMode(enabled=true) и останавливает работу системы.',
      fixCode: `if (!caller.HasPermission("system:maintenance")) {
    return grpc::Status(grpc::StatusCode::PERMISSION_DENIED, "Insufficient scope");
}`,
      fixNotes:
        'После VerifyServiceToken обязательно проверяйте права/скоупы caller (PERMISSION_DENIED при отсутствии прав на конкретный RPC).',
      interviewChecklist: [
        'Увидеть проверку только VerifyServiceToken без проверки прав caller',
        'Добавить проверку скоупа/роли с возвратом StatusCode::PERMISSION_DENIED',
      ],
    },
  },
  {
    id: 'c-bfla-embedded-factory-reset-19',
    title: 'C (Embedded HTTP Daemon): Сброс к заводским настройкам без проверки уровня привилегий',
    language: 'c',
    category: 'bfla',
    difficulty: 'junior',
    tags: ['c', 'embedded', 'bfla'],
    isVulnerable: true,
    vulnerableLines: [18, 19],
    code: `#include <string.h>
#include "httpd.h"
#include "session.h"
#include "system_ops.h"

void handle_management_request(http_request_t *req, http_response_t *res) {
    session_t *sess = session_lookup(req->session_cookie);
    if (sess == NULL || !sess->is_authenticated) {
        http_send_status(res, 401);
        return;
    }

    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/cgi-bin/status") == 0) {
        http_send_json(res, 200, get_device_status_json());
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/cgi-bin/factory_reset") == 0) {
        trigger_factory_reset();
        http_send_status(res, 202);
        return;
    }

    http_send_status(res, 404);
}`,
    hints: [
      'Демон проверяет sess->is_authenticated, а затем обрабатывает /cgi-bin/status и /cgi-bin/factory_reset.',
      'Проверяется ли уровень привилегий сессии (например, sess->role == ROLE_ADMIN) перед trigger_factory_reset()?',
      'Обычный пользователь (read-only / operator) может вызвать factory_reset.',
    ],
    explanation: {
      rootCause:
        'Обработчик проверяет только sess->is_authenticated, позволяя непривилегированным пользователям вызывать критическую операцию POST /cgi-bin/factory_reset.',
      exploitation:
        'Пользователь с правами только на просмотр статуса отправляет POST /cgi-bin/factory_reset и сбрасывает устройство.',
      fixCode: `if (sess->role != ROLE_ADMIN) {
    http_send_status(res, 403);
    return;
}`,
      fixNotes:
        'Проверяйте роль/уровень доступа сессии (sess->role == ROLE_ADMIN) перед выполнением привилегированных команд управления.',
      interviewChecklist: [
        'Найти отсутствие проверки роли (403) перед trigger_factory_reset()',
        'Добавить проверку sess->role == ROLE_ADMIN',
      ],
    },
  },
  {
    id: 'python-bfla-websocket-ban-20',
    title: 'Python (WebSocket RPC): Вызов административного action в WebSocket без проверки роли',
    language: 'python',
    category: 'bfla',
    difficulty: 'middle',
    tags: ['python', 'fastapi', 'websocket', 'bfla'],
    isVulnerable: true,
    vulnerableLines: [22, 23],
    code: `import json
from fastapi import FastAPI, WebSocket, WebSocketDisconnect

app = FastAPI()

@app.websocket("/ws/control")
async def control_socket(websocket: WebSocket):
    token = websocket.query_params.get("token")
    user = await authenticate_ws_token(token)
    if not user:
        await websocket.close(code=4401)
        return

    await websocket.accept()
    try:
        while True:
            raw = await websocket.receive_text()
            msg = json.loads(raw)
            action = msg.get("action")

            if action == "send_message":
                await chat_hub.broadcast(user.id, msg["channel"], msg["text"])
            elif action == "ban_member":
                await chat_hub.ban_user_globally(msg["target_user_id"])
    except WebSocketDisconnect:
        await chat_hub.disconnect(user.id)`,
    hints: [
      'Аутентификация в WebSocket выполняется один раз при подключении (authenticate_ws_token).',
      'Посмотрите на диспетчер сообщений внутри while True: if action == ...',
      'Для action == "ban_member" не проверяется, является ли user модератором или администратором!',
    ],
    explanation: {
      rootCause:
        'В WebSocket RPC-диспетчере проверяется только аутентификация при рукопожатии, а привилегированный action "ban_member" выполняется без проверки роли пользователя.',
      exploitation:
        'Обычный участник чата отправляет в WebSocket JSON {"action": "ban_member", "target_user_id": 1} и глобально блокирует других пользователей.',
      fixCode: `elif action == "ban_member":
    if not user.is_moderator:
        await websocket.send_json({"error": "Forbidden"})
        continue
    await chat_hub.ban_user_globally(msg["target_user_id"])`,
      fixNotes:
        'Авторизацию необходимо проверять для каждого отдельного action/сообщения внутри WebSocket-диспетчера (а не только при подключении).',
      interviewChecklist: [
        'Понимать, что аутентификации при WS handshake недостаточно для авторизации отдельных RPC-действий',
        'Добавить проверку user.is_moderator в ветку action == "ban_member"',
      ],
    },
  },
]

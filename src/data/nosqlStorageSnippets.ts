import type { Snippet } from '../types/domain'

export const NOSQL_STORAGE_SNIPPETS: Snippet[] = [
  {
    id: 'python-nosql-mongo-login-operators-01',
    title: 'Python (FastAPI / PyMongo): Подстановка невалидированного JSON-тела в find_one при логине',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'junior',
    tags: ['python', 'mongodb', 'pymongo', 'nosql-injection', 'auth-bypass'],
    isVulnerable: true,
    vulnerableLines: [10, 11, 12],
    code: `from fastapi import FastAPI, HTTPException, Request
from pymongo import MongoClient

app = FastAPI()
db = MongoClient("mongodb://mongo.internal:27017")["app"]

@app.post("/api/v1/login")
async def login(request: Request):
    body = await request.json()
    user = db.users.find_one({
        "email": body.get("email"),
        "password": body.get("password"),
    })
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"user_id": str(user["_id"]), "role": user["role"]} `,
    hints: [
      'Что вернёт body.get("password"), если клиент отправит JSON-объект {"password": {"$ne": ""}} вместо строки?',
      'PyMongo передаст словарь {"$ne": ""} в фильтр find_one как оператор MongoDB.',
      'Это позволяет войти в аккаунт без знания пароля (Authentication Bypass), а также перебирать символы через $regex.',
    ],
    explanation: {
      rootCause:
        'Невалидированный JSON из request.json() напрямую передаётся в фильтр find_one(). Поля email и password не проверены на тип str, поэтому клиент может передать объекты с операторами MongoDB ($ne, $gt, $regex).',
      exploitation:
        'Запрос {"email": "admin@corp.local", "password": {"$ne": ""}} вернёт запись администратора без знания пароля. Кроме того, хранение и сравнение пароля в открытом виде в БД также является грубой ошибкой.',
      fixCode: `from pydantic import BaseModel, EmailStr

class LoginRequest(BaseModel):
    email: EmailStr
    password: str

@app.post("/api/v1/login")
async def login(payload: LoginRequest):
    user = db.users.find_one({"email": payload.email})
    # Далее проверять хеш пароля (argon2/bcrypt) в коде приложения, а не в запросе MongoDB.`,
      fixNotes:
        'Используйте строгую Pydantic-схему (гарантирующую тип str) и никогда не сравнивайте пароль в фильтре БД — ищите пользователя только по email и проверяйте хеш пароля в приложении.',
      interviewChecklist: [
        'Показать обход авторизации через {"$ne": ""} или {"$regex": "^a"}',
        'Указать на необходимость строгой типизации входных данных (Pydantic str)',
        'Отметить, что пароль должен проверяться по хешу в коде, а не в find_one',
      ],
    },
  },
  {
    id: 'js-nosql-mongoose-query-operators-02',
    title: 'Node.js (Express / Mongoose): Передача req.query напрямую в Order.find',
    language: 'javascript',
    category: 'nosql-storage',
    difficulty: 'junior',
    tags: ['javascript', 'express', 'mongoose', 'mongodb', 'nosql-injection'],
    isVulnerable: true,
    vulnerableLines: [8, 9],
    code: `const express = require("express");
const Order = require("./models/Order");

const router = express.Router();

router.get("/api/orders", async (req, res) => {
  const orders = await Order.find({
    status: req.query.status,
    department: req.query.department,
  }).limit(50);

  res.json({ items: orders });
});`,
    hints: [
      'Во что Express (библиотека qs) парсит query-параметры вида ?department[$ne]=sales?',
      'req.query.department становится объектом { "$ne": "sales" }.',
      'Передача req.query.* без проверки typeof === "string" позволяет подменять операторы фильтрации.',
    ],
    explanation: {
      rootCause:
        'Парсер query-строки qs в Express преобразует вложенные параметры (?status[$ne]=cancelled) в JS-объекты, которые Mongoose интерпретирует как операторы MongoDB.',
      exploitation:
        'Запрос GET /api/orders?department[$ne]=public&status[$regex]=.* позволяет обойти ожидаемый фильтр департамента и извлечь заказы других подразделений или вызывать ReDoS через $regex.',
      fixCode: `router.get("/api/orders", async (req, res) => {
  const status = typeof req.query.status === "string" ? req.query.status : "";
  const department = typeof req.query.department === "string" ? req.query.department : "";
  const orders = await Order.find({ status, department }).limit(50);
  res.json({ items: orders });
});`,
      fixNotes:
        'Явно проверяйте typeof === "string" (или валидируйте через zod/joi) для каждого поля из req.query / req.body перед передачей в Mongoose.',
      interviewChecklist: [
        'Знать поведение Express qs-парсера для параметров со скобками [$ne]',
        'Проверить тип (typeof === "string") или применить схему валидации (zod)',
      ],
    },
  },
  {
    id: 'python-nosql-mongo-where-js-injection-03',
    title: 'Python (PyMongo): Динамическая сборка JavaScript-выражения в операторе $where',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'middle',
    tags: ['python', 'mongodb', 'nosql-injection', '$where'],
    isVulnerable: true,
    vulnerableLines: [6, 7],
    code: `from pymongo import MongoClient

db = MongoClient("mongodb://mongo.internal:27017")["catalog"]

def search_products(category: str, min_stock: int):
    js_condition = f"this.category == '{category}' && this.stock >= {min_stock}"
    cursor = db.products.find({"$where": js_condition})
    return list(cursor)`,
    hints: [
      'Что исполняет оператор $where внутри сервера MongoDB?',
      '$where запускает JavaScript-движок для каждого документа коллекции.',
      'Конкатенация category в строковый JS-шаблон даёт классическую NoSQL/JS-инъекцию (чтение скрытых полей через boolean/time-based слепую инъекцию и DoS).',
    ],
    explanation: {
      rootCause:
        'Параметр category интерполируется в строку JavaScript-кода внутри оператора $where без экранирования и без использования обычных операторов запроса MongoDB.',
      exploitation:
        'Передав category = "\' || sleep(5000) || \'" или "\' || (this.secret_flag && this.secret_flag.startsWith(\'a\')) || \'", атакующий извлекает скрытые поля посимвольно (blind NoSQL injection) или кладёт БД (DoS).',
      fixCode: `def search_products(category: str, min_stock: int):
    cursor = db.products.find({
        "category": str(category),
        "stock": {"$gte": int(min_stock)},
    })
    return list(cursor)`,
      fixNotes:
        'Полностью откажитесь от $where (в современных инсталляциях MongoDB его вообще отключают флагом --noscripting) и используйте стандартные декларативные операторы вроде $gte.',
      interviewChecklist: [
        'Объяснить, что $where исполняет JS на стороне MongoDB для каждого документа',
        'Показать blind exfiltration и DoS через инъекцию в js_condition',
        'Заменить $where на стандартный фильтр {"category": ..., "stock": {"$gte": ...}}',
      ],
    },
  },
  {
    id: 'js-nosql-mongo-aggregate-match-spread-04',
    title: 'Node.js (MongoDB): Слияние пользовательского customFilters в $match через spread',
    language: 'javascript',
    category: 'nosql-storage',
    difficulty: 'middle',
    tags: ['javascript', 'mongodb', 'aggregation', 'nosql-injection', 'idor'],
    isVulnerable: true,
    vulnerableLines: [8],
    code: `const { MongoClient } = require("mongodb");

async function getTenantMetrics(db, tenantId, customFilters) {
  const pipeline = [
    {
      $match: {
        tenantId: tenantId,
        ...customFilters,
      },
    },
    {
      $group: {
        _id: "$eventType",
        total: { $sum: 1 },
      },
    },
  ];
  return db.collection("events").aggregate(pipeline).toArray();
}`,
    hints: [
      'Что произойдёт, если в объекте customFilters присутствует ключ "tenantId"?',
      'Поскольку ...customFilters стоит ПОСЛЕ tenantId: tenantId, он перезапишет tenantId!',
      'Также customFilters может содержать $where, $expr или операторы вроде $ne.',
    ],
    explanation: {
      rootCause:
        'Spread-оператор ...customFilters стоит после tenantId и без фильтрации ключей позволяет перезаписать обязательный фильтр изоляции тенанта (tenantId), а также внедрить произвольные операторы MongoDB.',
      exploitation:
        'Передав customFilters = { tenantId: "victim_tenant" } или { tenantId: { $ne: null } }, атакующий читает агрегированную аналитику чужих тенантов (IDOR / Multi-tenant bypass).',
      fixCode: `async function getTenantMetrics(db, tenantId, customFilters) {
  const safeFilter = { tenantId };
  if (typeof customFilters?.eventType === "string") {
    safeFilter.eventType = customFilters.eventType;
  }
  const pipeline = [
    { $match: safeFilter },
    { $group: { _id: "$eventType", total: { $sum: 1 } } },
  ];
  return db.collection("events").aggregate(pipeline).toArray();
}`,
      fixNotes:
        'Никогда не разворачивайте пользовательские объекты через ...spread в $match. Стройте фильтр явно по белому списку полей, проверяйте типы значений и всегда фиксируйте tenantId последним (или в отдельном первом этапе $match).',
      interviewChecklist: [
        'Увидеть перезапись tenantId из-за порядка ключей в { tenantId, ...customFilters }',
        'Указать на возможность внедрения произвольных операторов MongoDB',
        'Предложить whitelist полей и вынесение изоляции тенанта в отдельный $match',
      ],
    },
  },
  {
    id: 'python-nosql-mongo-regex-unescaped-05',
    title: 'Python (Motor / MongoDB): Неэкранированный пользовательский ввод в $regex (ReDoS)',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'middle',
    tags: ['python', 'mongodb', 'regex', 'redos', 'nosql-injection'],
    isVulnerable: true,
    vulnerableLines: [9],
    code: `from motor.motor_asyncio import AsyncIOMotorClient

client = AsyncIOMotorClient("mongodb://mongo.internal:27017")
collection = client.knowledge_base.articles

async def find_articles(search_term: str):
    query = {
        "is_public": True,
        "title": {"$regex": search_term, "$options": "i"},
    }
    return await collection.find(query).to_list(length=25)`,
    hints: [
      'Что произойдёт, если передать в search_term не обычный текст, а сложное регулярное выражение?',
      'MongoDB использует PCRE для $regex, который подвержен катастрофическому бэктрекингу.',
      'Кроме ReDoS (DoS всей БД), при поиске по чувствительным полям $regex используют для слепого перебора значений.',
    ],
    explanation: {
      rootCause:
        'Строка search_term передаётся в оператор $regex напрямую без экранирования специальных метасимволов регулярных выражений (re.escape) и без ограничения длины.',
      exploitation:
        'Атакующий передаёт паттерн с вложенными квантификаторами вида ^(a+)+$ или множество .*.*, вызывая высокую нагрузку на CPU сервера MongoDB (ReDoS).',
      fixCode: `import re

async def find_articles(search_term: str):
    escaped = re.escape(search_term[:100])
    query = {
        "is_public": True,
        "title": {"$regex": escaped, "$options": "i"},
    }
    return await collection.find(query).to_list(length=25)`,
      fixNotes:
        'Экранируйте пользовательский текст через re.escape() и ограничивайте длину search_term, либо используйте полнотекстовый индекс ($text) вместо $regex.',
      interviewChecklist: [
        'Отметить риск ReDoS на стороне MongoDB из-за неэкранированного $regex',
        'Упомянуть использование $regex для слепого перебора, если запрос касается приватных полей',
        'Предложить re.escape() + лимит длины или $text индекс',
      ],
    },
  },
  {
    id: 'python-nosql-mongo-set-mass-assignment-06',
    title: 'Python (Flask / PyMongo): Обновление через $set с нефильтрованным словарём (Mass Assignment / Operator Injection)',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'junior',
    tags: ['python', 'flask', 'mongodb', 'mass-assignment', 'nosql-injection'],
    isVulnerable: true,
    vulnerableLines: [10, 11],
    code: `from bson import ObjectId
from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
users = MongoClient("mongodb://mongo.internal:27017").core.users

@app.patch("/users/<user_id>")
def update_profile(user_id: str):
    updates = request.get_json(force=True)
    users.update_one({"_id": ObjectId(user_id)}, {"$set": updates})
    return {"status": "updated"}`,
    hints: [
      'Какие поля пользователь может передать в теле PATCH-запроса?',
      'Помимо Mass Assignment (role: "admin", is_verified: true), проверьте, проверяется ли авторизация для user_id.',
      'В updates могут попасть вложенные пути вроде "billing.balance": 999999.',
    ],
    explanation: {
      rootCause:
        'Нефильтрованный JSON из request.get_json() передаётся целиком в {"$set": updates}. Отсутствует белый список разрешённых полей профиля (и проверка владельца user_id — BOLA/IDOR).',
      exploitation:
        'Атакующий отправляет {"role": "admin", "balance": 1000000} и повышает свои привилегии (Mass Assignment). Если также передать ключи с точкой (dot notation), можно точечно перезаписать вложенные поддокументы.',
      fixCode: `ALLOWED_PROFILE_FIELDS = {"display_name", "bio", "avatar_url"}

@app.patch("/users/<user_id>")
def update_profile(user_id: str):
    # Плюс проверить, что current_user.id == user_id!
    raw = request.get_json(force=True) or {}
    safe_updates = {k: v for k, v in raw.items() if k in ALLOWED_PROFILE_FIELDS and isinstance(v, str)}
    if safe_updates:
        users.update_one({"_id": ObjectId(user_id)}, {"$set": safe_updates})
    return {"status": "updated"}`,
      fixNotes:
        'Фильтруйте обновляемые поля по строгому белому списку, валидируйте типы значений и проверяйте права текущего пользователя на изменение user_id.',
      interviewChecklist: [
        'Распознать Mass Assignment через {"$set": updates}',
        'Упомянуть dot-notation перезапись вложенных полей и отсутствие проверки владельца (IDOR)',
        'Применить whitelist полей и проверку типов',
      ],
    },
  },
  {
    id: 'python-redis-eval-lua-injection-07',
    title: 'Python (Redis): Конкатенация пользовательского ввода в Lua-скрипт для EVAL',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'middle',
    tags: ['python', 'redis', 'lua', 'injection'],
    isVulnerable: true,
    vulnerableLines: [7, 9, 11, 13],
    code: `import redis

r = redis.Redis(host="redis.internal", port=6379, decode_responses=True)

def increment_rate_limit(client_id: str, limit: int) -> bool:
    lua_script = f"""
    local current = redis.call('INCR', 'rate:{client_id}')
    if tonumber(current) == 1 then
        redis.call('EXPIRE', 'rate:{client_id}', 60)
    end
    return tonumber(current) <= {limit}
    """
    return bool(r.eval(lua_script, 0))`,
    hints: [
      'Как правильно передавать динамические ключи и аргументы в Redis EVAL?',
      'Для этого в Redis есть массивы KEYS и ARGV, а не f-string интерполяция в тело Lua-скрипта!',
      'Если client_id содержит одинарную кавычку, злоумышленник выйдет из строкового литерала Lua и выполнит любые redis.call(...).',
    ],
    explanation: {
      rootCause:
        'client_id и limit подставляются в текст Lua-скрипта через f-string вместо передачи через параметры KEYS и ARGV в r.eval().',
      exploitation:
        'Передав client_id = "\'); redis.call(\'FLUSHALL\'); --", атакующий внедряет произвольные команды Lua и Redis (чтение любых ключей, удаление данных, обход rate limit). Кроме того, генерация уникальных скриптов на каждый client_id засоряет Lua-кэш Redis.',
      fixCode: `RATE_LIMIT_LUA = """
local current = redis.call('INCR', KEYS[1])
if tonumber(current) == 1 then
    redis.call('EXPIRE', KEYS[1], 60)
end
return tonumber(current) <= tonumber(ARGV[1])
"""
rate_limit_script = r.register_script(RATE_LIMIT_LUA)

def increment_rate_limit(client_id: str, limit: int) -> bool:
    return bool(rate_limit_script(keys=[f"rate:{client_id}"], args=[int(limit)]))`,
      fixNotes:
        'Всегда используйте статический Lua-скрипт (через register_script / EVALSHA) и передавайте ключи через KEYS[], а значения — через ARGV[].',
      interviewChecklist: [
        'Выявить Lua/Redis-инъекцию через f-string в r.eval()',
        'Показать исправление через KEYS[1], ARGV[1] и register_script',
        'Отметить проблему переполнения script cache в Redis при динамических скриптах',
      ],
    },
  },
  {
    id: 'python-redis-resp-crlf-injection-08',
    title: 'Python (Redis / Socket): Инъекция CRLF при формировании сырой команды протокола RESP',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'middle',
    tags: ['python', 'redis', 'resp', 'crlf-injection', 'command-injection'],
    isVulnerable: true,
    vulnerableLines: [4, 6],
    code: `import socket

def store_session_raw(user_id: str, session_token: str):
    raw_command = f"SETEX session:{user_id} 3600 {session_token}\\r\\n"
    with socket.create_connection(("redis.internal", 6379), timeout=5) as sock:
        sock.sendall(raw_command.encode("utf-8"))
        return sock.recv(1024)`,
    hints: [
      'Как протокол Redis (inline/RESP) разделяет команды в TCP-потоке?',
      'Команды разделяются символами \\r\\n (CRLF), а аргументы в inline-формате — пробелами.',
      'Если user_id или session_token содержат \\r\\n, атакующий может дописать любую следующую команду Redis (SET, ACL SETUSER, CONFIG SET).',
    ],
    explanation: {
      rootCause:
        'Команда Redis собирается вручную в текстовом inline-формате с разделителем \\r\\n и отправляется в сырой TCP-сокет без экранирования пробелов и переводов строк (CRLF).',
      exploitation:
        'Если session_token или user_id содержит `abc\\r\\nSET role:attacker admin\\r\\n` (или `CONFIG SET ...`), сервер Redis выполнит внедрённую команду сразу после SETEX.',
      fixCode: `import redis

r = redis.Redis(host="redis.internal", port=6379)

def store_session_raw(user_id: str, session_token: str):
    # Клиентская библиотека использует bulk-строки RESP ($len\\r\\n<bytes>\\r\\n),
    # что полностью исключает CRLF/пробельные инъекции.
    return r.setex(f"session:{user_id}", 3600, session_token)`,
      fixNotes:
        'Никогда не формируйте команды Redis вручную через строковую конкатенацию в сокет — используйте официальный клиент (redis-py), который сериализует аргументы как бинарно-безопасные RESP Bulk Strings.',
      interviewChecklist: [
        'Понять механизм CRLF-инъекции в текстовом протоколе Redis (inline commands)',
        'Упомянуть риск разделения аргументов пробелами',
        'Заменить сырой сокет на redis-py с бинарно-безопасной сериализацией RESP',
      ],
    },
  },
  {
    id: 'python-redis-execute-command-09',
    title: 'Python (FastAPI / Redis): Выполнение произвольной команды через execute_command',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'junior',
    tags: ['python', 'fastapi', 'redis', 'command-injection', 'bfla'],
    isVulnerable: true,
    vulnerableLines: [10, 11],
    code: `import redis
from fastapi import FastAPI

app = FastAPI()
r = redis.Redis(host="redis.internal", port=6379)

@app.post("/internal/cache/op")
def run_cache_operation(op: str, key: str, value: str | None = None):
    if value is not None:
        return {"result": r.execute_command(op, key, value)}
    return {"result": r.execute_command(op, key)}`,
    hints: [
      'Какие команды можно передать в параметр op функции r.execute_command(op, ...)?',
      'Нет никакого белого списка команд: допустимы FLUSHALL, KEYS, CONFIG, EVAL, ACL и др.',
      'Также key не ограничен префиксом, что позволяет перезаписывать сессии и токены других сервисов.',
    ],
    explanation: {
      rootCause:
        'Параметр op из HTTP-запроса передаётся напрямую в r.execute_command() без белого списка допустимых команд, а key не изолирован по пространству имён.',
      exploitation:
        'Вызов POST /internal/cache/op?op=CONFIG&key=GET&value=* раскроет конфигурацию и пароли Redis, а op=FLUSHDB / op=SET позволит уничтожить данные или подменить сессии/права.',
      fixCode: `ALLOWED_OPS = {"GET", "DEL"}

@app.post("/internal/cache/op")
def run_cache_operation(op: str, key: str):
    if op.upper() not in ALLOWED_OPS:
        raise HTTPException(status_code=403, detail="Operation not allowed")
    scoped_key = f"app_cache:{key}"
    return {"result": r.execute_command(op.upper(), scoped_key)}`,
      fixNotes:
        'Запретите произвольный execute_command: используйте типизированные методы (get/set/delete) и белый список операций с жёстким префиксом ключей (namespace).',
      interviewChecklist: [
        'Указать на отсутствие whitelist для команды op в execute_command',
        'Привести примеры опасных команд Redis (CONFIG, EVAL, FLUSHALL, ACL)',
        'Добавить проверку ключевого префикса (namespace isolation)',
      ],
    },
  },
  {
    id: 'python-redis-keys-wildcard-dos-10',
    title: 'Python (Redis): Подмена пространства ключей и блокирующий DoS через KEYS',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'middle',
    tags: ['python', 'redis', 'keys', 'dos', 'wildcard-injection'],
    isVulnerable: true,
    vulnerableLines: [6, 7],
    code: `import redis

r = redis.Redis(host="redis.internal", port=6379, decode_responses=True)

def invalidate_user_cache(tenant: str, user_slug: str):
    pattern = f"cache:{tenant}:{user_slug}:*"
    matched_keys = r.keys(pattern)
    if matched_keys:
        r.delete(*matched_keys)
    return len(matched_keys)`,
    hints: [
      'Что произойдёт, если в tenant или user_slug передать символы * или ? (или двоеточие)?',
      'Вызов r.keys(pattern) на большом Redis блокирует весь однопоточный цикл событий!',
      'Кроме DoS, передача * позволяет удалить кэш всех пользователей или других тенантов.',
    ],
    explanation: {
      rootCause:
        'Невалидированные tenant и user_slug подставляются в glob-паттерн команды KEYS, которая к тому же является блокирующей операцией O(N) в однопоточном Redis.',
      exploitation:
        'Передав user_slug = "*", атакующий удаляет кэш всего тенанта (массовая деградация производительности), а с помощью сложных glob-паттернов и частых вызовов r.keys() полностью вешает Redis (DoS).',
      fixCode: `import re

SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

def invalidate_user_cache(tenant: str, user_slug: str):
    if not SAFE_ID_RE.match(tenant) or not SAFE_ID_RE.match(user_slug):
        raise ValueError("Invalid identifier")
    # Используйте scan_iter + unlink вместо блокирующих KEYS и DEL,
    # либо храните ключи пользователя в отдельном Redis Set.
    prefix = f"cache:{tenant}:{user_slug}:"
    batch = list(r.scan_iter(match=f"{prefix}*", count=100))
    if batch:
        r.unlink(*batch)
    return len(batch)`,
      fixNotes:
        'Валидируйте идентификаторы строгим regex без *, ?, [, ] и :; заменяйте блокирующие KEYS/DEL на scan_iter/UNLINK или индексный Set.',
      interviewChecklist: [
        'Отметить wildcard-инъекцию (*, ?) в паттерн ключа',
        'Объяснить, почему KEYS * опасен для продакшн-Redis (блокирующий O(N) DoS)',
        'Предложить валидацию идентификаторов + scan_iter / unlink',
      ],
    },
  },
  {
    id: 'js-redis-ioredis-spread-args-11',
    title: 'Node.js (ioredis): Передача невалидированного массива ...tags и itemId',
    language: 'javascript',
    category: 'nosql-storage',
    difficulty: 'junior',
    tags: ['javascript', 'redis', 'ioredis', 'nosql-injection', 'type-confusion'],
    isVulnerable: true,
    vulnerableLines: [6],
    code: `const Redis = require("ioredis");
const redis = new Redis({ host: "redis.internal", port: 6379 });

async function addItemTags(req, res) {
  const { itemId, tags } = req.body;
  const count = await redis.sadd(\`item:\${itemId}:tags\`, ...tags);
  res.json({ added: count });
}`,
    hints: [
      'Что будет, если tags в req.body не является массивом строк (например, строка или миллион элементов, или отсутствует)?',
      'Что если itemId содержит двоеточие или ../, например "1:tags" или другой ключ?',
      'Невалидированный ...tags (spread) может вызвать падение (TypeError: not iterable), DoS огромным массивом или порчу данных вложенными объектами.',
    ],
    explanation: {
      rootCause:
        'Поля itemId и tags из req.body не валидируются: tags передаётся через spread (...tags) без проверки, что это ограниченный массив строк, а itemId подставляется в имя ключа без проверки формата.',
      exploitation:
        'Если tags — строка, ...tags разобьёт её на отдельные символы; если null/число — сервер упадёт с TypeError; если массив из 100 000 элементов — блокирует Redis. Подмена itemId (например, "admin:roles") позволяет модифицировать чужие или служебные Set-ключи.',
      fixCode: `async function addItemTags(req, res) {
  const { itemId, tags } = req.body;
  if (typeof itemId !== "string" || !/^[a-zA-Z0-9_-]{1,64}$/.test(itemId)) {
    return res.status(400).json({ error: "Invalid itemId" });
  }
  if (!Array.isArray(tags) || tags.length === 0 || tags.length > 20 || !tags.every((t) => typeof t === "string")) {
    return res.status(400).json({ error: "Invalid tags" });
  }
  const count = await redis.sadd(\`item:\${itemId}:tags\`, ...tags);
  res.json({ added: count });
}`,
      fixNotes:
        'Проверяйте формат itemId (без двоеточий и спецсимволов) и валидируйте tags как непустой массив строк ограниченной длины.',
      interviewChecklist: [
        'Отметить отсутствие проверки типа/длины для ...tags (DoS / TypeError / string-spread)',
        'Указать на key-namespace injection через itemId с двоеточиями',
        'Применить строгую валидацию itemId и tags',
      ],
    },
  },
  {
    id: 'python-redis-sort-by-get-injection-12',
    title: 'Python (Redis): Подстановка пользовательских шаблонов в SORT (by / get)',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'middle',
    tags: ['python', 'redis', 'sort', 'data-leak', 'dos'],
    isVulnerable: true,
    vulnerableLines: [8, 9],
    code: `import redis

r = redis.Redis(host="redis.internal", port=6379, decode_responses=True)

def get_sorted_catalog(sort_field: str, extra_field: str):
    return r.sort(
        "catalog:active_ids",
        by=f"product:*->{sort_field}",
        get=["#", f"product:*->{extra_field}"],
    )`,
    hints: [
      'Что позволяет делать команда Redis SORT с параметрами BY и GET?',
      'Если пользователь контролирует sort_field / extra_field, он может передавать пробелы или произвольные имена полей.',
      'Внутри Hash product:* могут лежать внутренние поля (cost_price, supplier_secret), а неограниченный SORT без LIMIT/whitelist нагружает CPU Redis.',
    ],
    explanation: {
      rootCause:
        'Параметры sort_field и extra_field подставляются в шаблоны BY и GET команды SORT без белого списка разрешённых полей и без ограничения числа возвращаемых элементов (start, num).',
      exploitation:
        'Атакующий запрашивает extra_field = "internal_margin" или "supplier_api_key", извлекая приватные поля из Redis Hash product:*, а также вызывает тяжёлую сортировку без LIMIT (DoS).',
      fixCode: `ALLOWED_SORT_FIELDS = {"price", "rating", "created_at"}
ALLOWED_GET_FIELDS = {"title", "price", "rating"}

def get_sorted_catalog(sort_field: str, extra_field: str):
    if sort_field not in ALLOWED_SORT_FIELDS or extra_field not in ALLOWED_GET_FIELDS:
        raise ValueError("Unsupported field")
    return r.sort(
        "catalog:active_ids",
        by=f"product:*->{sort_field}",
        get=["#", f"product:*->{extra_field}"],
        start=0,
        num=50,
    )`,
      fixNotes:
        'Ограничивайте поля для BY и GET строгим белым списком и всегда задавайте пагинацию (start, num) для SORT.',
      interviewChecklist: [
        'Выявить утечку произвольных полей Hash через параметр get=f"product:*->{extra_field}"',
        'Указать на необходимость whitelist для sort_field и extra_field',
        'Отметить отсутствие пагинации (start/num) в SORT',
      ],
    },
  },
  {
    id: 'python-clickhouse-select-concat-sqli-13',
    title: 'Python (clickhouse_connect): Конкатенация строковых фильтров в SELECT',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'junior',
    tags: ['python', 'clickhouse', 'sqli'],
    isVulnerable: true,
    vulnerableLines: [7, 8, 10],
    code: `import clickhouse_connect

client = clickhouse_connect.get_client(host="ch.internal", port=8123)

def count_security_events(org_id: str, severity: str, source_ip: str):
    query = (
        f"SELECT count() FROM audit.events "
        f"WHERE org_id = '{org_id}' AND severity = '{severity}' AND ip = '{source_ip}'"
    )
    return client.query(query).first_row[0]`,
    hints: [
      'Как clickhouse_connect поддерживает параметризацию запросов?',
      'Вместо f-string нужно использовать плейсхолдеры {name:Type} (или %(name)s) и словарь parameters.',
      'Конкатенация org_id, severity, source_ip открывает классическую SQL-инъекцию с UNION ALL / чтением system.tables.',
    ],
    explanation: {
      rootCause:
        'Параметры org_id, severity и source_ip склеиваются напрямую в SQL-строку через f-string вместо параметризованного запроса clickhouse_connect.',
      exploitation:
        'Через одинарную кавычку в любом из параметров атакующий внедряет UNION ALL SELECT ... FROM system.users (или табличную функцию url() для SSRF) и обходит изоляцию org_id.',
      fixCode: `def count_security_events(org_id: str, severity: str, source_ip: str):
    query = (
        "SELECT count() FROM audit.events "
        "WHERE org_id = {org_id:String} AND severity = {severity:String} AND ip = {source_ip:String}"
    )
    return client.query(
        query,
        parameters={"org_id": org_id, "severity": severity, "source_ip": source_ip},
    ).first_row[0]`,
      fixNotes:
        'Используйте встроенную параметризацию clickhouse_connect с явными типами ({org_id:String}) и передачей parameters={...}.',
      interviewChecklist: [
        'Распознать SQLi в аналитическом запросе ClickHouse',
        'Показать синтаксис серверных параметров ClickHouse ({param:Type})',
        'Отметить риск чтения системных таблиц и обхода изоляции org_id',
      ],
    },
  },
  {
    id: 'python-clickhouse-group-order-by-sqli-14',
    title: 'Python (clickhouse_driver): Подстановка колонки и сортировки в GROUP BY / ORDER BY',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'junior',
    tags: ['python', 'clickhouse', 'sqli', 'order-by'],
    isVulnerable: true,
    vulnerableLines: [7, 10, 11],
    code: `from clickhouse_driver import Client

ch = Client(host="ch.internal")

def get_revenue_breakdown(group_column: str, sort_order: str):
    sql = f"""
        SELECT {group_column}, sum(amount) AS total
        FROM billing.transactions
        WHERE status = 'settled'
        GROUP BY {group_column}
        ORDER BY total {sort_order}
        LIMIT 100
    """
    return ch.execute(sql)`,
    hints: [
      'Почему имена колонок и направление сортировки нельзя защитить обычной параметризацией значений?',
      'Параметры ClickHouse работают только для литералов данных, а не для SQL-идентификаторов и ключевых слов ASC/DESC.',
      'Для group_column и sort_order необходим строгий белый список (mapping/dict).',
    ],
    explanation: {
      rootCause:
        'Идентификатор group_column и направление сортировки sort_order вставляются в SQL напрямую через f-string без валидации по белому списку.',
      exploitation:
        'Атакующий передаёт в sort_order или group_column произвольное SQL-выражение (например, вызов sleep(3) или подзапрос в SELECT/ORDER BY), получая SQL-инъекцию.',
      fixCode: `ALLOWED_GROUP_COLUMNS = {"country": "country", "currency": "currency", "merchant_id": "merchant_id"}
ALLOWED_SORT_ORDERS = {"ASC": "ASC", "DESC": "DESC"}

def get_revenue_breakdown(group_column: str, sort_order: str):
    col = ALLOWED_GROUP_COLUMNS.get(group_column)
    direction = ALLOWED_SORT_ORDERS.get(sort_order.upper())
    if not col or not direction:
        raise ValueError("Invalid grouping or sort parameter")
    sql = f"""
        SELECT {col}, sum(amount) AS total
        FROM billing.transactions
        WHERE status = 'settled'
        GROUP BY {col}
        ORDER BY total {direction}
        LIMIT 100
    """
    return ch.execute(sql)`,
      fixNotes:
        'Для имён колонок (SELECT/GROUP BY) и направления сортировки (ASC/DESC) всегда используйте строгий словарь-маппинг (whitelist), подставляя в запрос только значения из него.',
      interviewChecklist: [
        'Понимать, что плейсхолдеры SQL не защищают идентификаторы и ASC/DESC',
        'Применить строгий whitelist/mapping для group_column и sort_order',
      ],
    },
  },
  {
    id: 'python-clickhouse-url-table-function-ssrf-15',
    title: 'Python (ClickHouse): Инъекция и SSRF в табличной функции url()',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'middle',
    tags: ['python', 'clickhouse', 'ssrf', 'sqli', 'table-function'],
    isVulnerable: true,
    vulnerableLines: [6, 7],
    code: `import clickhouse_connect

client = clickhouse_connect.get_client(host="ch.internal", port=8123)

def preview_external_feed(feed_url: str, data_format: str = "CSVWithNames"):
    query = f"SELECT * FROM url('{feed_url}', '{data_format}') LIMIT 20"
    return client.query(query).result_rows`,
    hints: [
      'Что делает табличная функция url() на сервере ClickHouse?',
      'ClickHouse сам выполняет HTTP-запрос с хоста БД на указанный feed_url (SSRF изнутри сегмента БД!).',
      'К тому же feed_url и data_format вставлены через f-string без параметризации (SQLi).',
    ],
    explanation: {
      rootCause:
        'Параметры feed_url и data_format интерполируются в SQL (SQLi), а сама табличная функция url() заставляет сервер ClickHouse делать исходящие HTTP-запросы к произвольному адресу без проверки на внутренние сети (SSRF).',
      exploitation:
        'Атакующий указывает feed_url = "http://169.254.169.254/latest/meta-data/" или внутренний сервис (или выходит из кавычек через SQLi) и читает ответы внутренних HTTP-сервисов от имени узла ClickHouse.',
      fixCode: `# 1. Не разрешайте произвольные URL в табличных функциях url()/s3().
# 2. Валидируйте feed_url по строгому whitelist доменов/префиксов на бэкенде
#    (или загружайте данные на бэкенде с анти-SSRF клиентом), а параметры передавайте через {feed_url:String}.`,
      fixNotes:
        'Табличные функции ClickHouse (url, s3, remote, mysql, postgresql) являются встроенным вектором SSRF. Ограничивайте их на уровне конфигурации ClickHouse (remote_url_allow_hosts) и проверяйте URL на уровне приложения.',
      interviewChecklist: [
        'Выявить как SQLi в f-string, так и SSRF через табличную функцию url()',
        'Знать про настройку remote_url_allow_hosts в ClickHouse и необходимость whitelist доменов',
      ],
    },
  },
  {
    id: 'go-clickhouse-in-clause-join-16',
    title: 'Go (clickhouse-go): Склейка IN (...) через strings.Join и fmt.Sprintf',
    language: 'go',
    category: 'nosql-storage',
    difficulty: 'junior',
    tags: ['go', 'clickhouse', 'sqli', 'in-clause'],
    isVulnerable: true,
    vulnerableLines: [12, 14, 15],
    code: `package analytics

import (
	"context"
	"fmt"
	"strings"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

func FetchUserActions(ctx context.Context, conn driver.Conn, tenant string, userIDs []string) ([]string, error) {
	inClause := strings.Join(userIDs, ",")
	query := fmt.Sprintf(
		"SELECT action FROM telemetry.actions WHERE tenant = '%s' AND user_id IN (%s)",
		tenant,
		inClause,
	)
	rows, err := conn.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var actions []string
	for rows.Next() {
		var act string
		if err := rows.Scan(&act); err == nil {
			actions = append(actions, act)
		}
	}
	return actions, nil
}`,
    hints: [
      'Проверьте, как в запрос подставляются tenant и слайс userIDs.',
      'ClickHouse и clickhouse-go нативно поддерживают передачу слайса в оператор IN (?)!',
      'fmt.Sprintf с strings.Join(userIDs, ",") открывает SQL-инъекцию и через tenant, и через любой элемент userIDs.',
    ],
    explanation: {
      rootCause:
        'И строковый параметр tenant, и слайс userIDs подставляются в запрос через fmt.Sprintf и strings.Join вместо позиционных параметров clickhouse-go.',
      exploitation:
        'Передав в userIDs элемент вроде "1) OR 1=1 --" (или кавычку в tenant), атакующий полностью меняет логику WHERE и получает действия пользователей других тенантов.',
      fixCode: `func FetchUserActions(ctx context.Context, conn driver.Conn, tenant string, userIDs []string) ([]string, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}
	query := "SELECT action FROM telemetry.actions WHERE tenant = ? AND user_id IN (?)"
	rows, err := conn.Query(ctx, query, tenant, userIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	// ...`,
      fixNotes:
        'В clickhouse-go/v2 используйте ?-плейсхолдеры: драйвер нативно поддерживает передачу Go-слайсов ([]string) для условия IN (?).',
      interviewChecklist: [
        'Найти SQLi в tenant и strings.Join(userIDs, ",")',
        'Знать, что clickhouse-go поддерживает передачу []string как параметр в IN (?)',
      ],
    },
  },
  {
    id: 'python-clickhouse-settings-injection-17',
    title: 'Python (ClickHouse): Инъекция пользовательских настроек в секцию SETTINGS',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'middle',
    tags: ['python', 'clickhouse', 'sqli', 'settings'],
    isVulnerable: true,
    vulnerableLines: [11],
    code: `import clickhouse_connect

client = clickhouse_connect.get_client(host="ch.internal", port=8123)

def run_report(account_id: str, max_threads: int, custom_setting: str):
    query = f"""
        SELECT toDate(event_time) AS day, count()
        FROM analytics.pageviews
        WHERE account_id = %(account_id)s
        GROUP BY day
        SETTINGS max_threads = {max_threads}, {custom_setting}
    """
    return client.query(query, parameters={"account_id": account_id}).result_rows`,
    hints: [
      'Хотя account_id параметризован, посмотрите на последнюю строку SQL-запроса.',
      'Что может передать пользователь в custom_setting в секции SETTINGS?',
      'Через SETTINGS можно не только сломать синтаксис и внедрить UNION/INTO OUTFILE, но и отключить лимиты (max_execution_time=0, max_memory_usage=0) для DoS.',
    ],
    explanation: {
      rootCause:
        'Строка custom_setting подставляется в секцию SETTINGS напрямую через f-string без белого списка допустимых настроек и значений.',
      exploitation:
        'Атакующий может передать custom_setting = "max_threads=1024, max_memory_usage=1000000000000" (DoS кластера) или выйти из секции SETTINGS в UNION ALL SELECT ... (SQLi).',
      fixCode: `# Никогда не принимайте произвольную строку для SETTINGS.
# Используйте ограниченный словарь разрешённых настроек с валидированными диапазонами значений:
safe_threads = max(1, min(int(max_threads), 4))
query = """
    SELECT toDate(event_time) AS day, count()
    FROM analytics.pageviews
    WHERE account_id = %(account_id)s
    GROUP BY day
    SETTINGS max_threads = %(max_threads)s, max_execution_time = 10
"""`,
      fixNotes:
        'Разрешайте только явно перечисленные настройки ClickHouse с жёсткими числовыми границами (или передавайте settings через аргумент settings={} клиента с предварительным whitelist).',
      interviewChecklist: [
        'Понимать, что секция SETTINGS в ClickHouse — точка как для SQLi, так и для DoS',
        'Ограничивать допустимые настройки белым списком и числовыми диапазонами',
      ],
    },
  },
  {
    id: 'python-clickhouse-where-filter-expr-18',
    title: 'Python (ClickHouse): Вставка пользовательского логического выражения filter_expr в WHERE',
    language: 'python',
    category: 'nosql-storage',
    difficulty: 'middle',
    tags: ['python', 'clickhouse', 'sqli', 'filter-dsl'],
    isVulnerable: true,
    vulnerableLines: [9],
    code: `import clickhouse_connect

client = clickhouse_connect.get_client(host="ch.internal", port=8123)

def query_logs_with_expression(service_name: str, filter_expr: str):
    sql = f"""
        SELECT timestamp, level, message
        FROM logs.application
        WHERE service = %(service)s AND ({filter_expr})
        ORDER BY timestamp DESC
        LIMIT 200
    """
    return client.query(sql, parameters={"service": service_name}).result_rows`,
    hints: [
      'Хотя service_name передаётся через parameters, что находится рядом в скобках?',
      'Параметр filter_expr — произвольная строка от пользователя, вставляемая в WHERE.',
      'Атакующий может закрыть скобку ) и написать OR 1=1, UNION ALL или вызвать url()/file().',
    ],
    explanation: {
      rootCause:
        'Конструктор фильтров вставляет сырой SQL-фрагмент filter_expr внутрь WHERE через f-string, несмотря на параметризацию service_name.',
      exploitation:
        'Передача filter_expr = "1=1) OR service != \'\' --" обходит ограничение service = %(service)s и даёт доступ к логам всех сервисов, а также позволяет внедрить UNION ALL или табличные функции.',
      fixCode: `# Замените сырой SQL filter_expr на структурированный JSON-фильтр (поле + оператор + значение):
# { "field": "level", "op": "=", "value": "ERROR" }
# Валидируйте field и op по строгому whitelist, а value передавайте через parameters={...}.`,
      fixNotes:
        'Никогда не принимайте готовые SQL-выражения от клиента для фильтров поиска. Реализуйте структурированный query builder (AST/JSON с whitelist колонок и операторов) и параметризуйте все значения.',
      interviewChecklist: [
        'Указать, что параметризация одного поля не спасает от SQLi в соседнем {filter_expr}',
        'Показать обход условия service = %(service)s через закрытие скобки ) OR ...',
        'Предложить структурированный DSL/JSON-фильтр с whitelist колонок и операторов',
      ],
    },
  },
]

import type { Snippet } from '../types/domain'

export const PYTHON_P0_SNIPPETS: Snippet[] = [
  // IDOR (2)
  {
    id: 'python-idor-fastapi-invoice-01',
    title: 'Python (FastAPI / SQLAlchemy): Получение счёта без проверки владельца',
    language: 'python',
    category: 'idor',
    difficulty: 'junior',
    tags: ['python', 'fastapi', 'sqlalchemy', 'idor', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [12, 13],
    code: `from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy.orm import Session

app = FastAPI()

@app.get("/api/v1/invoices/{invoice_id}")
def get_invoice(
    invoice_id: int,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    invoice = db.query(Invoice).filter(Invoice.id == invoice_id).first()
    if not invoice:
        raise HTTPException(status_code=404, detail="Invoice not found")
    return {"id": invoice.id, "amount": invoice.amount, "pdf_url": invoice.pdf_url}`,
    hints: [
      'Используется ли зависимость current_user внутри обработчика?',
      'Запрос в БД фильтрует только по Invoice.id == invoice_id.',
      'Любой авторизованный пользователь может перебирать invoice_id и читать чужие счета.',
    ],
    explanation: {
      rootCause:
        'Зависимость current_user проверяет только факт аутентификации, но запрос к БД не фильтрует по Invoice.owner_id == current_user.id.',
      exploitation:
        'Авторизованный атакующий перебирает /api/v1/invoices/1..1000 и выгружает чужие финансовые документы.',
      fixCode: `invoice = (
    db.query(Invoice)
    .filter(Invoice.id == invoice_id, Invoice.owner_id == current_user.id)
    .first()
)`,
      fixNotes:
        'Всегда включайте owner_id == current_user.id прямо в SQL-фильтр (и возвращайте 404, чтобы не раскрывать существование чужих ID).',
      interviewChecklist: [
        'Заметить, что current_user не используется в выборке из БД',
        'Добавить owner scoping в SQLAlchemy .filter(...)',
      ],
    },
  },
  {
    id: 'python-idor-django-body-userid-02',
    title: 'Python (Django REST): Доверие user_id из тела POST-запроса при экспорте',
    language: 'python',
    category: 'idor',
    difficulty: 'middle',
    tags: ['python', 'django', 'idor', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [8, 9],
    code: `from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

@api_view(["POST"])
@permission_classes([IsAuthenticated])
def request_data_export(request):
    target_user_id = request.data.get("user_id")
    reports = ExportJob.objects.filter(user_id=target_user_id).values("id", "download_url")
    return Response({"exports": list(reports)})`,
    hints: [
      'Откуда берётся target_user_id в request_data_export?',
      'IsAuthenticated проверяет, что пользователь вошёл, но target_user_id берётся из request.data.',
      'Подмена {"user_id": 42} возвращает ссылки на выгрузки данных чужого пользователя.',
    ],
    explanation: {
      rootCause:
        'Вместо идентификатора из проверенной сессии (request.user.id) используется переданный клиентом параметр request.data.get("user_id").',
      exploitation:
        'Атакующий отправляет {"user_id": 1} и получает ссылки download_url на архивы персональных данных других аккаунтов.',
      fixCode: `reports = ExportJob.objects.filter(user_id=request.user.id).values("id", "download_url")`,
      fixNotes:
        'Никогда не принимайте user_id / account_id из тела запроса для доступа к личным ресурсам — берите его исключительно из request.user.id.',
      interviewChecklist: [
        'Отметить подмену target_user_id из request.data вместо request.user.id',
        'Понимать, что IsAuthenticated не заменяет object-level authorization',
      ],
    },
  },

  // SSRF (2)
  {
    id: 'python-ssrf-httpx-webhook-03',
    title: 'Python (FastAPI / httpx): Проверка URL webhook без фильтрации приватных IP и редиректов',
    language: 'python',
    category: 'ssrf',
    difficulty: 'junior',
    tags: ['python', 'fastapi', 'httpx', 'ssrf', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [13, 14],
    code: `from urllib.parse import urlparse
import httpx
from fastapi import FastAPI, HTTPException

app = FastAPI()

@app.post("/api/v1/webhooks/test")
async def test_webhook(target_url: str):
    parsed = urlparse(target_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Invalid URL")

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
        resp = await client.get(target_url)
    return {"upstream_status": resp.status_code, "preview": resp.text[:500]}`,
    hints: [
      'Проверяется только схема http/https, но проверяется ли, куда резолвится hostname?',
      'Также обратите внимание на follow_redirects=True и возврат resp.text[:500] клиенту.',
      'Атакующий может передать http://169.254.169.254/latest/meta-data/ или внешний URL, редиректящий на 127.0.0.1.',
    ],
    explanation: {
      rootCause:
        'Валидируется только схема URL, но не проверяется IP-адрес назначения после DNS-резолва, а follow_redirects=True позволяет обойти даже начальную проверку через HTTP 302 редирект.',
      exploitation:
        'Передача http://169.254.169.254/... или домена с 302 Location: http://127.0.0.1:8080/admin позволяет читать внутренние сервисы и облачные метаданные (Full Read SSRF).',
      fixCode: `# 1. Резолвить DNS вручную, проверять ipaddress.ip_address(ip).is_global (запрет loopback/private/link-local).
# 2. Отключать редиректы (follow_redirects=False) и подключаться к проверенному IP (защита от DNS rebinding).`,
      fixNotes:
        'В Python SSRF-защита должна включать запрет непубличных IP после резолва (is_global), пиннинг IP (или hook на DNS) и отключение автоматических редиректов.',
      interviewChecklist: [
        'Найти SSRF с чтением ответа (resp.text[:500])',
        'Отметить опасность follow_redirects=True и отсутствие проверки IP/DNS rebinding',
      ],
    },
  },
  {
    id: 'python-ssrf-requests-blacklist-04',
    title: 'Python (requests): Обход строкового чёрного списка localhost через альтернативные IP',
    language: 'python',
    category: 'ssrf',
    difficulty: 'middle',
    tags: ['python', 'requests', 'ssrf', 'bypass', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [6, 7, 10],
    code: `from urllib.parse import urlparse
import requests

def fetch_og_tags(page_url: str) -> str:
    host = (urlparse(page_url).hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "169.254.169.254"}:
        raise ValueError("Forbidden host")

    resp = requests.get(page_url, timeout=4)
    return resp.text[:1024]`,
    hints: [
      'Достаточно ли сравнивать строку hostname с тремя адресами {"localhost", "127.0.0.1", "169.254.169.254"}?',
      'Как можно записать 127.0.0.1 иначе или обойти это без прямого совпадения имени хоста?',
      'Сработают: 127.0.0.2, [::1], [::ffff:127.0.0.1], 0.0.0.0, 2130706433, домен с A-записью 127.0.0.1 (xip/nip.io) и HTTP-редирект!',
    ],
    explanation: {
      rootCause:
        'Наивный строковый blacklist не учитывает альтернативные представления IP (IPv6 ::1, ::ffff:127.0.0.1, 127.0.0.2, 0.0.0.0, десятичную запись), пользовательские домены, резолвящиеся во внутренние IP, и редиректы requests.get().',
      exploitation:
        'Запрос к http://[::ffff:169.254.169.254]/ или к http://evil.example/ с 302-редиректом на http://127.0.0.1:6379 обходит проверку и читает внутренний сервис.',
      fixCode: `# Резолвить IP и проверять через ipaddress.ip_address(ip).is_global после unmap IPv4-mapped IPv6,
# использовать allow_redirects=False и подключаться по проверенному IP (или через изолированный egress-прокси).`,
      fixNotes:
        'Blacklist по имени хоста в SSRF почти всегда обходится. Проверяйте только отрезолвленный IP (is_global) + запрет редиректов.',
      interviewChecklist: [
        'Привести минимум 3 обхода строкового blacklist (::1, ::ffff:127.0.0.1, DNS на 127.0.0.1, 302 redirect)',
        'Указать на необходимость DNS-резолва + ipaddress.is_global + allow_redirects=False',
      ],
    },
  },

  // SQLi (2)
  {
    id: 'python-sqli-psycopg-fstring-05',
    title: 'Python (psycopg / PostgreSQL): Поиск транзакций с f-string и LIKE',
    language: 'python',
    category: 'sqli',
    difficulty: 'junior',
    tags: ['python', 'psycopg', 'postgresql', 'sqli', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [6, 7],
    code: `import psycopg

def search_transactions(conn: psycopg.Connection, merchant_id: int, comment_query: str):
    with conn.cursor() as cur:
        sql = (
            f"SELECT id, amount_cents, created_at FROM transactions "
            f"WHERE merchant_id = {merchant_id} AND comment ILIKE '%{comment_query}%' LIMIT 50"
        )
        cur.execute(sql)
        return cur.fetchall()`,
    hints: [
      'Как передаётся comment_query в SQL-запрос?',
      'f-string интерполирует comment_query прямо в строковый литерал ILIKE.',
      'Одинарная кавычка в comment_query позволяет выполнить UNION SELECT или подменить merchant_id.',
    ],
    explanation: {
      rootCause:
        'Параметр comment_query (и merchant_id) подставляется в SQL через f-string вместо параметризованных плейсхолдеров psycopg (%s).',
      exploitation:
        'Передав comment_query = "\' OR 1=1 --", атакующий обходит фильтр merchant_id или извлекает таблицы БД через UNION SELECT.',
      fixCode: `pattern = f"%{comment_query}%"
cur.execute(
    "SELECT id, amount_cents, created_at FROM transactions "
    "WHERE merchant_id = %s AND comment ILIKE %s LIMIT 50",
    (merchant_id, pattern),
)`,
      fixNotes:
        'Передавайте шаблон LIKE целиком как параметр %s во втором аргументе cur.execute(sql, params) — при необходимости также экранируйте спецсимволы LIKE (% и _).',
      interviewChecklist: [
        'Найти SQLi через f-string в ILIKE',
        'Показать правильную параметризацию LIKE через %s с кортежем аргументов',
      ],
    },
  },
  {
    id: 'python-sqli-django-raw-orderby-06',
    title: 'Python (Django ORM): Сортировка и фильтрация через extra() / RawSQL',
    language: 'python',
    category: 'sqli',
    difficulty: 'middle',
    tags: ['python', 'django', 'orm', 'sqli', 'order-by', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [10, 11],
    code: `from django.db.models.expressions import RawSQL
from django.http import JsonResponse

def list_products(request):
    sort_col = request.GET.get("sort", "created_at")
    min_rating = request.GET.get("min_rating", "0")
    qs = Product.objects.filter(
        is_active=True
    ).annotate(
        score=RawSQL(f"rating >= {min_rating}", [])
    ).order_by(RawSQL(sort_col, []))
    return JsonResponse({"items": list(qs.values("id", "title")[:50])})`,
    hints: [
      'Параметризует ли Django ORM строки внутри RawSQL(f"...", [])?',
      'Оба вызова RawSQL подставляют пользовательские min_rating и sort_col напрямую в SQL!',
      'Для фильтрации используйте обычный ORM .filter(rating__gte=...), а для order_by — белый список полей.',
    ],
    explanation: {
      rootCause:
        'Пользовательские параметры min_rating и sort_col без валидации передаются в RawSQL(...) с f-string и пустым списком параметров [].',
      exploitation:
        'Через параметр ?sort= или ?min_rating= злоумышленник внедряет произвольные SQL-подзапросы (blind/time-based SQLi через pg_sleep или извлечение данных).',
      fixCode: `ALLOWED_SORTS = {"price", "-price", "created_at", "-created_at"}
sort_col = request.GET.get("sort", "created_at")
if sort_col not in ALLOWED_SORTS:
    sort_col = "created_at"
min_rating = float(request.GET.get("min_rating", "0"))
qs = Product.objects.filter(is_active=True, rating__gte=min_rating).order_by(sort_col)`,
      fixNotes:
        'Избегайте RawSQL/extra() в Django для пользовательских фильтров и проверяйте имена полей сортировки по строгому whitelist.',
      interviewChecklist: [
        'Распознать SQLi внутри Django RawSQL()',
        'Предложить типобезопасный ORM .filter(rating__gte=...) и whitelist для order_by',
      ],
    },
  },

  // Race Condition (2)
  {
    id: 'python-race-sqlalchemy-balance-07',
    title: 'Python (FastAPI / SQLAlchemy): Списание бонусов без SELECT FOR UPDATE',
    language: 'python',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['python', 'fastapi', 'sqlalchemy', 'race-condition', 'toctou', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [8, 12],
    code: `from fastapi import FastAPI, HTTPException
from sqlalchemy.orm import Session

app = FastAPI()

@app.post("/api/v1/wallet/redeem")
def redeem_points(user_id: int, points: int, db: Session):
    wallet = db.query(Wallet).filter(Wallet.user_id == user_id).first()
    if not wallet or wallet.points < points or points <= 0:
        raise HTTPException(status_code=400, detail="Insufficient points")

    wallet.points -= points
    db.commit()
    return {"remaining": wallet.points}`,
    hints: [
      'Что произойдёт, если отправить 10 параллельных POST-запросов на списание всех баллов?',
      'При стандартном уровне изоляции Read Committed все запросы прочитают одинаковый wallet.points до того, как первый сделает commit().',
      'Нужен атомарный UPDATE ... WHERE points >= :points либо блокировка .with_for_update().',
    ],
    explanation: {
      rootCause:
        'Классический TOCTOU (Check-Then-Act) в бизнес-логике: баланс читается обычным SELECT, проверяется в Python и уменьшается в памяти ORM без блокировки строки и без атомарного условного UPDATE.',
      exploitation:
        'Отправка серии одновременных запросов (race window) позволяет многократно списать или потратить одни и те же бонусные баллы (уход баланса в минус).',
      fixCode: `result = db.execute(
    update(Wallet)
    .where(Wallet.user_id == user_id, Wallet.points >= points)
    .values(points=Wallet.points - points)
)
if result.rowcount == 0:
    db.rollback()
    raise HTTPException(status_code=400, detail="Insufficient points")
db.commit()`,
      fixNotes:
        'Предпочтительный паттерн — атомарный UPDATE с условием WHERE balance >= amount и проверкой rowcount == 1 (или .with_for_update() внутри транзакции).',
      interviewChecklist: [
        'Понять проблему параллельных чтений при Read Committed',
        'Предложить атомарный UPDATE ... WHERE points >= points или with_for_update()',
      ],
    },
  },
  {
    id: 'python-race-redis-promo-get-incr-08',
    title: 'Python (Redis): Проверка лимита активаций промокода через GET и INCR',
    language: 'python',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['python', 'redis', 'race-condition', 'toctou', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [7, 11],
    code: `import redis

r = redis.Redis(host="redis.internal", port=6379, decode_responses=True)

def claim_promo_slot(promo_code: str, max_uses: int = 100) -> bool:
    key = f"promo:uses:{promo_code}"
    used = int(r.get(key) or 0)
    if used >= max_uses:
        return False

    r.incr(key)
    return True`,
    hints: [
      'Атомарна ли пара операций r.get(key) и r.incr(key)?',
      'Между чтением used == 99 и инкрементом несколько воркеров могут проскочить проверку used >= max_uses.',
      'Сначала выполняйте атомарный INCR (или Lua-скрипт), а уже затем сравнивайте новое значение с max_uses!',
    ],
    explanation: {
      rootCause:
        'Между r.get(key) и r.incr(key) существует окно гонки: при одновременных запросах на последнем слоте несколько клиентов увидят used < max_uses и получат True.',
      exploitation:
        'Атакующий запускает 50 параллельных запросов на активацию лимитированного промокода в момент достижения лимита и превышает квоту max_uses.',
      fixCode: `LUA_CLAIM = """
local cur = tonumber(redis.call('GET', KEYS[1]) or '0')
if cur >= tonumber(ARGV[1]) then
    return 0
end
redis.call('INCR', KEYS[1])
return 1
"""
# Либо: new_val = r.incr(key); if new_val > max_uses: r.decr(key); return False`,
      fixNotes:
        'В Redis используйте атомарный Lua-скрипт (проверка и инкремент в одной неделимой операции) или инкремент до проверки с откатом.',
      interviewChecklist: [
        'Найти TOCTOU между r.get и r.incr',
        'Предложить атомарный Lua-скрипт в Redis',
      ],
    },
  },

  // Path Traversal (2)
  {
    id: 'python-path-traversal-os-join-09',
    title: 'Python (Flask): Скачивание пользовательского отчёта через os.path.join',
    language: 'python',
    category: 'path-traversal',
    difficulty: 'junior',
    tags: ['python', 'flask', 'path-traversal', 'os-path-join', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [9, 10],
    code: `import os
from flask import Flask, request, send_file

app = Flask(__name__)
REPORTS_DIR = "/var/app/reports"

@app.get("/api/reports/download")
def download_report():
    filename = request.args.get("name", "")
    full_path = os.path.join(REPORTS_DIR, filename)
    return send_file(full_path)`,
    hints: [
      'Что вернёт os.path.join("/var/app/reports", "/etc/passwd") в Python?',
      'В Python os.path.join при встрече аргумента, начинающегося с "/", полностью отбрасывает базовый путь!',
      'Также работают последовательности ../../ и выход через симлинки.',
    ],
    explanation: {
      rootCause:
        'filename из query-параметра напрямую передаётся в os.path.join(REPORTS_DIR, filename) без канонизации пути и проверки границ базовой директории.',
      exploitation:
        'Передав ?name=../../etc/passwd или ?name=/etc/passwd (os.path.join отбросит REPORTS_DIR), атакующий скачивает произвольные файлы с сервера (Arbitrary File Read).',
      fixCode: `from pathlib import Path
from flask import abort

base = Path(REPORTS_DIR).resolve()
if not filename or "/" in filename or "\\\\" in filename:
    abort(400)
target = (base / filename).resolve()
if not target.is_relative_to(base) or not target.is_file():
    abort(403)
return send_file(target)`,
      fixNotes:
        'Используйте Path.resolve() + target.is_relative_to(base) (или flask.send_from_directory с чистым именем файла) и помните про ловушку os.path.join с ведущим "/".',
      interviewChecklist: [
        'Знать особенность os.path.join с абсолютным путём',
        'Применить Path.resolve() + is_relative_to() или send_from_directory',
      ],
    },
  },
  {
    id: 'python-path-traversal-startswith-sibling-10',
    title: 'Python (FastAPI): Проверка префикса пути через str.startswith без разделителя',
    language: 'python',
    category: 'path-traversal',
    difficulty: 'middle',
    tags: ['python', 'fastapi', 'path-traversal', 'sibling-dir', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [10, 11],
    code: `import os
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

app = FastAPI()
BASE_DIR = os.path.realpath("/srv/data/public")

@app.get("/files")
def get_public_file(path: str):
    resolved = os.path.realpath(os.path.join(BASE_DIR, path))
    if not resolved.startswith(BASE_DIR):
        raise HTTPException(status_code=403, detail="Forbidden")
    return FileResponse(resolved)`,
    hints: [
      'Разработчик вызвал os.path.realpath и проверил resolved.startswith(BASE_DIR), но чего не хватает в BASE_DIR?',
      'Представьте, что рядом существует папка /srv/data/public_secrets/keys.txt.',
      'Путь /srv/data/public_secrets/keys.txt начинается с "/srv/data/public", поэтому startswith вернёт True!',
    ],
    explanation: {
      rootCause:
        'Строковая проверка resolved.startswith(BASE_DIR) без завершающего разделителя (os.sep) допускает доступ к соседним директориям, имя которых начинается с того же префикса (sibling directory attack).',
      exploitation:
        'Передав ?path=../public_secrets/tokens.json, атакующий получает resolved = "/srv/data/public_secrets/tokens.json", что проходит startswith("/srv/data/public").',
      fixCode: `from pathlib import Path

base = Path(BASE_DIR)
resolved_path = Path(resolved)
if not resolved_path.is_relative_to(base) or resolved_path == base:
    raise HTTPException(status_code=403, detail="Forbidden")`,
      fixNotes:
        'Используйте pathlib.Path.is_relative_to() или os.path.commonpath([BASE_DIR, resolved]) == BASE_DIR (никогда не проверяйте путь через голый str.startswith без os.sep).',
      interviewChecklist: [
        'Распознать sibling directory bypass при str.startswith без os.sep',
        'Заменить на Path.is_relative_to() или os.path.commonpath()',
      ],
    },
  },

  // Command Injection (2)
  {
    id: 'python-cmdi-subprocess-shell-true-11',
    title: 'Python (FastAPI): Диагностика DNS через subprocess.check_output(..., shell=True)',
    language: 'python',
    category: 'command-injection',
    difficulty: 'junior',
    tags: ['python', 'fastapi', 'subprocess', 'command-injection', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [8, 9],
    code: `import subprocess
from fastapi import FastAPI

app = FastAPI()

@app.get("/api/tools/dns")
def check_dns(domain: str):
    cmd = f"dig +short {domain}"
    out = subprocess.check_output(cmd, shell=True, text=True, timeout=5)
    return {"records": out.splitlines()}`,
    hints: [
      'Что передаётся в subprocess.check_output?',
      'Параметр shell=True запускает /bin/sh -c с интерполированной строкой domain.',
      'Передача domain=example.com;id выполняет произвольную команду на сервере.',
    ],
    explanation: {
      rootCause:
        'Параметр domain конкатенируется в командную строку и запускается через системную оболочку (shell=True).',
      exploitation:
        'Запрос /api/tools/dns?domain=example.com$(cat%20/etc/passwd) или example.com;env даёт немедленный OS Command Injection (RCE).',
      fixCode: `import re

DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")
if not DOMAIN_RE.match(domain) or domain.startswith("-"):
    raise HTTPException(status_code=400, detail="Invalid domain")

out = subprocess.check_output(["dig", "+short", "--", domain], shell=False, text=True, timeout=5)`,
      fixNotes:
        'Отключите shell=True, передавайте аргументы списком с "--" и валидируйте формат домена строгим regex (или используйте чистую Python-библиотеку dnspython / socket без CLI).',
      interviewChecklist: [
        'Найти shell=True + f-string -> RCE',
        'Убрать shell=True, добавить валидацию домена и разделитель "--" (или заменить CLI на библиотеку)',
      ],
    },
  },
  {
    id: 'python-cmdi-tar-argument-injection-12',
    title: 'Python (subprocess): Упаковка каталога через tar без защиты от флагов (--checkpoint-action)',
    language: 'python',
    category: 'command-injection',
    difficulty: 'senior',
    tags: ['python', 'subprocess', 'argument-injection', 'tar', 'p0-track'],
    isVulnerable: true,
    vulnerableLines: [4, 5],
    code: `import subprocess

def create_backup(output_tar: str, target_pattern: str):
    subprocess.run(
        ["tar", "-cf", output_tar, target_pattern],
        cwd="/var/app/exports",
        check=True,
    )`,
    hints: [
      'shell=True здесь не включён! Может ли всё равно произойти выполнение произвольного кода?',
      'Утилита GNU tar поддерживает флаги вроде --checkpoint=1 и --checkpoint-action=exec=sh -c ...!',
      'Если target_pattern (или output_tar) начинается с "--", tar выполнит указанную команду без всякого shell=True (Argument Injection).',
    ],
    explanation: {
      rootCause:
        'Хотя shell=True отключён, пользовательский аргумент target_pattern передаётся в GNU tar без разделителя опций "--" и без проверки на ведущий дефис (Argument Injection).',
      exploitation:
        'Если атакующий контролирует хотя бы два аргумента или wildcard/имя файла вида `--checkpoint-action=exec=id` (либо `-I` / `--use-compress-program=...`), GNU tar запустит произвольную команду.',
      fixCode: `import tarfile
from pathlib import Path

# В Python для архивации лучше использовать встроенный модуль tarfile вместо вызова CLI tar,
# а при работе с внешними утилитами — проверять имена и ставить "--" перед позиционными путями.`,
      fixNotes:
        'Отсутствие shell=True не гарантирует безопасность при передаче пользовательских строк в утилиты вроде tar, git, curl, ffmpeg, find (Argument Injection).',
      interviewChecklist: [
        'Понимать, что Argument Injection работает и при shell=False',
        'Знать опасные флаги GNU tar (--checkpoint-action=exec=..., --use-compress-program)',
        'Заменить CLI tar на встроенный модуль tarfile (или ставить "--" и запрещать ведущий дефис)',
      ],
    },
  },
]

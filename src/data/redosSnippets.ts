import type { Snippet } from '../types/domain'

export const REDOS_SNIPPETS: Snippet[] = [
  {
    id: 'ts-redos-nested-quantifiers-01',
    title: 'TypeScript (Node.js / Express): Вложенные квантификаторы при валидации тегов объявления',
    language: 'javascript',
    category: 'redos',
    difficulty: 'junior',
    tags: ['typescript', 'nodejs', 'redos', 'backtracking'],
    isVulnerable: true,
    vulnerableLines: [3, 8],
    code: `import { Request, Response } from 'express';

const TAGS_REGEX = /^([a-zA-Z0-9]+[-_]?)+$/;

export function updateAdvertTags(req: Request, res: Response) {
  const { tags } = req.body;

  if (typeof tags !== 'string' || !TAGS_REGEX.test(tags)) {
    return res.status(400).json({ error: 'Invalid tags format' });
  }

  return res.json({ status: 'updated', tags });
}`,
    hints: [
      'Посмотрите на структуру регулярного выражения TAGS_REGEX: ^([a-zA-Z0-9]+[-_]?)+$.',
      'Квантификатор [-_]? опционален, поэтому внутренний + и внешний + создают экспоненциальное число разбиений.',
      'Строка из 30 букв с "!" в конце полностью заблокирует однопоточный event loop Node.js.',
    ],
    explanation: {
      rootCause:
        'Вложенные квантификаторы ([a-zA-Z0-9]+[-_]?)+ с опциональным разделителем вызывают экспоненциальный бэктрекинг в V8 при несовпадении в конце строки.',
      exploitation:
        'Отправка {"tags": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!"} блокирует event loop Node.js на секунды/минуты одним запросом (DoS).',
      fixCode: `const TAGS_REGEX = /^[a-zA-Z0-9]+(?:[-_][a-zA-Z0-9]+)*$/;
if (typeof tags !== 'string' || tags.length > 128 || !TAGS_REGEX.test(tags)) {
  return res.status(400).json({ error: 'Invalid tags format' });
}`,
      fixNotes:
        'Сделайте разделитель [-_] обязательным между группами и ограничьте максимальную длину входной строки до вызова regex.',
      interviewChecklist: [
        'Найти вложенные квантификаторы с опциональным разделителем',
        'Указать на блокировку однопоточного event loop Node.js',
        'Переписать на /^[a-zA-Z0-9]+(?:[-_][a-zA-Z0-9]+)*$/ + лимит длины',
      ],
    },
  },
  {
    id: 'ts-redos-user-regexp-02',
    title: 'TypeScript (Node.js): Передача пользовательского регулярного выражения в new RegExp()',
    language: 'javascript',
    category: 'redos',
    difficulty: 'junior',
    tags: ['typescript', 'nodejs', 'regexp'],
    isVulnerable: true,
    vulnerableLines: [21, 26],
    code: `import { Request, Response } from 'express';

interface AuditLogEntry {
  id: number;
  message: string;
}

const RECENT_LOGS: AuditLogEntry[] = [
  { id: 1, message: 'User 4821 updated payout card' },
  { id: 2, message: 'Advert 99102 published in category electronics' },
];

export function filterLogsHandler(req: Request, res: Response) {
  const pattern = String(req.query.pattern || '');
  if (!pattern) {
    return res.status(400).json({ error: 'Pattern is required' });
  }

  let regex: RegExp;
  try {
    regex = new RegExp(pattern, 'i');
  } catch {
    return res.status(400).json({ error: 'Invalid regular expression' });
  }

  const matched = RECENT_LOGS.filter((entry) => regex.test(entry.message));
  return res.json({ items: matched });
}`,
    hints: [
      'Откуда берётся строка pattern для new RegExp(pattern, "i")?',
      'Стандартный движок RegExp в JS использует backtracking и не имеет таймаута.',
      'Пользователь может передать ?pattern=(a%2B)%2B$ или (.*a){20} и повесить процесс Node.js.',
    ],
    explanation: {
      rootCause:
        'Передача произвольного шаблона от клиента в new RegExp() позволяет сформулировать злонамеренную регулярку с катастрофическим бэктрекингом.',
      exploitation:
        'Короткий шаблон от атакующего (например, ([a-zA-Z ]+)+!) подвешивает event loop при вызове regex.test(entry.message).',
      fixCode: `// Поиск подстроки без regex:
const q = pattern.toLowerCase();
const matched = RECENT_LOGS.filter((entry) => entry.message.toLowerCase().includes(q));
// либо использовать библиотеку re2 (линейное время O(n))`,
      fixNotes:
        'Используйте обычный поиск подстроки (includes) или движок с гарантией линейного времени выполнения (библиотека re2).',
      interviewChecklist: [
        'Заметить new RegExp(userInput)',
        'Заменить на includes() или библиотеку re2',
      ],
    },
  },
  {
    id: 'ts-redos-polynomial-trim-03',
    title: 'TypeScript (Node.js): Полиномиальный бэктрекинг при очистке пробелов по краям текста',
    language: 'javascript',
    category: 'redos',
    difficulty: 'senior',
    tags: ['typescript', 'nodejs', 'polynomial-redos'],
    isVulnerable: true,
    vulnerableLines: [3, 11],
    code: `import { Request, Response } from 'express';

const TRIM_MULTI_LINE_RE = /^\\s*(.*?)\\s*$/;

export function normalizeReviewComment(req: Request, res: Response) {
  const rawComment = req.body?.comment;
  if (typeof rawComment !== 'string') {
    return res.status(400).json({ error: 'Comment must be a string' });
  }

  const match = rawComment.match(TRIM_MULTI_LINE_RE);
  const cleaned = match ? match[1] : '';

  return res.json({ comment: cleaned });
}`,
    hints: [
      'Хотя здесь нет вложенных квантификаторов (+)+, посмотрите на ^\\s*(.*?)\\s*$.',
      'Точка (.) по умолчанию не совпадает с \\n! Что будет на длинной строке из пробелов с \\n на конце?',
      'Движок откатывается на O(n^2) шагах при каждом новом старте \\s*. Используйте rawComment.trim().',
    ],
    explanation: {
      rootCause:
        'Паттерн /^\\s*(.*?)\\s*$/ имеет квадратичную сложность O(n^2) на длинных строках из пробелов, оканчивающихся на \\n (так как .*? не матчит \\n).',
      exploitation:
        'Отправка 50-100 КБ пробелов с \\n на конце вызывает заметную блокировку CPU в Node.js.',
      fixCode: `const cleaned = rawComment.trim();`,
      fixNotes:
        'Для обрезки пробельных символов по краям всегда используйте встроенный метод String.prototype.trim().',
      interviewChecklist: [
        'Распознать полиномиальный O(n^2) ReDoS в ^\\s*(.*?)\\s*$',
        'Заменить на встроенный rawComment.trim()',
      ],
    },
  },
  {
    id: 'php-redos-pcre-backtrack-limit-04',
    title: 'PHP (preg_match): Перекрывающиеся ветви альтернации и ловушка pcre.backtrack_limit',
    language: 'php',
    category: 'redos',
    difficulty: 'senior',
    tags: ['php', 'preg_match', 'backtrack-limit'],
    isVulnerable: true,
    vulnerableLines: [7, 10],
    code: `<?php

declare(strict_types=1);

function isCorporateEmailAllowed(string $email): bool
{
    $pattern = '/^([a-z0-9_.-]+|[a-z0-9.-]+)+@[a-z0-9.-]+\\.[a-z]{2,}$/i';
    $result = preg_match($pattern, $email);

    if ($result === 0) {
        return false;
    }

    return true;
}`,
    hints: [
      'Здесь сразу две проблемы: экспоненциальный бэктрекинг в паттерне и проверка результата preg_match().',
      'Обе ветви альтернации ([a-z0-9_.-]+|[a-z0-9.-]+)+ совпадают с одними и теми же символами.',
      'При превышении pcre.backtrack_limit функция preg_match возвращает false (а не 0!), поэтому if ($result === 0) вернёт true!',
    ],
    explanation: {
      rootCause:
        '1) Перекрывающиеся ветви альтернации под квантификатором + вызывают ReDoS. 2) При достижении pcre.backtrack_limit preg_match() возвращает false, поэтому $result === 0 ошибочно пропускает невалидный ввод (return true).',
      exploitation:
        'Длинная строка без @ нагружает воркер PHP-FPM и одновременно обходит проверку валидации, т.к. preg_match возвращает false.',
      fixCode: `if (strlen($email) > 254) {
    return false;
}
$pattern = '/^[a-z0-9_.-]+@[a-z0-9.-]+\\.[a-z]{2,}$/i';
return preg_match($pattern, $email) === 1;`,
      fixNotes:
        'Упростите паттерн без перекрывающейся альтернации, ограничьте длину строки и всегда проверяйте строго $result === 1.',
      interviewChecklist: [
        'Показать ReDoS в перекрывающейся альтернации +',
        'Указать на классический баг PHP: preg_match() === false при backtrack_limit обходит $result === 0',
        'Проверять строго === 1 и упростить регулярку',
      ],
    },
  },
  {
    id: 'php-redos-bbcode-quote-05',
    title: 'PHP (preg_replace): Катастрофический бэктрекинг в парсере пользовательского BBCode',
    language: 'php',
    category: 'redos',
    difficulty: 'middle',
    tags: ['php', 'preg_replace', 'bbcode'],
    isVulnerable: true,
    vulnerableLines: [10],
    code: `<?php

declare(strict_types=1);

function formatUserComment(string $rawText): string
{
    $escaped = htmlspecialchars($rawText, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

    $formatted = preg_replace(
        '/\\[quote\\]((?:[^\\[]+|\\[(?!\\/quote\\]))*)\\[\\/quote\\]/s',
        '<blockquote>$1</blockquote>',
        $escaped
    );

    return $formatted ?? $escaped;
}`,
    hints: [
      'Посмотрите на группу ((?:[^\\[]+|\\[(?!\\/quote\\]))*) с внешним квантификатором *.',
      'Что происходит на длинном тексте с незакрытым [quote] и большим числом символов [ ?',
      'PCRE перебирает альтернативы внутри * и нагружает воркер PHP-FPM на 100% CPU.',
    ],
    explanation: {
      rootCause:
        'Квантификатор * вокруг группы с альтернацией и lookahead ((?:[^\\[]+|\\[(?!\\/quote\\]))*) вызывает глубокий бэктрекинг при незакрытом [quote].',
      exploitation:
        'Длинный комментарий с [quote] и множеством [ без закрывающего [/quote] вешает воркер PHP-FPM.',
      fixCode: `// Использовать конечный автомат / специализированный парсер разметки
// либо простую не-жадную замену с жёстким лимитом длины комментария (например, <= 2000 символов)`,
      fixNotes:
        'Используйте специализированный парсер BBCode/Markdown вместо сложных регулярок и ограничивайте длину комментария.',
      interviewChecklist: [
        'Найти группу с альтернацией под квантификатором *',
        'Предложить парсер с конечным автоматом и лимит длины',
      ],
    },
  },
  {
    id: 'php-redos-user-preg-match-06',
    title: 'PHP (preg_match): Компиляция пользовательского шаблона в правилах автофильтрации',
    language: 'php',
    category: 'redos',
    difficulty: 'junior',
    tags: ['php', 'preg_match', 'user-regex'],
    isVulnerable: true,
    vulnerableLines: [7, 8],
    code: `<?php

declare(strict_types=1);

function matchesSellerAutoRule(string $userRegex, string $buyerMessage): bool
{
    $delimited = '/' . str_replace('/', '\\/', $userRegex) . '/iu';
    $matched = @preg_match($delimited, $buyerMessage);

    return $matched === 1;
}`,
    hints: [
      'Защищает ли str_replace("/", "\\/", $userRegex) от ReDoS?',
      'Пользователь может передать любой шаблон с вложенными квантификаторами или backreferences.',
      'Один запрос с вредоносным шаблоном удерживает воркер PHP-FPM до таймаута.',
    ],
    explanation: {
      rootCause:
        'Компиляция пользовательского $userRegex в preg_match позволяет задать шаблон с экспоненциальным бэктрекингом.',
      exploitation:
        'Продавец сохраняет правило (a+)+$ и отправляет сообщение aaaaaaaaaaaaaaaaaaaaaaaaaa!, блокируя воркер PHP-FPM.',
      fixCode: `// Запретить пользовательские regex: использовать поиск по ключевым словам (str_contains / mb_stripos)
return mb_stripos($buyerMessage, $keyword) !== false;`,
      fixNotes:
        'Замените пользовательские регулярные выражения на поиск по ключевым словам (или проверяйте/исполняйте в изолированном линейном движке RE2).',
      interviewChecklist: [
        'Указать на недоверенный $userRegex в preg_match()',
        'Заменить на поиск подстроки или линейный движок RE2',
      ],
    },
  },
  {
    id: 'java-redos-nested-sku-07',
    title: 'Java (java.util.regex.Pattern): Вложенные квантификаторы при проверке списка артикулов',
    language: 'java',
    category: 'redos',
    difficulty: 'junior',
    tags: ['java', 'regex', 'pattern'],
    isVulnerable: true,
    vulnerableLines: [13],
    code: `package com.marketplace.catalog;

import java.util.regex.Pattern;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SkuBatchController {

    private static final Pattern SKU_LIST_PATTERN =
            Pattern.compile("^([A-Z0-9]+[-_]?)+$");

    @GetMapping("/api/v1/sku/validate")
    public ResponseEntity<Boolean> validateSkuBatch(@RequestParam String codes) {
        boolean valid = SKU_LIST_PATTERN.matcher(codes).matches();
        return ResponseEntity.ok(valid);
    }
}`,
    hints: [
      'В java.util.regex используется движок с возвратами (без встроенного таймаута).',
      'Посмотрите на ^([A-Z0-9]+[-_]?)+$ в SKU_LIST_PATTERN.',
      'Строка "ABC1234567890123456789012345!" исчерпает пул потоков Tomcat.',
    ],
    explanation: {
      rootCause:
        'Вложенные квантификаторы ^([A-Z0-9]+[-_]?)+$ в java.util.regex вызывают экспоненциальный бэктрекинг без ограничения времени.',
      exploitation:
        'Несколько параллельных GET-запросов с ?codes=ABC1234567890123456789012345! полностью занимают пул потоков веб-сервера.',
      fixCode: `private static final Pattern SKU_LIST_PATTERN =
        Pattern.compile("^[A-Z0-9]+(?:[-_][A-Z0-9]+)*$");`,
      fixNotes:
        'Устраните вложенность квантификаторов: ^[A-Z0-9]+(?:[-_][A-Z0-9]+)*$ (или используйте атомарную группировку / ограничение длины codes).',
      interviewChecklist: [
        'Найти вложенные квантификаторы в Pattern.compile',
        'Переписать без неоднозначности (?:[-_][A-Z0-9]+)* и ограничить длину ввода',
      ],
    },
  },
  {
    id: 'java-redos-dynamic-pattern-08',
    title: 'Java (java.util.regex.Pattern): Динамическая компиляция регулярного выражения из запроса',
    language: 'java',
    category: 'redos',
    difficulty: 'junior',
    tags: ['java', 'regex', 're2j'],
    isVulnerable: true,
    vulnerableLines: [20],
    code: `package com.marketplace.search;

import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class CatalogRegexSearchController {

    private static final List<String> SAMPLE_TITLES = List.of(
            "Смартфон Apple iPhone 15 Pro 256GB Titanium",
            "Ноутбук Lenovo ThinkPad X1 Carbon Gen 11"
    );

    @GetMapping("/api/v1/catalog/regex-search")
    public List<String> searchTitles(@RequestParam String queryRegex) {
        Pattern compiled = Pattern.compile(queryRegex, Pattern.CASE_INSENSITIVE);
        return SAMPLE_TITLES.stream()
                .filter(title -> compiled.matcher(title).find())
                .collect(Collectors.toList());
    }
}`,
    hints: [
      'Параметр queryRegex приходит напрямую из запроса и компилируется через java.util.regex.Pattern.',
      'Конструкция (.*a){20} заблокирует поток обработки запроса.',
      'Для пользовательских регулярок в Java используйте com.google.re2j (линейное время O(n)).',
    ],
    explanation: {
      rootCause:
        'Передача пользовательского queryRegex в java.util.regex.Pattern.compile() открывает ReDoS (DoS потоков сервера).',
      exploitation:
        'Передача вредоносной регулярки в queryRegex блокирует рабочий поток Tomcat на сопоставлении заголовков.',
      fixCode: `// Использовать com.google.re2j.Pattern (гарантирует O(n) без бэктрекинга)
// либо обычный поиск подстроки String.contains()`,
      fixNotes:
        'Замените java.util.regex.Pattern на com.google.re2j.Pattern для поддержки пользовательских регулярок за O(n), либо используйте поиск подстроки.',
      interviewChecklist: [
        'Указать на Pattern.compile(queryRegex) от пользователя',
        'Предложить com.google.re2j или поиск подстроки',
      ],
    },
  },
  {
    id: 'java-redos-html-tag-09',
    title: 'Java (java.util.regex.Pattern): Двойной квантификатор звездочки при проверке HTML-разметки',
    language: 'java',
    category: 'redos',
    difficulty: 'middle',
    tags: ['java', 'regex', 'html'],
    isVulnerable: true,
    vulnerableLines: [8],
    code: `package com.marketplace.moderation;

import java.util.regex.Pattern;

public class HtmlSnippetInspector {

    private static final Pattern TAG_VALIDATOR =
            Pattern.compile("^<([a-zA-Z]+)(\\\\s+[a-zA-Z-]+=\"[^\"]*\")*\\\\s*>$");

    public boolean isValidOpeningTag(String rawTag) {
        return TAG_VALIDATOR.matcher(rawTag).matches();
    }
}`,
    hints: [
      'Посмотрите на группу (\\s+[a-zA-Z-]+="[^"]*")* перед \\s*>.',
      'При множестве пробелов и невалидном конце строки возникают варианты распределения пробелов между повторениями.',
      'Для разбора HTML используйте специализированный парсер (например, Jsoup), а не регулярные выражения.',
    ],
    explanation: {
      rootCause:
        'Комбинация \\s+ внутри повторяемой группы (...)* и завершающего \\s* порождает полиномиальный/экспоненциальный бэктрекинг на длинных строках с пробелами без >.',
      exploitation:
        'Передача длинной строки <div a="1"              ! вызывает резкий рост числа шагов сопоставления.',
      fixCode: `// Использовать HTML-парсер Jsoup (Jsoup.parseBodyFragment(rawTag)) и белый список тегов`,
      fixNotes:
        'Разбирайте и валидируйте HTML-фрагменты специализированным парсером (Jsoup), а не регулярными выражениями.',
      interviewChecklist: [
        'Заметить неоднозначность повторения с \\s+ и \\s*',
        'Предложить специализированный HTML-парсер (Jsoup)',
      ],
    },
  },
  {
    id: 'python-redos-fastapi-url-10',
    title: 'Python (re + FastAPI): Блокировка asyncio event loop при валидации URL в async def',
    language: 'python',
    category: 'redos',
    difficulty: 'middle',
    tags: ['python', 'fastapi', 'asyncio', 'redos'],
    isVulnerable: true,
    vulnerableLines: [8, 18],
    code: `import re
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI()

URL_PATTERN = re.compile(
    r"^https?://([a-zA-Z0-9-]+\\.)*([a-zA-Z0-9-]+)+(/[a-zA-Z0-9._~:/?#\\[\\]@!$&'()*+,;=-]*)*$"
)


class WebhookRegistration(BaseModel):
    callback_url: str


@app.post("/api/v1/webhooks")
async def register_webhook(payload: WebhookRegistration):
    if not URL_PATTERN.match(payload.callback_url):
        raise HTTPException(status_code=422, detail="Invalid callback URL")

    return {"registered": payload.callback_url}`,
    hints: [
      'Посмотрите на URL_PATTERN и на то, что эндпоинт объявлен как async def.',
      'В URL_PATTERN есть перекрытие групп домена и вложенный * в пути ((/...*)*).',
      'Синхронный вызов URL_PATTERN.match() внутри async def полностью блокирует event loop Uvicorn для всех клиентов!',
    ],
    explanation: {
      rootCause:
        'Сложная регулярка с перекрывающимися группами и вложенным * в пути вызывает катастрофический бэктрекинг, а синхронный re.match() внутри async def останавливает весь event loop FastAPI/Uvicorn.',
      exploitation:
        'Один запрос с длинным невалидным callback_url замораживает весь воркер Uvicorn.',
      fixCode: `from urllib.parse import urlparse

parsed = urlparse(payload.callback_url)
if len(payload.callback_url) > 2048 or parsed.scheme not in ("http", "https") or not parsed.netloc:
    raise HTTPException(status_code=422, detail="Invalid callback URL")`,
      fixNotes:
        'Разбирайте URL через urllib.parse.urlparse (и ограничивайте максимальную длину строки) вместо сложных регулярок.',
      interviewChecklist: [
        'Найти ReDoS в URL_PATTERN (перекрытие групп и вложенный *)',
        'Отметить блокировку asyncio event loop внутри async def',
        'Заменить на urllib.parse.urlparse + лимит длины',
      ],
    },
  },
  {
    id: 'python-redos-user-compile-11',
    title: 'Python (re.search): Фильтрация текста по пользовательскому регулярному выражению',
    language: 'python',
    category: 'redos',
    difficulty: 'junior',
    tags: ['python', 'fastapi', 're'],
    isVulnerable: true,
    vulnerableLines: [13, 17],
    code: `import re
from fastapi import FastAPI, HTTPException, Query

app = FastAPI()


@app.get("/api/v1/messages/filter")
def filter_message(
    text: str = Query(..., max_length=2000),
    pattern: str = Query(..., max_length=200),
):
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise HTTPException(status_code=400, detail="Bad regex syntax") from exc

    found = bool(compiled.search(text))
    return {"matched": found}`,
    hints: [
      'Спасает ли ограничение max_length=200 для pattern и max_length=2000 для text?',
      'Даже короткий шаблон ^(a+)+$ длиной 8 символов на строке из 35 букв "a!" вызывает миллионы возвратов.',
      'В Python стандартный re не имеет таймаута — используйте google-re2 или re.escape().',
    ],
    explanation: {
      rootCause:
        'Ограничение длины pattern до 200 символов не защищает от ReDoS: стандартный модуль re использует backtracking без таймаута.',
      exploitation:
        'Передача pattern="^(a+)+$" и text="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!" подвешивает обработчик.',
      fixCode: `import re2  # биндинги к линейному движку Google RE2
compiled = re2.compile(pattern)
# либо для поиска подстроки: pattern in text / re.escape(pattern)`,
      fixNotes:
        'Используйте биндинги к линейному движку google-re2 (import re2) или экранируйте пользовательский ввод через re.escape().',
      interviewChecklist: [
        'Показать, что max_length=200 не защищает от ReDoS',
        'Предложить google-re2 или re.escape() / обычный поиск подстроки',
      ],
    },
  },
  {
    id: 'python-redos-resub-slug-12',
    title: 'Python (re.sub): Нормализация разделителей в заголовке с вложенным квантификатором',
    language: 'python',
    category: 'redos',
    difficulty: 'junior',
    tags: ['python', 're.sub', 'slug'],
    isVulnerable: true,
    vulnerableLines: [5],
    code: `import re


def sanitize_listing_slug(raw_title: str) -> str:
    normalized = re.sub(r"^([a-z0-9]+[-_]*)+$", lambda m: m.group(0).lower(), raw_title)
    if normalized != raw_title.lower():
        raise ValueError("Slug contains forbidden characters")
    return normalized`,
    hints: [
      'Посмотрите на регулярное выражение в re.sub: ^([a-z0-9]+[-_]*)+$.',
      'Квантификатор * на [-_]* допускает 0 разделителей, поэтому соседние буквы могут разбиваться множеством способов.',
      'Сделайте разделитель обязательным между сегментами: ^[a-z0-9]+(?:[-_][a-z0-9]+)*$.',
    ],
    explanation: {
      rootCause:
        'Вложенные квантификаторы ^([a-z0-9]+[-_]*)+$ с опциональным [-_]* вызывают экспоненциальный бэктрекинг в Python re при несовпадении символа в конце строки.',
      exploitation:
        'Строка "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!" вызывает зависание функции sanitize_listing_slug.',
      fixCode: `SLUG_RE = re.compile(r"^[a-z0-9]+(?:[-_][a-z0-9]+)*$")
if len(raw_title) > 128 or not SLUG_RE.match(raw_title):
    raise ValueError("Slug contains forbidden characters")
return raw_title.lower()`,
      fixNotes:
        'Запишите паттерн с обязательным разделителем между сегментами (^[a-z0-9]+(?:[-_][a-z0-9]+)*$) и ограничьте длину строки.',
      interviewChecklist: [
        'Найти вложенный квантификатор с [-_]* внутри (...)+',
        'Переписать на ^[a-z0-9]+(?:[-_][a-z0-9]+)*$ + лимит длины',
      ],
    },
  },
]

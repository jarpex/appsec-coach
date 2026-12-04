import type { Snippet } from '../types/domain'

export const SSTI_SNIPPETS: Snippet[] = [
  {
    id: 'go-ssti-text-template-parse-01',
    title: 'Go (text/template): Компиляция пользовательского шаблона автоответа продавца',
    language: 'go',
    category: 'ssti',
    difficulty: 'middle',
    tags: ['go', 'text/template', 'ssti'],
    isVulnerable: true,
    vulnerableLines: [25, 37],
    code: `package autoreply

import (
	"bytes"
	"net/http"
	"text/template"
)

type SellerContext struct {
	ShopName string
	APIToken string
}

func (s *SellerContext) RotateToken() string {
	return "rotated-secret-token"
}

func PreviewReplyHandler(w http.ResponseWriter, r *http.Request) {
	rawTemplate := r.FormValue("template")
	if rawTemplate == "" {
		http.Error(w, "empty template", http.StatusBadRequest)
		return
	}

	tpl, err := template.New("reply").Parse(rawTemplate)
	if err != nil {
		http.Error(w, "invalid template syntax", http.StatusBadRequest)
		return
	}

	ctx := &SellerContext{
		ShopName: "ТехноМаркет",
		APIToken: "sk_live_98a76b54c321",
	}

	var out bytes.Buffer
	if err := tpl.Execute(&out, ctx); err != nil {
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}

	w.Write(out.Bytes())
}`,
    hints: [
      'В Go text/template нельзя выполнить exec.Command напрямую, но что можно делать с переданным в Execute объектом ctx?',
      'Шаблон позволяет читать любые экспортируемые поля и вызывать методы у ctx.',
      'Пользователь может передать {{.APIToken}} (утечка секрета) или {{.RotateToken}} (побочный эффект).',
    ],
    explanation: {
      rootCause:
        'Компиляция пользовательской строки через template.New().Parse(rawTemplate) позволяет обращаться к экспортируемым полям (APIToken) и вызывать методы (RotateToken) переданного объекта контекста.',
      exploitation:
        'Передача template={{.APIToken}} раскрывает секретный токен, а {{.RotateToken}} вызывает метод с побочным эффектом.',
      fixCode: `// Для пользовательских шаблонов использовать простую подстановку без компиляции:
replacer := strings.NewReplacer("{{shop_name}}", "ТехноМаркет")
rendered := replacer.Replace(rawTemplate)`,
      fixNotes:
        'Используйте безопасные подстановки без компиляции (strings.NewReplacer) или передавайте в Execute минимальную DTO-структуру без секретов и методов.',
      interviewChecklist: [
        'Понимать, что SSTI в Go text/template даёт утечку полей контекста и вызов его методов',
        'Предложить strings.NewReplacer или минимальную DTO без секретов/методов',
      ],
    },
  },
  {
    id: 'go-ssti-html-template-sprintf-02',
    title: 'Go (html/template): Подстановка пользовательской строки до вызова Parse()',
    language: 'go',
    category: 'ssti',
    difficulty: 'middle',
    tags: ['go', 'html/template', 'sprintf'],
    isVulnerable: true,
    vulnerableLines: [15, 20],
    code: `package notifications

import (
	"bytes"
	"fmt"
	"html/template"
)

type OrderStatusData struct {
	OrderID     int64
	InternalKey string
}

func RenderOrderBanner(buyerName string, data OrderStatusData) (string, error) {
	raw := fmt.Sprintf(
		"<div class=\\"banner\\">Здравствуйте, %s! Статус заказа #{{.OrderID}}: оплачен.</div>",
		buyerName,
	)

	tpl, err := template.New("banner").Parse(raw)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	if err := tpl.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}`,
    hints: [
      'Используется безопасный html/template, но в какой момент в шаблон попадает buyerName?',
      'buyerName подставляется через fmt.Sprintf ДО вызова .Parse(raw).',
      'Конструкции {{.InternalKey}} или {{.}} в buyerName выполнятся как директивы шаблона.',
    ],
    explanation: {
      rootCause:
        'Параметр buyerName встраивается в исходный текст шаблона через fmt.Sprintf до этапа компиляции Parse(), превращая пользовательский ввод в код шаблона.',
      exploitation:
        'Передача buyerName = "{{.InternalKey}}" или "{{.}}" раскрывает скрытые поля структуры OrderStatusData (а также открывает XSS при вставке HTML).',
      fixCode: `const bannerTpl = \`<div class="banner">Здравствуйте, {{.BuyerName}}! Статус заказа #{{.OrderID}}: оплачен.</div>\``,
      fixNotes:
        'Шаблон должен быть статической константой, а все пользовательские значения обязаны передаваться исключительно через структуру данных в Execute.',
      interviewChecklist: [
        'Заметить fmt.Sprintf до template.Parse()',
        'Сделать шаблон статической константой и передать BuyerName через Execute',
      ],
    },
  },
  {
    id: 'go-ssti-funcmap-getenv-03',
    title: 'Go (text/template + FuncMap): Пользовательский шаблон с опасными функциями в FuncMap',
    language: 'go',
    category: 'ssti',
    difficulty: 'junior',
    tags: ['go', 'text/template', 'funcmap'],
    isVulnerable: true,
    vulnerableLines: [11, 14],
    code: `package campaigns

import (
	"bytes"
	"os"
	"text/template"
)

func RenderCampaignText(userTpl string, vars map[string]string) (string, error) {
	funcs := template.FuncMap{
		"env": os.Getenv,
	}

	tpl, err := template.New("campaign").Funcs(funcs).Parse(userTpl)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	if err := tpl.Execute(&buf, vars); err != nil {
		return "", err
	}
	return buf.String(), nil
}`,
    hints: [
      'Хотя в Execute передаётся простая map[string]string, что передано в .Funcs(...)?',
      'В template.FuncMap добавлена функция os.Getenv под именем "env".',
      'Выражение {{env "DATABASE_URL"}} в userTpl раскроет переменные окружения.',
    ],
    explanation: {
      rootCause:
        'Добавление системных функций вроде os.Getenv в template.FuncMap при компиляции недоверенного шаблона userTpl ведёт к утечке секретов окружения.',
      exploitation:
        'Пользователь передаёт {{env "DATABASE_URL"}} или {{env "AWS_SECRET_ACCESS_KEY"}} и читает переменные окружения сервера.',
      fixCode: `// Убрать os.Getenv из FuncMap; оставлять только чистые функции форматирования строк/дат`,
      fixNotes:
        'В FuncMap для пользовательских шаблонов допустимы только чистые функции форматирования без доступа к окружению, ФС и сети.',
      interviewChecklist: [
        'Найти os.Getenv в template.FuncMap при парсинге userTpl',
        'Убрать опасные функции из FuncMap',
      ],
    },
  },
  {
    id: 'php-ssti-twig-createtemplate-04',
    title: 'PHP (Twig): Компиляция пользовательского текста через createTemplate() без песочницы',
    language: 'php',
    category: 'ssti',
    difficulty: 'junior',
    tags: ['php', 'twig', 'ssti'],
    isVulnerable: true,
    vulnerableLines: [11],
    code: `<?php

declare(strict_types=1);

use Twig\\Environment;
use Twig\\Loader\\ArrayLoader;

function renderSellerEmail(string $customBody, array $orderData): string
{
    $twig = new Environment(new ArrayLoader());
    $template = $twig->createTemplate($customBody);

    return $template->render([
        'order_id' => $orderData['id'],
        'buyer_name' => $orderData['buyer_name'],
    ]);
}`,
    hints: [
      'Можно ли в Twig вызвать произвольную PHP-функцию через встроенные фильтры?',
      '$twig->createTemplate($customBody) компилирует пользовательский ввод без SandboxExtension.',
      'Фильтры вроде {{ [\'id\']|filter(\'system\') }} или {{ [\'id\']|map(\'passthru\') }} дают RCE.',
    ],
    explanation: {
      rootCause:
        'Передача пользовательской строки в $twig->createTemplate() без SandboxExtension позволяет вызывать произвольные PHP-функции через встроенные фильтры Twig (filter, map, sort, reduce).',
      exploitation:
        'Пейлоад {{ [\'id\']|filter(\'system\') }} или {{ [\'cat /etc/passwd\']|map(\'passthru\') }} в $customBody приводит к немедленному RCE.',
      fixCode: `// Подключить Twig\\Extension\\SandboxExtension с жёстким SecurityPolicy
// либо использовать простые плейсхолдеры strtr() без компиляции Twig`,
      fixNotes:
        'Подключайте Twig\\Extension\\SandboxExtension с жёстким белым списком тегов, фильтров и методов (или замените на безопасную подстановку плейсхолдеров).',
      interviewChecklist: [
        'Знать вектор RCE в Twig через фильтры |filter(\'system\') / |map(\'passthru\')',
        'Предложить SandboxExtension с белым списком или отказ от createTemplate',
      ],
    },
  },
  {
    id: 'php-ssti-twig-interpolation-05',
    title: 'PHP (Twig): Склейка пользовательского ввода в шаблон до его компиляции',
    language: 'php',
    category: 'ssti',
    difficulty: 'junior',
    tags: ['php', 'twig', 'ssti'],
    isVulnerable: true,
    vulnerableLines: [10, 11],
    code: `<?php

declare(strict_types=1);

use Twig\\Environment;
use Twig\\Loader\\ArrayLoader;

function buildGreetingMessage(Environment $twig, string $userNickname, int $bonusPoints): string
{
    $source = "Привет, {$userNickname}! На вашем счете доступно {{ points }} бонусов.";
    $template = $twig->createTemplate($source);

    return $template->render(['points' => $bonusPoints]);
}`,
    hints: [
      '$bonusPoints передаётся безопасно через render(). А $userNickname?',
      'Переменная $userNickname интерполируется в строку шаблона $source до вызова createTemplate().',
      'Любой Twig-пейлоад в $userNickname скомпилируется и выполнится (RCE).',
    ],
    explanation: {
      rootCause:
        'Интерполяция {$userNickname} в исходный код шаблона до вызова $twig->createTemplate($source) позволяет пользователю внедрить директивы Twig.',
      exploitation:
        'Никнейм {{ [\'id\']|filter(\'system\') }} компилируется движком и выполняет системную команду на сервере.',
      fixCode: `$source = 'Привет, {{ nickname }}! На вашем счете доступно {{ points }} бонусов.';
$template = $twig->createTemplate($source);
return $template->render(['nickname' => $userNickname, 'points' => $bonusPoints]);`,
      fixNotes:
        'Шаблон должен быть статическим, а все пользовательские данные обязаны передаваться через массив контекста render().',
      interviewChecklist: [
        'Найти интерполяцию {$userNickname} до createTemplate()',
        'Передать nickname через массив аргументов render()',
      ],
    },
  },
  {
    id: 'php-ssti-laravel-blade-render-06',
    title: 'PHP (Laravel Blade): Динамический рендеринг пользовательской разметки через Blade::render()',
    language: 'php',
    category: 'ssti',
    difficulty: 'junior',
    tags: ['php', 'laravel', 'blade', 'rce'],
    isVulnerable: true,
    vulnerableLines: [17],
    code: `<?php

namespace App\\Http\\Controllers\\Api;

use App\\Http\\Controllers\\Controller;
use Illuminate\\Http\\JsonResponse;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Blade;

class NotificationPreviewController extends Controller
{
    public function preview(Request $request): JsonResponse
    {
        $templateMarkup = (string) $request->input('markup', '');
        $user = $request->user();

        $rendered = Blade::render($templateMarkup, [
            'name' => $user->name,
            'balance' => $user->balance,
        ]);

        return response()->json(['html' => $rendered]);
    }
}`,
    hints: [
      'Во что компилируется шаблон Blade под капотом?',
      'Blade транслирует директивы напрямую в нативный PHP-код (без песочницы).',
      'Вызов Blade::render($templateMarkup, ...) даёт RCE через @php ... @endphp или {{ system(\'id\') }}.',
    ],
    explanation: {
      rootCause:
        'Blade компилирует шаблоны напрямую в исполняемый PHP-код без песочницы. Вызов Blade::render() на пользовательской строке равносилен eval().',
      exploitation:
        'Передача markup = "@php system(\'id\'); @endphp" или "{{ system(\'id\') }}" приводит к мгновенному RCE.',
      fixCode: `// Не использовать Blade::render() на недоверенных данных.
// Использовать безопасную подстановку плейсхолдеров (strtr) или Mustache.`,
      fixNotes:
        'Никогда не передавайте пользовательский ввод в Blade::render(). Используйте безопасные текстовые подстановки или логически-ограниченные движки без выполнения кода.',
      interviewChecklist: [
        'Понимать, что Blade::render() компилирует ввод в нативный PHP (RCE через @php)',
        'Заменить на безопасную подстановку плейсхолдеров',
      ],
    },
  },
  {
    id: 'java-ssti-freemarker-default-07',
    title: 'Java (Freemarker): Загрузка пользовательского шаблона через StringReader с настройками по умолчанию',
    language: 'java',
    category: 'ssti',
    difficulty: 'middle',
    tags: ['java', 'freemarker', 'ssti'],
    isVulnerable: true,
    vulnerableLines: [18, 20, 25],
    code: `package com.marketplace.documents;

import freemarker.template.Configuration;
import freemarker.template.Template;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.Map;

public class CustomInvoiceRenderer {

    private final Configuration cfg;

    public CustomInvoiceRenderer() {
        this.cfg = new Configuration(Configuration.VERSION_2_3_32);
    }

    public String render(String userTemplateContent, Map<String, Object> model) throws Exception {
        Template template = new Template(
                "user_invoice",
                new StringReader(userTemplateContent),
                cfg
        );

        StringWriter writer = new StringWriter();
        template.process(model, writer);
        return writer.toString();
    }
}`,
    hints: [
      'Что разрешает Freemarker Configuration по умолчанию для встроенного оператора ?new()?',
      'По умолчанию ?new() может инстанцировать freemarker.template.utility.Execute!',
      'Нужно задать TemplateClassResolver.ALLOWS_NOTHING_RESOLVER и setAPIBuiltinEnabled(false).',
    ],
    explanation: {
      rootCause:
        'По умолчанию Freemarker разрешает конструкцию ?new(), позволяющую создавать встроенные утилитарные классы (Execute, ObjectConstructor) и выполнять системные команды.',
      exploitation:
        'Передача <#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")} в userTemplateContent приводит к RCE.',
      fixCode: `this.cfg = new Configuration(Configuration.VERSION_2_3_32);
this.cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);
this.cfg.setAPIBuiltinEnabled(false);`,
      fixNotes:
        'Настройте cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER) и cfg.setAPIBuiltinEnabled(false).',
      interviewChecklist: [
        'Знать вектор RCE в Freemarker через ?new() и utility.Execute',
        'Указать ALLOWS_NOTHING_RESOLVER + setAPIBuiltinEnabled(false)',
      ],
    },
  },
  {
    id: 'java-ssti-thymeleaf-preprocessing-08',
    title: 'Java (Thymeleaf): Инъекция через препроцессинг выражений __${...}__',
    language: 'java',
    category: 'ssti',
    difficulty: 'senior',
    tags: ['java', 'thymeleaf', 'spel', 'preprocessing'],
    isVulnerable: true,
    vulnerableLines: [5],
    code: `<!DOCTYPE html>
<html xmlns:th="http://www.thymeleaf.org" lang="ru">
<body>
  <div class="alert-box">
    <p th:text="#{__\${param.messageKey}__}">Системное уведомление</p>
  </div>
</body>
</html>`,
    hints: [
      'Обратите внимание на двойное подчёркивание __${...}__ внутри #{...}.',
      'В Thymeleaf __${...}__ запускает препроцессинг выражения до разбора основного выражения.',
      'Передача SpEL-выражения вроде T(java.lang.Runtime).getRuntime().exec(...) в param.messageKey даёт RCE.',
    ],
    explanation: {
      rootCause:
        'Препроцессинг __${param.messageKey}__ в Thymeleaf вычисляет выражение до разбора #{...}, позволяя выполнить произвольный SpEL-код из параметра запроса.',
      exploitation:
        'Передача в messageKey конструкции с вызовом T(java.lang.Runtime).getRuntime().exec("id") приводит к выполнению кода на сервере.',
      fixCode: `<p th:text="\${messages[param.messageKey]}">Системное уведомление</p>
<!-- без препроцессинга __\${...}__ и с проверкой ключа по whitelist -->`,
      fixNotes:
        'Избегайте препроцессинга __${...}__ на пользовательских параметрах и проверяйте ключ сообщения по строгому белому списку.',
      interviewChecklist: [
        'Распознать опасный препроцессинг __${...}__ в Thymeleaf',
        'Указать на выполнение SpEL (RCE) и убрать препроцессинг',
      ],
    },
  },
  {
    id: 'java-ssti-thymeleaf-viewname-09',
    title: 'Java (Spring MVC + Thymeleaf): Управление именем возвращаемого представления из запроса',
    language: 'java',
    category: 'ssti',
    difficulty: 'middle',
    tags: ['java', 'spring-mvc', 'thymeleaf', 'spel'],
    isVulnerable: true,
    vulnerableLines: [13],
    code: `package com.marketplace.pages;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class PromoLandingController {

    @GetMapping("/promo/view")
    public String showPromoPage(@RequestParam String fragment, Model model) {
        model.addAttribute("title", "Специальное предложение");
        return "promo/layouts :: " + fragment;
    }
}`,
    hints: [
      'Контроллер возвращает строку имени представления в ThymeleafViewResolver.',
      'Как Thymeleaf обрабатывает селектор фрагмента после "::"?',
      'Если fragment содержит __${T(java.lang.Runtime).getRuntime().exec(\'id\')}__::.x, Thymeleaf вычислит SpEL!',
    ],
    explanation: {
      rootCause:
        'Конкатенация пользовательского параметра fragment в возвращаемое имя представления ("promo/layouts :: " + fragment) передаётся в ThymeleafViewResolver, где поддерживается препроцессинг SpEL-выражений.',
      exploitation:
        'Запрос ?fragment=__${T(java.lang.Runtime).getRuntime().exec(\'id\')}__::.x вызывает удалённое выполнение кода при разрешении фрагмента.',
      fixCode: `private static final Map<String, String> ALLOWED_FRAGMENTS = Map.of(
    "hero", "promo/layouts :: hero",
    "faq", "promo/layouts :: faq"
);
// возвращать ALLOWED_FRAGMENTS.getOrDefault(fragment, "promo/layouts :: hero")`,
      fixNotes:
        'Имя шаблона или фрагмента должно выбираться из фиксированного словаря (Map) разрешённых значений.',
      interviewChecklist: [
        'Знать вектор Thymeleaf View Name / Fragment Manipulation -> SpEL RCE',
        'Использовать фиксированный Map разрешённых фрагментов',
      ],
    },
  },
  {
    id: 'python-ssti-jinja2-from-string-10',
    title: 'Python (Jinja2): Рендеринг пользовательского шаблона через Environment().from_string()',
    language: 'python',
    category: 'ssti',
    difficulty: 'junior',
    tags: ['python', 'jinja2', 'fastapi'],
    isVulnerable: true,
    vulnerableLines: [17],
    code: `from fastapi import FastAPI, HTTPException
from jinja2 import Environment, TemplateError
from pydantic import BaseModel

app = FastAPI()
jinja_env = Environment(autoescape=True)


class TemplatePreviewRequest(BaseModel):
    template_text: str
    seller_name: str


@app.post("/api/v1/templates/preview")
def preview_seller_template(req: TemplatePreviewRequest):
    try:
        tpl = jinja_env.from_string(req.template_text)
        rendered = tpl.render(seller_name=req.seller_name)
        return {"preview": rendered}
    except TemplateError as exc:
        raise HTTPException(status_code=400, detail="Template syntax error") from exc`,
    hints: [
      'Спасает ли autoescape=True в Environment от SSTI?',
      'autoescape=True защищает только от XSS, но не ограничивает доступ к __class__, __mro__, __subclasses__().',
      'Используйте jinja2.sandbox.SandboxedEnvironment или string.Template.',
    ],
    explanation: {
      rootCause:
        'Environment(autoescape=True).from_string(req.template_text) компилирует пользовательский шаблон без песочницы, позволяя обращаться к внутренним атрибутам Python.',
      exploitation:
        'Через цепочку {{ "".__class__.__mro__[1].__subclasses__() }} (или cycler/joiner.__init__.__globals__) атакующий находит os/subprocess.Popen и получает RCE.',
      fixCode: `from jinja2.sandbox import SandboxedEnvironment
jinja_env = SandboxedEnvironment(autoescape=True)
# либо string.Template для простых подстановок`,
      fixNotes:
        'Используйте jinja2.sandbox.SandboxedEnvironment (передавая в контекст только примитивы) или некомпилируемые подстановки вроде string.Template.',
      interviewChecklist: [
        'Понимать, что autoescape=True защищает от XSS, но не от SSTI',
        'Предложить SandboxedEnvironment или string.Template',
      ],
    },
  },
  {
    id: 'python-ssti-flask-fstring-11',
    title: 'Python (Flask): Форматирование f-строки до передачи в render_template_string()',
    language: 'python',
    category: 'ssti',
    difficulty: 'junior',
    tags: ['python', 'flask', 'jinja2', 'f-string'],
    isVulnerable: true,
    vulnerableLines: [9, 13, 17],
    code: `from flask import Flask, request, render_template_string

app = Flask(__name__)


@app.get("/unsubscribe")
def unsubscribe_page():
    email = request.args.get("email", "unknown")
    template = f"""
    <html>
      <body>
        <h2>Отписка от рассылки</h2>
        <p>Адрес {email} успешно исключен из списка рассылки.</p>
      </body>
    </html>
    """
    return render_template_string(template)`,
    hints: [
      'Куда попадает переменная email до вызова render_template_string?',
      'f-строка подставляет email в исходный код шаблона Jinja2.',
      'Во Flask из шаблона доступны {{ config[\'SECRET_KEY\'] }} и url_for.__globals__ (RCE).',
    ],
    explanation: {
      rootCause:
        'Встраивание email через f-string до вызова render_template_string(template) превращает пользовательский ввод в код шаблона Jinja2.',
      exploitation:
        'Запрос ?email={{config["SECRET_KEY"]}} раскрывает секретный ключ Flask, а ?email={{url_for.__globals__.os.popen("id").read()}} даёт RCE.',
      fixCode: `TEMPLATE = """<html><body><h2>Отписка от рассылки</h2><p>Адрес {{ email }} успешно исключен.</p></body></html>"""
return render_template_string(TEMPLATE, email=email)`,
      fixNotes:
        'Храните шаблон как статическую строку/файл и передавайте email именованным аргументом: render_template_string(TEMPLATE, email=email).',
      interviewChecklist: [
        'Найти f-string интерполяцию до render_template_string()',
        'Передать email параметром в render_template_string(TEMPLATE, email=email)',
      ],
    },
  },
  {
    id: 'python-ssti-jinja2-sandbox-context-12',
    title: 'Python (Jinja2 SandboxedEnvironment): Передача чувствительных объектов в песочницу',
    language: 'python',
    category: 'ssti',
    difficulty: 'middle',
    tags: ['python', 'jinja2', 'sandbox'],
    isVulnerable: true,
    vulnerableLines: [14],
    code: `from flask import Flask, request
from jinja2.sandbox import SandboxedEnvironment

app = Flask(__name__)
app.config["SECRET_KEY"] = "prod-jwt-signing-secret-991"
sandbox = SandboxedEnvironment()


@app.post("/api/v1/widgets/render")
def render_widget():
    user_tpl = request.json.get("template", "")
    tpl = sandbox.from_string(user_tpl)
    output = tpl.render(
        app_config=app.config,
        shop_title="Официальный магазин",
    )
    return {"html": output}`,
    hints: [
      'Здесь уже используется SandboxedEnvironment! В чём тогда проблема?',
      'SandboxedEnvironment блокирует dunder-атрибуты (__class__), но не ключи словаря, явно переданного в render().',
      'Передача app.config в контекст позволяет прочитать {{ app_config["SECRET_KEY"] }}.',
    ],
    explanation: {
      rootCause:
        'SandboxedEnvironment блокирует доступ к dunder-атрибутам (__class__, __globals__), но не запрещает чтение ключей словарей и публичных атрибутов объектов, явно переданных в tpl.render().',
      exploitation:
        'Пользователь передаёт template = "{{ app_config[\'SECRET_KEY\'] }}" и извлекает секретный ключ подписи JWT.',
      fixCode: `output = tpl.render(
    shop_title="Официальный магазин",
)`,
      fixNotes:
        'Передавайте в контекст SandboxedEnvironment только плоские примитивы, специально подготовленные для отображения (никаких app.config или ORM-моделей).',
      interviewChecklist: [
        'Понимать границы защиты SandboxedEnvironment (не защищает от утечки переданного контекста)',
        'Убрать app.config из tpl.render()',
      ],
    },
  },
]

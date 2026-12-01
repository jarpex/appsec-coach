import type { Snippet } from '../types/domain'

export const OPEN_REDIRECT_SNIPPETS: Snippet[] = [
  {
    id: 'go-open-redirect-logout-01',
    title: 'Go (net/http): Прямой редирект по параметру next после выхода из аккаунта',
    language: 'go',
    category: 'open-redirect',
    difficulty: 'junior',
    tags: ['go', 'net/http', 'open-redirect'],
    isVulnerable: true,
    vulnerableLines: [17, 22],
    code: `package auth

import (
	"net/http"
)

func LogoutHandler(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
	})

	next := r.URL.Query().Get("next")
	if next == "" {
		next = "/"
	}

	http.Redirect(w, r, next, http.StatusFound)
}`,
    hints: [
      'Куда может вести query-параметр ?next= при вызове http.Redirect?',
      'Параметр next никак не проверяется на относительность пути.',
      'Ссылка /logout?next=https://evil-phish.tld перенаправит пользователя на фишинговый сайт.',
    ],
    explanation: {
      rootCause:
        'Передача невалидированного query-параметра next напрямую в http.Redirect открывает Open Redirect.',
      exploitation:
        'Атакующий распространяет ссылку на легитимном домене ?next=https://phishing.tld, повышая доверие жертвы к переходу после выхода.',
      fixCode: `u, err := url.Parse(next)
if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
	next = "/"
}
http.Redirect(w, r, next, http.StatusFound)`,
      fixNotes:
        'Принимайте только относительные пути внутри сайта, проверяя через url.Parse, что Scheme и Host пусты, а путь не начинается с // или /\\.',
      interviewChecklist: [
        'Найти прямой http.Redirect(..., next)',
        'Проверить Scheme == "" && Host == "" и одиночный ведущий /',
      ],
    },
  },
  {
    id: 'go-open-redirect-slash-bypass-02',
    title: 'Go (net/http): Обход проверки strings.HasPrefix(next, "/") через //evil.com',
    language: 'go',
    category: 'open-redirect',
    difficulty: 'middle',
    tags: ['go', 'net/http', 'protocol-relative'],
    isVulnerable: true,
    vulnerableLines: [10, 14],
    code: `package auth

import (
	"net/http"
	"strings"
)

func PostLoginRedirect(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("redirect_to")
	if target == "" || !strings.HasPrefix(target, "/") {
		target = "/profile"
	}

	http.Redirect(w, r, target, http.StatusSeeOther)
}`,
    hints: [
      'Проверка !strings.HasPrefix(target, "/") уже есть. Какой URL начинается с /, но ведёт на внешний сайт?',
      'Protocol-relative URL вида //attacker.tld или /\\attacker.tld начинается с /.',
      'Браузеры воспринимают Location: //attacker.tld как переход на внешний домен!',
    ],
    explanation: {
      rootCause:
        'Проверка одного ведущего слеша пропускает protocol-relative URL (//attacker.tld) и строки с обратным слешем (/\\attacker.tld), которые браузеры трактуют как внешний переход.',
      exploitation:
        'Запрос ?redirect_to=//attacker.tld проходит HasPrefix("/") и перенаправляет пользователя после логина на attacker.tld.',
      fixCode: `u, err := url.Parse(target)
if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(target, "/") ||
	strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\\\") {
	target = "/profile"
}`,
      fixNotes:
        'Запрещайте второй символ / и \\ после ведущего слеша и проверяйте через url.Parse, что u.Host == "" и u.Scheme == "".',
      interviewChecklist: [
        'Знать обход HasPrefix("/") через //evil.com и /\\evil.com',
        'Добавить проверку u.Host == "" && u.Scheme == "" и запрет // и /\\',
      ],
    },
  },
  {
    id: 'go-open-redirect-oauth-prefix-03',
    title: 'Go (OAuth2 / SSO): Нестрогая проверка префикса redirect_uri при выдаче authorization code',
    language: 'go',
    category: 'open-redirect',
    difficulty: 'middle',
    tags: ['go', 'oauth2', 'sso'],
    isVulnerable: true,
    vulnerableLines: [18, 35],
    code: `package oauth

import (
	"net/http"
	"net/url"
	"strings"
)

type OAuthClient struct {
	ClientID        string
	BaseRedirectURI string
}

func AuthorizeEndpoint(w http.ResponseWriter, r *http.Request, client OAuthClient) {
	redirectURI := r.URL.Query().Get("redirect_uri")
	state := r.URL.Query().Get("state")

	if !strings.HasPrefix(redirectURI, client.BaseRedirectURI) {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}

	code := issueAuthorizationCode(client.ClientID)
	callback, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "malformed uri", http.StatusBadRequest)
		return
	}

	q := callback.Query()
	q.Set("code", code)
	q.Set("state", state)
	callback.RawQuery = q.Encode()

	http.Redirect(w, r, callback.String(), http.StatusFound)
}

func issueAuthorizationCode(clientID string) string {
	return "auth_code_918273645"
}`,
    hints: [
      'Что может пойти не так при проверке strings.HasPrefix(redirectURI, "https://partner.example.ru")?',
      'Домен https://partner.example.ru.attacker.tld или https://partner.example.ru@attacker.tld начинается с того же префикса!',
      'В OAuth 2.0 redirect_uri должен сравниваться по строгому посимвольному равенству (exact match) со списком зарегистрированных URI.',
    ],
    explanation: {
      rootCause:
        'Префиксная проверка strings.HasPrefix(redirectURI, client.BaseRedirectURI) пропускает поддомены/домены вида https://partner.example.ru.attacker.tld и userinfo-URL @attacker.tld.',
      exploitation:
        'Атакующий передаёт redirect_uri=https://partner.example.ru.attacker.tld/cb, и одноразовый authorization code уходит на его сервер — полный Account Takeover.',
      fixCode: `// По RFC 6749 (OAuth 2.0) — строгое сравнение со списком зарегистрированных URI:
if !slices.Contains(client.AllowedRedirectURIs, redirectURI) {
	http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
	return
}`,
      fixNotes:
        'Согласно спецификации OAuth 2.0, redirect_uri должен сверяться по строгому посимвольному равенству со списком заранее зарегистрированных URI клиента.',
      interviewChecklist: [
        'Показать обход strings.HasPrefix через .attacker.tld и @attacker.tld',
        'Указать на критичность в OAuth2 (утечка authorization code -> Account Takeover)',
        'Требовать точное совпадение (exact match) со списком зарегистрированных URI',
      ],
    },
  },
  {
    id: 'php-open-redirect-location-04',
    title: 'PHP: Невалидированный заголовок Location при переключении региона или языка',
    language: 'php',
    category: 'open-redirect',
    difficulty: 'junior',
    tags: ['php', 'header-location'],
    isVulnerable: true,
    vulnerableLines: [6, 15],
    code: `<?php

declare(strict_types=1);

$region = (string) ($_POST['region'] ?? 'msk');
$returnUrl = (string) ($_POST['return_url'] ?? '/');

setcookie('user_region', $region, [
    'expires' => time() + 86400 * 30,
    'path' => '/',
    'httponly' => true,
    'samesite' => 'Lax',
]);

header('Location: ' . $returnUrl, true, 302);
exit;`,
    hints: [
      'Куда попадает параметр $_POST["return_url"]?',
      'Значение напрямую подставляется в заголовок Location без проверки домена или относительности.',
      'После отправки формы пользователь может быть перенаправлен на фишинговый сайт.',
    ],
    explanation: {
      rootCause:
        'Прямая подстановка POST-параметра return_url в HTTP-заголовок Location без валидации.',
      exploitation:
        'Злоумышленник подделывает форму (или передаёт return_url=https://evil.tld) и уводит пользователя на внешний ресурс.',
      fixCode: `$parts = parse_url($returnUrl);
if (!$parts || isset($parts['scheme']) || isset($parts['host']) || !str_starts_with($returnUrl, '/') || str_starts_with($returnUrl, '//')) {
    $returnUrl = '/';
}`,
      fixNotes:
        'Проверяйте return_url на отсутствие scheme/host (строго относительный путь) или сверяйте хост со списком доверенных доменов.',
      interviewChecklist: [
        'Найти невалидированный $returnUrl в header("Location: ...")',
        'Ограничить только относительными путями (без scheme/host и без //)',
      ],
    },
  },
  {
    id: 'php-open-redirect-regex-05',
    title: 'PHP: Незаякоренное регулярное выражение при проверке домена редиректа',
    language: 'php',
    category: 'open-redirect',
    difficulty: 'middle',
    tags: ['php', 'regex', 'open-redirect'],
    isVulnerable: true,
    vulnerableLines: [7],
    code: `<?php

declare(strict_types=1);

function redirectAfterVerification(string $nextUrl): never
{
    $isAllowed = preg_match('#^https://(www\\.)?marketplace\\.ru#i', $nextUrl) === 1;

    if (!$isAllowed) {
        $nextUrl = 'https://marketplace.ru/account';
    }

    header('Location: ' . $nextUrl, true, 302);
    exit;
}`,
    hints: [
      'Посмотрите на конец регулярного выражения #^https://(www\\.)?marketplace\\.ru#i.',
      'В регулярке нет конца строки ($) или разделителя пути (/).',
      'Домены https://marketplace.ru.evil.com и https://marketplace.ru@evil.com успешно проходят preg_match!',
    ],
    explanation: {
      rootCause:
        'В регулярном выражении отсутствует якорь конца авторитетной части URL (/ или $), что позволяет приписать любой суффикс домена или @evil.com.',
      exploitation:
        'Передача https://marketplace.ru.evil.com или https://marketplace.ru@evil.com проходит регулярку и уводит жертву на evil.com.',
      fixCode: `$parts = parse_url($nextUrl);
$allowedHosts = ['marketplace.ru', 'www.marketplace.ru'];
if (!$parts || ($parts['scheme'] ?? '') !== 'https' || !in_array(strtolower($parts['host'] ?? ''), $allowedHosts, true)) {
    $nextUrl = 'https://marketplace.ru/account';
}`,
      fixNotes:
        'Разбирайте URL через parse_url(), проверяйте scheme === "https" и сравнивайте host по строгому равенству со списком разрешённых доменов.',
      interviewChecklist: [
        'Показать обход регулярки без $ / / через .evil.com и @evil.com',
        'Заменить regex на parse_url() + whitelist хостов',
      ],
    },
  },
  {
    id: 'php-open-redirect-oauth-host-only-06',
    title: 'PHP (OAuth / SSO): Проверка только домена redirect_uri без фиксации пути callback',
    language: 'php',
    category: 'open-redirect',
    difficulty: 'senior',
    tags: ['php', 'oauth2', 'sso', 'referer-leak'],
    isVulnerable: true,
    vulnerableLines: [7, 16],
    code: `<?php

declare(strict_types=1);

function handleSsoConsent(string $redirectUri, string $token): never
{
    $host = parse_url($redirectUri, PHP_URL_HOST);
    $allowedHosts = ['seller.marketplace.ru', 'analytics.marketplace.ru'];

    if (!is_string($host) || !in_array(strtolower($host), $allowedHosts, true)) {
        http_response_code(400);
        exit('Untrusted redirect_uri host');
    }

    $separator = str_contains($redirectUri, '?') ? '&' : '?';
    header('Location: ' . $redirectUri . $separator . 'access_token=' . urlencode($token), true, 302);
    exit;
}`,
    hints: [
      'Домен проверен строго по whitelist. В чём проблема при выдаче SSO access_token?',
      'Проверяется только хост, но не путь (path) и схема (https)!',
      'Атакующий может указать страницу с Open Redirect или UGC на том же домене и перехватить токен через Referer (плюс токен не должен передаваться в query в OAuth).',
    ],
    explanation: {
      rootCause:
        'Проверка только хоста без фиксации точного пути callback (и схемы https) позволяет направить OAuth/SSO токен на любую страницу доверенного домена (например, с Open Redirect или внешними ресурсами).',
      exploitation:
        'Указание redirect_uri = https://seller.marketplace.ru/go?to=https://evil.tld приводит к утечке access_token (и в целом через Referer при загрузке внешних ресурсов).',
      fixCode: `$registeredCallbacks = [
    'https://seller.marketplace.ru/auth/callback',
    'https://analytics.marketplace.ru/auth/callback',
];
if (!in_array($redirectUri, $registeredCallbacks, true)) {
    http_response_code(400);
    exit('Invalid redirect_uri');
}
// + использовать authorization code flow вместо передачи access_token в query`,
      fixNotes:
        'Для OAuth/SSO фиксируйте полный URI с точностью до схемы и пути и используйте Authorization Code + PKCE вместо передачи токена в URL.',
      interviewChecklist: [
        'Понять риск Open Redirect Chaining / утечки токена через Referer при проверке только домена',
        'Требовать точный match полного callback URI (схема + хост + путь)',
      ],
    },
  },
  {
    id: 'ts-open-redirect-express-slash-07',
    title: 'TypeScript (Express): Обход проверки startsWith("/") в обработчике входа',
    language: 'javascript',
    category: 'open-redirect',
    difficulty: 'junior',
    tags: ['typescript', 'express', 'protocol-relative'],
    isVulnerable: true,
    vulnerableLines: [14, 15],
    code: `import { Request, Response } from 'express';

export async function loginHandler(req: Request, res: Response) {
  const { email, password } = req.body;
  const nextParam = typeof req.query.next === 'string' ? req.query.next : '/dashboard';

  const user = await verifyCredentials(email, password);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  req.session.userId = user.id;

  if (nextParam.startsWith('/')) {
    return res.redirect(nextParam);
  }

  return res.redirect('/dashboard');
}

async function verifyCredentials(email: string, password: string) {
  return email && password ? { id: 42 } : null;
}`,
    hints: [
      'Какая строка проходит nextParam.startsWith("/"), но уводит из приложения?',
      'Protocol-relative URL //evil.com или /\\evil.com.',
      'Проверяйте origin через new URL(nextParam, "https://placeholder.local").origin === "https://placeholder.local" и запрещайте // и /\\.',
    ],
    explanation: {
      rootCause:
        'Express res.redirect() отправляет строку в Location без нормализации, поэтому //evil.com и /\\evil.com проходят проверку startsWith("/").',
      exploitation:
        'Передача ?next=//evil.com после входа перенаправляет пользователя на внешний сайт.',
      fixCode: `const parsed = new URL(nextParam, 'https://placeholder.local');
if (parsed.origin === 'https://placeholder.local' && nextParam.startsWith('/') && !nextParam.startsWith('//') && !nextParam.startsWith('/\\\\')) {
  return res.redirect(parsed.pathname + parsed.search + parsed.hash);
}`,
      fixNotes:
        'Валидируйте через new URL(nextParam, "https://placeholder.local") и убеждайтесь, что origin не изменился и строка не начинается с // или /\\.',
      interviewChecklist: [
        'Показать обход startsWith("/") через //evil.com',
        'Валидировать через new URL(..., placeholder) + запрет // и /\\',
      ],
    },
  },
  {
    id: 'ts-open-redirect-oauth-regex-08',
    title: 'TypeScript (OAuth2 Authorize): Проверка поддомена через регулярное выражение без границы хоста',
    language: 'javascript',
    category: 'open-redirect',
    difficulty: 'middle',
    tags: ['typescript', 'oauth2', 'regex'],
    isVulnerable: true,
    vulnerableLines: [3, 9],
    code: `import { Request, Response } from 'express';

const TRUSTED_SUBDOMAIN_RE = /^https:\\/\\/[a-z0-9-]+\\.example\\.com/;

export function oauthAuthorize(req: Request, res: Response) {
  const redirectUri = String(req.query.redirect_uri || '');
  const state = String(req.query.state || '');

  if (!TRUSTED_SUBDOMAIN_RE.test(redirectUri)) {
    return res.status(400).json({ error: 'Invalid redirect_uri' });
  }

  const authCode = generateOneTimeCode(req.user!.id);
  const target = new URL(redirectUri);
  target.searchParams.set('code', authCode);
  target.searchParams.set('state', state);

  return res.redirect(302, target.toString());
}

function generateOneTimeCode(userId: string): string {
  return \`code_\${userId}_\${Date.now()}\`;
}`,
    hints: [
      'Посмотрите на регулярное выражение TRUSTED_SUBDOMAIN_RE на строке 3.',
      'После \\.example\\.com нет границы конца хоста ($ или /).',
      'Адрес https://lk.example.com.attacker.tld/cb пройдёт регулярку и получит authCode!',
    ],
    explanation: {
      rootCause:
        'Отсутствие границы конца имени хоста в TRUSTED_SUBDOMAIN_RE позволяет дописать произвольный домен после .example.com.',
      exploitation:
        'Передача redirect_uri=https://lk.example.com.attacker.tld/cb приводит к отправке authCode на сервер атакующего.',
      fixCode: `const REGISTERED_CALLBACKS = new Set([
  'https://lk.example.com/oauth/callback',
  'https://pro.example.com/oauth/callback',
]);
if (!REGISTERED_CALLBACKS.has(redirectUri)) {
  return res.status(400).json({ error: 'Invalid redirect_uri' });
}`,
      fixNotes:
        'Не используйте регулярные выражения для проверки OAuth redirect_uri — сверяйте адрес со строгим списком зарегистрированных callback URI.',
      interviewChecklist: [
        'Найти отсутствие границы конца хоста в TRUSTED_SUBDOMAIN_RE',
        'Заменить regex на точное совпадение с Set зарегистрированных callback URI',
      ],
    },
  },
  {
    id: 'ts-open-redirect-sso-state-09',
    title: 'TypeScript (SSO Callback): Неподписанный параметр state с адресом возврата returnTo',
    language: 'javascript',
    category: 'open-redirect',
    difficulty: 'middle',
    tags: ['typescript', 'sso', 'state', 'csrf'],
    isVulnerable: true,
    vulnerableLines: [12, 14, 21],
    code: `import { Request, Response } from 'express';

export async function ssoCallbackHandler(req: Request, res: Response) {
  const code = String(req.query.code || '');
  const rawState = String(req.query.state || '');

  await exchangeCodeForSession(code, res);

  let destination = '/';
  if (rawState) {
    try {
      const decoded = JSON.parse(Buffer.from(rawState, 'base64url').toString('utf8'));
      if (typeof decoded.returnTo === 'string' && decoded.returnTo.length > 0) {
        destination = decoded.returnTo;
      }
    } catch {
      destination = '/';
    }
  }

  return res.redirect(302, destination);
}

async function exchangeCodeForSession(code: string, res: Response) {
  if (code) {
    res.cookie('sid', 'new-session-token', { httpOnly: true, secure: true });
  }
}`,
    hints: [
      'Откуда берётся destination на SSO callback?',
      'Параметр state просто декодируется из base64url без проверки подписи/привязки к сессии и без валидации returnTo.',
      'Атакующий конструирует ссылку входа со своим state = base64url({"returnTo":"https://evil.tld"}) — здесь сразу и Open Redirect, и Login CSRF.',
    ],
    explanation: {
      rootCause:
        'Неподписанный параметр state декодируется напрямую, а извлечённый decoded.returnTo передаётся в res.redirect() без проверки на внутренний путь.',
      exploitation:
        'Жертва переходит по ссылке на SSO с подменённым state и после успешного входа перенаправляется на фишинговый сайт (также возможен Login CSRF).',
      fixCode: `// 1) Привязать state к серверной сессии (CSRF-защита OAuth)
// 2) Валидировать returnTo только как внутренний путь:
const parsed = new URL(destination, 'https://placeholder.local');
if (parsed.origin !== 'https://placeholder.local' || !destination.startsWith('/') || destination.startsWith('//')) {
  destination = '/';
}`,
      fixNotes:
        'Привязывайте state к серверной сессии (или храните returnTo на сервере по ключу state) и валидируйте адрес возврата на принадлежность к внутренним путям.',
      interviewChecklist: [
        'Увидеть Open Redirect через декодированный returnTo из неподписанного state',
        'Упомянуть привязку state к сессии (защита от Login CSRF) + валидацию returnTo',
      ],
    },
  },
  {
    id: 'java-open-redirect-spring-prefix-10',
    title: 'Java (Spring MVC): Префикс redirect: с проверкой только ведущего слеша',
    language: 'java',
    category: 'open-redirect',
    difficulty: 'junior',
    tags: ['java', 'spring-mvc', 'protocol-relative'],
    isVulnerable: true,
    vulnerableLines: [12, 13],
    code: `package com.marketplace.auth;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class LoginRedirectController {

    @GetMapping("/auth/continue")
    public String continueAfterAuth(@RequestParam(defaultValue = "/home") String next) {
        if (next.startsWith("/")) {
            return "redirect:" + next;
        }
        return "redirect:/home";
    }
}`,
    hints: [
      'Что сформирует Spring MVC при возврате "redirect://attacker.tld"?',
      'Заголовок ответа будет Location: //attacker.tld.',
      'Проверяйте через URI.create(next), что host == null && scheme == null и нет // или /\\.',
    ],
    explanation: {
      rootCause:
        'Проверка next.startsWith("/") пропускает protocol-relative URL (//attacker.tld), который Spring MVC отдаёт в Location: //attacker.tld.',
      exploitation:
        'Запрос /auth/continue?next=//attacker.tld перенаправляет пользователя на attacker.tld.',
      fixCode: `URI uri = URI.create(next);
if (uri.getScheme() == null && uri.getHost() == null
        && next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/\\\\")) {
    return "redirect:" + next;
}
return "redirect:/home";`,
      fixNotes:
        'Проверяйте через URI.create(next), что getHost() == null && getScheme() == null и строка начинается с одиночного /, а не с // или /\\.',
      interviewChecklist: [
        'Показать обход startsWith("/") через //attacker.tld в Spring MVC',
        'Добавить проверку URI.create() (scheme == null, host == null) и запрет // /\\',
      ],
    },
  },
  {
    id: 'java-open-redirect-oauth-endswith-11',
    title: 'Java (OAuth2): Ошибка в endsWith("marketplace.ru") без ведущей точки',
    language: 'java',
    category: 'open-redirect',
    difficulty: 'junior',
    tags: ['java', 'oauth2', 'endswith'],
    isVulnerable: true,
    vulnerableLines: [20],
    code: `package com.marketplace.oauth;

import java.net.URI;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OAuthRedirectController {

    @GetMapping("/oauth2/authorize")
    public ResponseEntity<Void> authorize(
            @RequestParam("redirect_uri") String redirectUri,
            @RequestParam("state") String state
    ) {
        URI uri = URI.create(redirectUri);
        String host = uri.getHost();

        if (host == null || !host.toLowerCase().endsWith("marketplace.ru")) {
            return ResponseEntity.badRequest().build();
        }

        String location = redirectUri + "?code=secret_oauth_code_123&state=" + state;
        return ResponseEntity.status(HttpStatus.FOUND)
                .header(HttpHeaders.LOCATION, location)
                .build();
    }
}`,
    hints: [
      'Какой посторонний домен проходит проверку host.toLowerCase().endsWith("marketplace.ru")?',
      'Любой домен вида fakemarketplace.ru или evil-marketplace.ru! Плюс не проверяется схема https.',
      'Для OAuth2 нужно точное сравнение всего redirectUri со списком предзарегистрированных адресов.',
    ],
    explanation: {
      rootCause:
        'endsWith("marketplace.ru") без ведущей точки пропускает любые домены, заканчивающиеся на эти символы (fakemarketplace.ru), а также не проверяет схему https и путь.',
      exploitation:
        'Атакующий регистрирует домен evilmarketplace.ru и перехватывает secret_oauth_code_123 из redirect_uri.',
      fixCode: `private static final Set<String> REGISTERED_REDIRECT_URIS = Set.of(
    "https://app.marketplace.ru/oauth/callback"
);
if (!REGISTERED_REDIRECT_URIS.contains(redirectUri)) {
    return ResponseEntity.badRequest().build();
}`,
      fixNotes:
        'Для OAuth2 всегда проверяйте точное совпадение полного redirect_uri (схема https + хост + путь) со списком зарегистрированных адресов клиента.',
      interviewChecklist: [
        'Показать обход endsWith("marketplace.ru") через evilmarketplace.ru',
        'Указать на необходимость точного совпадения полного redirect_uri в OAuth2',
      ],
    },
  },
  {
    id: 'java-open-redirect-spring-handler-12',
    title: 'Java (Spring Security): Кастомный AuthenticationSuccessHandler с редиректом по query-параметру',
    language: 'java',
    category: 'open-redirect',
    difficulty: 'middle',
    tags: ['java', 'spring-security', 'success-handler'],
    isVulnerable: true,
    vulnerableLines: [19, 21],
    code: `package com.marketplace.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

@Component
public class CustomAuthSuccessHandler extends SimpleUrlAuthenticationSuccessHandler {

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication
    ) throws IOException {
        String targetUrl = request.getParameter("redirect_uri");
        if (targetUrl != null && !targetUrl.isBlank()) {
            getRedirectStrategy().sendRedirect(request, response, targetUrl);
            return;
        }

        super.onAuthenticationSuccess(request, response, authentication);
    }
}`,
    hints: [
      'Стандартный SavedRequest в Spring Security безопасен, но что делает переопределённый onAuthenticationSuccess?',
      'Он напрямую читает request.getParameter("redirect_uri") и передаёт его в sendRedirect().',
      'Необходимо убрать чтение невалидированного параметра или проверять через UrlUtils.isValidRedirectUrl / whitelist хостов.',
    ],
    explanation: {
      rootCause:
        'Переопределение onAuthenticationSuccess с прямым чтением request.getParameter("redirect_uri") обходит встроенную защиту Spring Security и передаёт произвольный URL в sendRedirect.',
      exploitation:
        'После успешного входа с ?redirect_uri=https://phishing.tld пользователь автоматически перенаправляется на сайт злоумышленника.',
      fixCode: `// Проверять на относительный путь (без //) или доверенный whitelist хостов:
if (targetUrl != null && UrlUtils.isValidRedirectUrl(targetUrl) && targetUrl.startsWith("/") && !targetUrl.startsWith("//")) {
    getRedirectStrategy().sendRedirect(request, response, targetUrl);
    return;
}`,
      fixNotes:
        'Уберите чтение невалидированного параметра либо проверяйте targetUrl на строго относительный путь / белый список доверенных хостов.',
      interviewChecklist: [
        'Найти прямой sendRedirect по request.getParameter("redirect_uri")',
        'Предложить строгую валидацию относительного пути / whitelist хостов',
      ],
    },
  },
]

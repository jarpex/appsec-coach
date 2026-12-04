import type { Snippet } from '../types/domain'

export const SSRF_SNIPPETS: Snippet[] = [
  {
    id: 'go-ssrf-direct-preview-01',
    title: 'Go (net/http): Прямой запрос по пользовательскому URL при загрузке превью',
    language: 'go',
    category: 'ssrf',
    difficulty: 'junior',
    tags: ['p0-track', 'net/http'],
    isVulnerable: true,
    vulnerableLines: [22, 28],
    code: `package handlers

import (
	"io"
	"net/http"
	"time"
)

type PreviewService struct {
	client *http.Client
}

func NewPreviewService() *PreviewService {
	return &PreviewService{
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

func (s *PreviewService) FetchRemoteImage(w http.ResponseWriter, r *http.Request) {
	imageURL := r.URL.Query().Get("url")
	if imageURL == "" {
		http.Error(w, "missing url parameter", http.StatusBadRequest)
		return
	}

	resp, err := s.client.Get(imageURL)
	if err != nil {
		http.Error(w, "failed to fetch image", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	io.Copy(w, io.LimitReader(resp.Body, 5<<20))
}`,
    hints: [
      'Проверяется ли здесь хоть что-то в параметре url, кроме пустой строки?',
      'Стандартный http.Client без кастомного DialContext и CheckRedirect разрешает обращаться к любым адресам.',
      's.client.Get(imageURL) принимает невалидированный URL и может ходить на 127.0.0.1, приватные сети и 169.254.169.254.',
    ],
    explanation: {
      rootCause:
        'Невалидированный пользовательский URL передаётся напрямую в http.Client.Get без ограничения схем, отключения редиректов и фильтрации приватных/зарезервированных IP-адресов.',
      exploitation:
        'Атакующий передаёт ?url=http://169.254.169.254/latest/meta-data/ или внутренний адрес сервиса в кластере и считывает ответ (либо сканирует порты внутренней сети).',
      fixCode: `// 1. Валидация схемы (только http/https)
// 2. net.Dialer.Control — блокировка loopback, private, link-local, unspecified IP
// 3. CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }`,
      fixNotes:
        'Ограничьте схемы (http/https), запретите редиректы через CheckRedirect и проверяйте целевой IP в net.Dialer.Control перед TCP-соединением.',
      interviewChecklist: [
        'Отметить отсутствие валидации URL и схемы',
        'Указать доступ к loopback, приватным сетям и cloud metadata (169.254.169.254)',
        'Предложить проверку IP в Dialer.Control + отключение CheckRedirect',
      ],
    },
  },
  {
    id: 'go-ssrf-toctou-dns-02',
    title: 'Go (net/http + net.LookupIP): TOCTOU и DNS Rebinding при предварительной проверке',
    language: 'go',
    category: 'ssrf',
    difficulty: 'middle',
    tags: ['p0-track', 'dns-rebinding', 'toctou'],
    isVulnerable: true,
    vulnerableLines: [22, 32, 33],
    code: `package fetcher

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

func isBlockedIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

func SafeFetch(rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, errors.New("invalid url scheme")
	}

	ips, err := net.LookupIP(parsed.Hostname())
	if err != nil || len(ips) == 0 {
		return nil, errors.New("dns resolution failed")
	}
	for _, ip := range ips {
		if isBlockedIP(ip) {
			return nil, errors.New("access to internal network denied")
		}
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(rawURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}`,
    hints: [
      'isBlockedIP проверяет все IP-адреса из net.LookupIP. В чём тогда проблема?',
      'Обратите внимание на разрыв во времени между net.LookupIP и client.Get(rawURL).',
      'Это классический TOCTOU (DNS Rebinding) + стандартный http.Client без CheckRedirect.',
    ],
    explanation: {
      rootCause:
        'Между проверкой через net.LookupIP и фактическим TCP-соединением внутри client.Get возникает гонка (TOCTOU): клиент делает повторный DNS-резолв. Также http.Client следует по редиректам без повторной проверки.',
      exploitation:
        'Контролируемый домен с TTL=0 при первом запросе (LookupIP) отдаёт публичный IP, а при втором (внутри client.Get) — 127.0.0.1 или 169.254.169.254. Либо внешний сервер отвечает 302 на внутренний IP.',
      fixCode: `dialer := &net.Dialer{
	Timeout: 3 * time.Second,
	Control: func(network, address string, c syscall.RawConn) error {
		host, _, _ := net.SplitHostPort(address)
		ip := net.ParseIP(host)
		if ip == nil || isBlockedIP(ip) {
			return errors.New("blocked ip")
		}
		return nil
	},
}
client := &http.Client{
	Timeout:   5 * time.Second,
	Transport: &http.Transport{DialContext: dialer.DialContext},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}`,
      fixNotes:
        'Валидацию IP необходимо выполнять непосредственно внутри кастомного net.Dialer.Control (или DialContext) уже после резолва перед открытием TCP-сокета, а авторедиректы отключать.',
      interviewChecklist: [
        'Объяснить TOCTOU / DNS Rebinding между net.LookupIP и client.Get',
        'Указать на обход через HTTP-редирект (CheckRedirect по умолчанию)',
        'Перенести проверку в net.Dialer.Control / DialContext',
      ],
    },
  },
  {
    id: 'go-ssrf-dialcontext-redirect-03',
    title: 'Go (net/http): Обход проверки IP в DialContext из-за доменного имени и редиректов',
    language: 'go',
    category: 'ssrf',
    difficulty: 'senior',
    tags: ['p0-track', 'net/http', 'dialcontext'],
    isVulnerable: true,
    vulnerableLines: [21, 22, 29],
    code: `package webhook

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

func newRestrictedClient() *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ip := net.ParseIP(host)
			if ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
				return nil, errors.New("blocked private ip")
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}

	return &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
	}
}

func SendPing(targetURL string, payload []byte) (int, error) {
	client := newRestrictedClient()
	resp, err := client.Post(targetURL, "application/json", bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}`,
    hints: [
      'Что именно передаёт http.Transport в аргумент addr функции DialContext?',
      'В addr передаётся "host:port", где host — это доменное имя (если URL не содержит сырой IP).',
      'net.ParseIP("internal.service") возвращает nil, поэтому условие ip != nil не срабатывает, а http.Client ещё и следует по редиректам.',
    ],
    explanation: {
      rootCause:
        'В http.Transport.DialContext аргумент addr содержит доменное имя ("example.com:80"), а не отрезолвленный IP. Поэтому net.ParseIP(host) возвращает nil и пропускает подключение без проверки. Дополнительно не отключены HTTP-редиректы.',
      exploitation:
        'Атакующий передаёт доменное имя, которое резолвится в 127.0.0.1 (например, localtest.me или внутренний DNS), и DialContext пропускает соединение без блокировки.',
      fixCode: `// Используйте net.Dialer.Control (вызывается уже с IP после DNS-резолва)
// либо внутри DialContext резолвьте хост через net.DefaultResolver.LookupIPAddr,
// проверяйте все IP и подключайтесь строго к проверенному IP.
// Плюс: CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }`,
      fixNotes:
        'В DialContext нужно самостоятельно резолвить хост через net.Resolver, проверять все IP и подключаться к проверенному IP, либо использовать net.Dialer.Control (которому Go всегда передаёт уже отрезолвленный IP). Также отключайте редиректы через CheckRedirect.',
      interviewChecklist: [
        'Понять, что в DialContext приходит hostname, а не IP, поэтому net.ParseIP даёт nil',
        'Предложить net.Dialer.Control или явный LookupIPAddr + DialContext по проверенному IP',
        'Указать на необходимость отключить авторедиректы через CheckRedirect',
      ],
    },
  },
  {
    id: 'go-ssrf-partial-shard-04',
    title: 'Go (net/http): Partial SSRF через подстановку сегмента во внутренний URL',
    language: 'go',
    category: 'ssrf',
    difficulty: 'middle',
    tags: ['p0-track', 'partial-ssrf'],
    isVulnerable: true,
    vulnerableLines: [20, 21],
    code: `package proxy

import (
	"fmt"
	"io"
	"net/http"
)

type CatalogProxy struct {
	client *http.Client
}

func (p *CatalogProxy) GetShardStats(w http.ResponseWriter, r *http.Request) {
	shard := r.URL.Query().Get("shard")
	if shard == "" {
		http.Error(w, "shard is required", http.StatusBadRequest)
		return
	}

	internalURL := fmt.Sprintf("http://catalog-%s.internal.svc.cluster.local:8080/metrics", shard)
	resp, err := p.client.Get(internalURL)
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	io.Copy(w, resp.Body)
}`,
    hints: [
      'Хотя домен и порт захардкожены, куда именно подставляется параметр shard?',
      'Параметр shard попадает в authority-часть URL (между http:// и .internal...).',
      'Через символы @, #, ? или / можно подменить целевой хост, порт или путь внутри кластера.',
    ],
    explanation: {
      rootCause:
        'Прямая интерполяция пользовательского параметра shard в authority-часть внутреннего URL позволяет изменить структуру URL с помощью спецсимволов (@, #, ?, /).',
      exploitation:
        'Передача shard = "evil.internal:9000/admin#" превращает URL в http://catalog-evil.internal:9000/admin#.internal.svc.cluster.local:8080/metrics (или через @ подменяет userinfo и направляет запрос на другой хост).',
      fixCode: `var validShard = regexp.MustCompile("^[a-z0-9-]{1,32}$")
if !validShard.MatchString(shard) {
	http.Error(w, "invalid shard", http.StatusBadRequest)
	return
}`,
      fixNotes:
        'Строго валидируйте параметр по белому списку (map разрешённых шардов) или регулярному выражению ^[a-z0-9-]+$ без спецсимволов URL.',
      interviewChecklist: [
        'Распознать Partial SSRF через подстановку в authority-часть URL',
        'Показать эксплуатацию через @ / # / ?',
        'Предложить whitelist шардов или строгую регулярку ^[a-z0-9-]+$',
      ],
    },
  },
  {
    id: 'php-ssrf-curl-blacklist-05',
    title: 'PHP (cURL): Проверка только строки хоста и включенный CURLOPT_FOLLOWLOCATION',
    language: 'php',
    category: 'ssrf',
    difficulty: 'middle',
    tags: ['php', 'curl', 'blacklist'],
    isVulnerable: true,
    vulnerableLines: [16, 24],
    code: `<?php

declare(strict_types=1);

function fetchExternalFeed(string $feedUrl): string
{
    $parts = parse_url($feedUrl);
    if (!$parts || !isset($parts['scheme'], $parts['host'])) {
        throw new InvalidArgumentException('Malformed URL');
    }

    if (!in_array($parts['scheme'], ['http', 'https'], true)) {
        throw new InvalidArgumentException('Unsupported scheme');
    }

    $blockedHosts = ['localhost', '127.0.0.1', '0.0.0.0'];
    if (in_array(strtolower($parts['host']), $blockedHosts, true)) {
        throw new RuntimeException('Access denied');
    }

    $ch = curl_init($feedUrl);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 5,
        CURLOPT_TIMEOUT => 5,
    ]);

    $body = curl_exec($ch);
    curl_close($ch);

    if ($body === false) {
        throw new RuntimeException('Request failed');
    }

    return $body;
}`,
    hints: [
      'Достаточно ли сравнивать $parts["host"] со списком ["localhost", "127.0.0.1", "0.0.0.0"]?',
      'Подумайте про альтернативные записи IP (127.1, 0x7f000001, [::1]), 169.254.169.254 и 10.0.0.0/8.',
      'Кроме того, включена опция CURLOPT_FOLLOWLOCATION => true.',
    ],
    explanation: {
      rootCause:
        'Чёрный список строковых имён хостов не защищает от альтернативных форм IP (127.0.0.2, [::1], 2130706433), приватных сетей, DNS-записей на внутренний IP и редиректов при включённом CURLOPT_FOLLOWLOCATION.',
      exploitation:
        'Атакующий передаёт http://[::1]/, http://169.254.169.254/ или внешний URL, возвращающий 302 Location: http://127.0.0.1:8080/.',
      fixCode: `curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_FOLLOWLOCATION => false,
    CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
    CURLOPT_RESOLVE => ["{$host}:{$port}:{$validatedPublicIp}"],
    CURLOPT_TIMEOUT => 5,
]);`,
      fixNotes:
        'Отключите редиректы (CURLOPT_FOLLOWLOCATION => false), ограничьте протоколы CURLPROTO_HTTP | CURLPROTO_HTTPS, проверьте IP через FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE и зафиксируйте его через CURLOPT_RESOLVE.',
      interviewChecklist: [
        'Показать обходы строкового blacklist (IPv6, 127.0.0.2, 169.254.169.254, DNS)',
        'Указать на опасность CURLOPT_FOLLOWLOCATION => true',
        'Предложить CURLOPT_RESOLVE + отключение редиректов + CURLPROTO_HTTP/HTTPS',
      ],
    },
  },
  {
    id: 'php-ssrf-file-get-contents-06',
    title: 'PHP (file_get_contents): Загрузка удаленного документа без фильтрации потоков',
    language: 'php',
    category: 'ssrf',
    difficulty: 'junior',
    tags: ['php', 'file_get_contents'],
    isVulnerable: true,
    vulnerableLines: [10, 16],
    code: `<?php

declare(strict_types=1);

header('Content-Type: application/json');

$payload = json_decode(file_get_contents('php://input'), true);
$documentUrl = $payload['document_url'] ?? '';

if (!filter_var($documentUrl, FILTER_VALIDATE_URL)) {
    http_response_code(400);
    echo json_encode(['error' => 'Invalid URL']);
    exit;
}

$content = @file_get_contents($documentUrl);
if ($content === false) {
    http_response_code(502);
    echo json_encode(['error' => 'Unable to download document']);
    exit;
}

$hash = hash('sha256', $content);
echo json_encode(['sha256' => $hash, 'size' => strlen($content)]);`,
    hints: [
      'Какие схемы пропускает filter_var($url, FILTER_VALIDATE_URL)?',
      'file_get_contents поддерживает PHP stream wrappers (file://, php://filter, ftp://) и следует редиректам.',
      'Кроме локальных файлов, здесь нет никакой фильтрации внутренних IP.',
    ],
    explanation: {
      rootCause:
        'filter_var с FILTER_VALIDATE_URL пропускает любые синтаксически корректные схемы (включая file://, php://filter, gopher://) и внутренние адреса, а file_get_contents следует по HTTP-редиректам.',
      exploitation:
        'Передача file:///etc/passwd или http://169.254.169.254/ позволяет проверить доступность и размер (или через другие обёртки читать внутренние ресурсы).',
      fixCode: `// Используйте cURL/HTTP-клиент вместо file_get_contents:
// 1) Проверка parse_url scheme in ['http', 'https']
// 2) Проверка отрезолвленного IP (FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)
// 3) Отключение редиректов и фиксация IP через CURLOPT_RESOLVE`,
      fixNotes:
        'Замените file_get_contents на настроенный cURL-клиент с белым списком схем (http/https), отключёнными редиректами и проверкой публичного IP.',
      interviewChecklist: [
        'Указать, что FILTER_VALIDATE_URL не ограничивает схему http/https',
        'Отметить риски PHP stream wrappers в file_get_contents',
        'Заменить на cURL с проверкой IP и отключением редиректов',
      ],
    },
  },
  {
    id: 'php-ssrf-laravel-gethostbyname-07',
    title: 'PHP (Laravel Http / Guzzle): Валидация резолвируемого IP до вызова HTTP-клиента',
    language: 'php',
    category: 'ssrf',
    difficulty: 'middle',
    tags: ['php', 'laravel', 'guzzle', 'ipv6'],
    isVulnerable: true,
    vulnerableLines: [21, 26],
    code: `<?php

namespace App\\Http\\Controllers\\Api;

use App\\Http\\Controllers\\Controller;
use Illuminate\\Http\\JsonResponse;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Http;

class LinkMetadataController extends Controller
{
    public function parse(Request $request): JsonResponse
    {
        $url = (string) $request->input('url', '');
        $host = parse_url($url, PHP_URL_HOST);

        if (!$host) {
            return response()->json(['error' => 'Invalid URL'], 422);
        }

        $ip = gethostbyname($host);
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return response()->json(['error' => 'Private IP is not allowed'], 403);
        }

        $response = Http::timeout(5)->get($url);

        return response()->json([
            'status' => $response->status(),
            'length' => strlen($response->body()),
        ]);
    }
}`,
    hints: [
      'Какие DNS-записи проверяет gethostbyname()?',
      'gethostbyname() возвращает только один IPv4, игнорируя IPv6 (AAAA), а Http::get делает независимый резолв и следует редиректам.',
      'Возможны обходы через IPv6, DNS rebinding и HTTP 302 редирект.',
    ],
    explanation: {
      rootCause:
        'gethostbyname проверяет только IPv4-запись (игнорируя IPv6/AAAA), а Laravel Http::get (Guzzle) выполняет повторный DNS-резолв (DNS rebinding) и автоматически следует по редиректам.',
      exploitation:
        'Домен с AAAA-записью ::1 (или без A-записи, но с AAAA), либо домен с TTL=0, либо 302 редирект на 127.0.0.1 обходят проверку.',
      fixCode: `$response = Http::withOptions([
    'allow_redirects' => false,
    'curl' => [
        CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        CURLOPT_RESOLVE => ["{$host}:{$port}:{$validatedIp}"],
    ],
])->timeout(5)->get($url);`,
      fixNotes:
        'Резолвите все A/AAAA записи (dns_get_record), проверяйте каждую, отключайте allow_redirects => false в Guzzle и привязывайте проверенный IP через CURLOPT_RESOLVE.',
      interviewChecklist: [
        'Отметить ограничение gethostbyname (только IPv4)',
        'Указать на DNS rebinding и allow_redirects по умолчанию в Guzzle',
        'Привязать проверенный IP через CURLOPT_RESOLVE и отключить редиректы',
      ],
    },
  },
  {
    id: 'ts-ssrf-axios-redirect-08',
    title: 'TypeScript (Node.js + axios): Тестирование вебхука с настройками клиента по умолчанию',
    language: 'javascript',
    category: 'ssrf',
    difficulty: 'junior',
    tags: ['typescript', 'nodejs', 'axios'],
    isVulnerable: true,
    vulnerableLines: [7, 12],
    code: `import { Request, Response } from 'express';
import axios from 'axios';

export async function testWebhookEndpoint(req: Request, res: Response) {
  const { callbackUrl } = req.body;

  if (typeof callbackUrl !== 'string' || !callbackUrl.startsWith('https://')) {
    return res.status(400).json({ error: 'HTTPS callbackUrl is required' });
  }

  try {
    const result = await axios.post(
      callbackUrl,
      { event: 'ping', timestamp: Date.now() },
      { timeout: 4000 },
    );

    return res.json({
      delivered: true,
      remoteStatus: result.status,
    });
  } catch {
    return res.status(502).json({ delivered: false });
  }
}`,
    hints: [
      'Защищает ли проверка callbackUrl.startsWith("https://") от SSRF?',
      'Во-первых, внешний HTTPS-домен может резолвиться в 127.0.0.1; во-вторых, посмотрите на поведение axios с редиректами.',
      'axios по умолчанию следует по редиректам (в том числе с HTTPS на внутренний HTTP) и не проверяет IP.',
    ],
    explanation: {
      rootCause:
        'Проверка префикса https:// не мешает домену резолвиться во внутренний IP, а axios по умолчанию следует по редиректам (maxRedirects > 0), включая даунгрейд с HTTPS на внутренний HTTP.',
      exploitation:
        'Атакующий указывает https://evil.example/hook, который отвечает 302 Location: http://169.254.169.254/latest/meta-data/ или резолвится в 127.0.0.1.',
      fixCode: `const result = await axios.post(callbackUrl, payload, {
  timeout: 4000,
  maxRedirects: 0,
  httpAgent: safeHttpAgent,   // с проверкой IP в lookup
  httpsAgent: safeHttpsAgent, // с проверкой IP в lookup
});`,
      fixNotes:
        'Выставьте maxRedirects: 0 и используйте кастомные httpAgent / httpsAgent с проверкой IP-адресов в функции lookup.',
      interviewChecklist: [
        'Показать, что startsWith("https://") не защищает ни от DNS на внутренний IP, ни от редиректов',
        'Отключить редиректы (maxRedirects: 0)',
        'Добавить проверку IP в кастомном Agent lookup',
      ],
    },
  },
  {
    id: 'ts-ssrf-fetch-ipv6-09',
    title: 'TypeScript (Node.js + native fetch): Независимый DNS-резолвинг и редиректы',
    language: 'javascript',
    category: 'ssrf',
    difficulty: 'senior',
    tags: ['typescript', 'nodejs', 'fetch', 'ipv6'],
    isVulnerable: true,
    vulnerableLines: [23, 24, 28],
    code: `import dns from 'node:dns/promises';
import net from 'node:net';

function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4) return true;
  return (
    parts[0] === 10 ||
    parts[0] === 127 ||
    parts[0] === 0 ||
    (parts[0] === 169 && parts[1] === 254) ||
    (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
    (parts[0] === 192 && parts[1] === 168)
  );
}

export async function downloadJsonConfig(rawUrl: string): Promise<unknown> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Invalid protocol');
  }

  const { address } = await dns.lookup(parsed.hostname);
  if (net.isIPv4(address) && isPrivateIPv4(address)) {
    throw new Error('Blocked internal address');
  }

  const response = await fetch(rawUrl, { signal: AbortSignal.timeout(5000) });
  return response.json();
}`,
    hints: [
      'Что произойдёт, если dns.lookup вернёт IPv6-адрес (например, ::1 или ::ffff:127.0.0.1)?',
      'Также посмотрите на сам вызов fetch(rawUrl, ...): он не использует результат dns.lookup и следует по редиректам.',
      'Три проблемы: пропуск IPv6, TOCTOU (DNS rebinding) при повторном резолве в fetch и redirect: "follow" по умолчанию.',
    ],
    explanation: {
      rootCause:
        '1) Проверка net.isIPv4(address) пропускает любые IPv6-адреса (::1, fc00::/7, ::ffff:127.0.0.1). 2) fetch делает собственный DNS-запрос (DNS rebinding). 3) fetch по умолчанию имеет redirect: "follow".',
      exploitation:
        'Атакующий использует домен с AAAA-записью ::1, либо домен с TTL=0 для DNS rebinding, либо 302-редирект на внутренний сервис.',
      fixCode: `// Используйте undici.Agent с кастомным connect.lookup,
// проверяйте как IPv4, так и IPv6 (включая ::ffff: IPv4-mapped),
// и передавайте redirect: 'error' в fetch:
const response = await fetch(rawUrl, {
  redirect: 'error',
  dispatcher: safeUndiciAgent,
  signal: AbortSignal.timeout(5000),
});`,
      fixNotes:
        'В Node.js native fetch используйте undici.Agent с кастомным connect.lookup для проверки IPv4/IPv6 непосредственно при коннекте и задавайте redirect: "error".',
      interviewChecklist: [
        'Заметить обход через IPv6 (::1, IPv4-mapped ::ffff:127.0.0.1)',
        'Указать на TOCTOU между dns.lookup и fetch',
        'Указать на redirect: "follow" по умолчанию и предложить redirect: "error" + undici.Agent',
      ],
    },
  },
  {
    id: 'ts-ssrf-puppeteer-pdf-10',
    title: 'TypeScript (Node.js + Puppeteer): SSRF при серверном рендеринге HTML в PDF',
    language: 'javascript',
    category: 'ssrf',
    difficulty: 'middle',
    tags: ['typescript', 'puppeteer', 'pdf'],
    isVulnerable: true,
    vulnerableLines: [11, 12],
    code: `import puppeteer from 'puppeteer';

export async function renderInvoicePdf(htmlTemplate: string): Promise<Buffer> {
  const browser = await puppeteer.launch({
    headless: true,
    args: ['--no-sandbox'],
  });

  try {
    const page = await browser.newPage();
    await page.setContent(htmlTemplate, { waitUntil: 'networkidle0', timeout: 10000 });
    const pdfBuffer = await page.pdf({ format: 'A4' });
    return Buffer.from(pdfBuffer);
  } finally {
    await browser.close();
  }
}`,
    hints: [
      'Что делает headless-браузер, когда в htmlTemplate встречаются внешние ресурсы?',
      'Теги <iframe>, <img>, <link>, <script> и CSS url() инициируют HTTP-запросы от имени сервера.',
      'Без page.setRequestInterception(true) атакующий может загрузить в PDF ответ от внутренних сервисов или cloud metadata.',
    ],
    explanation: {
      rootCause:
        'Рендеринг недоверенного HTML в headless-браузере без перехвата и фильтрации сетевых запросов позволяет встраивать <iframe>, <img>, <script> со ссылками на внутренние адреса.',
      exploitation:
        'Атакующий передаёт в htmlTemplate <iframe src="http://169.254.169.254/latest/meta-data/"></iframe> и получает содержимое ответа прямо на сгенерированной странице PDF.',
      fixCode: `await page.setRequestInterception(true);
page.on('request', (req) => {
  const url = req.url();
  if (url.startsWith('data:') || url === 'about:blank') {
    req.continue();
  } else {
    req.abort();
  }
});`,
      fixNotes:
        'Включите page.setRequestInterception(true) и блокируйте все исходящие запросы, кроме локальных data-URI или строго разрешённых доменов/IP.',
      interviewChecklist: [
        'Распознать SSRF через HTML-to-PDF / headless-браузер',
        'Привести пример с <iframe> / <img src="http://169.254.169.254/...">',
        'Предложить page.setRequestInterception(true) с белым списком',
      ],
    },
  },
  {
    id: 'java-ssrf-resttemplate-contains-11',
    title: 'Java (Spring Boot + RestTemplate): Наивная проверка домена через contains и авторедиректы',
    language: 'java',
    category: 'ssrf',
    difficulty: 'junior',
    tags: ['java', 'spring-boot', 'resttemplate'],
    isVulnerable: true,
    vulnerableLines: [17, 21],
    code: `package com.marketplace.media;

import java.net.URI;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class BannerImportController {

    private final RestTemplate restTemplate = new RestTemplate();

    @GetMapping("/api/v1/banners/import")
    public ResponseEntity<byte[]> importBanner(@RequestParam String sourceUrl) {
        if (!sourceUrl.contains("cdn.partner-media.example")) {
            return ResponseEntity.badRequest().build();
        }

        byte[] content = restTemplate.getForObject(URI.create(sourceUrl), byte[].class);
        return ResponseEntity.ok(content);
    }
}`,
    hints: [
      'Проверьте, гарантирует ли sourceUrl.contains("cdn.partner-media.example"), что запрос пойдёт на этот домен.',
      'Строка "cdn.partner-media.example" может быть в пути, query-параметре или userinfo.',
      'Кроме того, стандартный RestTemplate следует по HTTP-редиректам.',
    ],
    explanation: {
      rootCause:
        'Наивная проверка подстроки через String.contains легко обходится размещением доверенного домена в пути, query-параметрах или userinfo (https://cdn.partner-media.example@127.0.0.1/). Стандартный RestTemplate также следует редиректам.',
      exploitation:
        'Атакующий передаёт http://169.254.169.254/latest/meta-data/?cdn.partner-media.example и выгружает облачные метаданные.',
      fixCode: `URI uri = URI.create(sourceUrl);
if (!"https".equalsIgnoreCase(uri.getScheme())
        || !"cdn.partner-media.example".equalsIgnoreCase(uri.getHost())) {
    return ResponseEntity.badRequest().build();
}`,
      fixNotes:
        'Парсите URI, строго проверяйте scheme и uri.getHost() по точному совпадению (equalsIgnoreCase) с белым списком и отключайте автоматические редиректы в HTTP-клиенте.',
      interviewChecklist: [
        'Показать обход sourceUrl.contains(...) через query/path/userinfo',
        'Указать на авторедиректы в RestTemplate по умолчанию',
        'Проверять scheme и uri.getHost() строго после парсинга URI',
      ],
    },
  },
  {
    id: 'java-ssrf-httpclient-redirect-12',
    title: 'Java (java.net.http.HttpClient): Разрешенные редиректы при проверке только исходного хоста',
    language: 'java',
    category: 'ssrf',
    difficulty: 'middle',
    tags: ['java', 'httpclient', 'redirects'],
    isVulnerable: true,
    vulnerableLines: [13, 19, 30],
    code: `package com.marketplace.integrations;

import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

public class WebhookVerifier {

    private final HttpClient httpClient = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NORMAL)
            .connectTimeout(Duration.ofSeconds(3))
            .build();

    public int verifyEndpoint(String rawUrl) throws Exception {
        URI uri = URI.create(rawUrl);
        InetAddress address = InetAddress.getByName(uri.getHost());

        if (address.isLoopbackAddress() || address.isSiteLocalAddress() || address.isLinkLocalAddress()) {
            throw new SecurityException("Internal network addresses are forbidden");
        }

        HttpRequest request = HttpRequest.newBuilder(uri)
                .GET()
                .timeout(Duration.ofSeconds(5))
                .build();

        HttpResponse<Void> response = httpClient.send(request, HttpResponse.BodyHandlers.discarding());
        return response.statusCode();
    }
}`,
    hints: [
      'Посмотрите на конфигурацию httpClient и момент проверки InetAddress.',
      'Включён HttpClient.Redirect.NORMAL — проверяется ли IP после 302 редиректа?',
      'Также разрыв между InetAddress.getByName и httpClient.send открывает окно для DNS rebinding.',
    ],
    explanation: {
      rootCause:
        'HttpClient.Redirect.NORMAL разрешает автоматические редиректы без повторной проверки целевого адреса, а вызов InetAddress.getByName до httpClient.send оставляет окно TOCTOU для DNS rebinding.',
      exploitation:
        'Внешний сервер проходит начальную проверку InetAddress, а затем отвечает 302 Location: http://127.0.0.1:8080/internal, куда HttpClient автоматически переходит.',
      fixCode: `private final HttpClient httpClient = HttpClient.newBuilder()
        .followRedirects(HttpClient.Redirect.NEVER)
        .connectTimeout(Duration.ofSeconds(3))
        .build();
// И проверка IP на уровне сокета / кастомного SocketFactory или ProxySelector`,
      fixNotes:
        'Установите HttpClient.Redirect.NEVER и выполняйте проверку IP непосредственно на уровне сокета (кастомный SocketFactory) или ProxySelector.',
      interviewChecklist: [
        'Указать на обход через HttpClient.Redirect.NORMAL',
        'Указать на DNS rebinding между getByName и httpClient.send',
        'Установить Redirect.NEVER и проверять IP на уровне сокета',
      ],
    },
  },
]

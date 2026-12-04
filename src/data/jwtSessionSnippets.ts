import type { Snippet } from '../types/domain'

export const JWT_SESSION_SNIPPETS: Snippet[] = [
  {
    id: 'go-jwt-alg-confusion-01',
    title: 'Go (golang-jwt/jwt/v5): Подмена алгоритма с RS256 на HS256 в Keyfunc',
    language: 'go',
    category: 'jwt-session',
    difficulty: 'middle',
    tags: ['go', 'jwt', 'alg-confusion'],
    isVulnerable: true,
    vulnerableLines: [29, 30],
    code: `package auth

import (
	"crypto/rsa"
	"errors"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

type Authenticator struct {
	rsaPubKey    *rsa.PublicKey
	rawPubKeyPEM []byte
}

func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if raw == "" {
			http.Error(w, "missing token", http.StatusUnauthorized)
			return
		}

		token, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
			switch t.Method.(type) {
			case *jwt.SigningMethodRSA:
				return a.rsaPubKey, nil
			case *jwt.SigningMethodHMAC:
				return a.rawPubKeyPEM, nil
			default:
				return nil, errors.New("unexpected signing method")
			}
		})
		if err != nil || !token.Valid {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}

		next.ServeHTTP(w, r)
	})
}`,
    hints: [
      'Какие алгоритмы подписи разрешены в switch t.Method.(type)?',
      'Для SigningMethodHMAC возвращается публичный RSA-ключ a.rawPubKeyPEM!',
      'Атакующий меняет alg на HS256 и подписывает токен публичным ключом сервиса.',
    ],
    explanation: {
      rootCause:
        'Поддержка обоих семейств алгоритмов (RSA и HMAC) с возвратом публичного ключа a.rawPubKeyPEM в ветке HMAC позволяет провести Algorithm Confusion (RS256 -> HS256).',
      exploitation:
        'Атакующий берёт публичный ключ сервиса, меняет alg в заголовке JWT на HS256 и подписывает произвольные клеймы через HMAC-SHA256(key = rawPubKeyPEM).',
      fixCode: `token, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
	return a.rsaPubKey, nil
}, jwt.WithValidMethods([]string{"RS256"}))`,
      fixNotes:
        'Жёстко фиксируйте ожидаемый алгоритм через jwt.WithValidMethods([]string{"RS256"}) и никогда не используйте публичный ключ для проверки HMAC.',
      interviewChecklist: [
        'Распознать Algorithm Confusion (RS256 -> HS256)',
        'Убрать ветку SigningMethodHMAC и добавить jwt.WithValidMethods([]string{"RS256"})',
      ],
    },
  },
  {
    id: 'go-jwt-without-claims-validation-02',
    title: 'Go (golang-jwt/jwt/v5): Отключение проверки exp через WithoutClaimsValidation',
    language: 'go',
    category: 'jwt-session',
    difficulty: 'junior',
    tags: ['go', 'jwt', 'exp'],
    isVulnerable: true,
    vulnerableLines: [19],
    code: `package auth

import (
	"crypto/rsa"
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

type UserClaims struct {
	UserID int64  \`json:"user_id"\`
	Role   string \`json:"role"\`
	jwt.RegisteredClaims
}

func ParseAccessToken(tokenStr string, pubKey *rsa.PublicKey) (*UserClaims, error) {
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithoutClaimsValidation(),
	)

	claims := &UserClaims{}
	token, err := parser.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		return pubKey, nil
	})
	if err != nil || !token.Valid {
		return nil, errors.New("unauthorized")
	}

	return claims, nil
}`,
    hints: [
      'Посмотрите на опции, переданные в jwt.NewParser(...).',
      'Что отключает опция jwt.WithoutClaimsValidation()?',
      'Просроченные (exp) и ещё не вступившие в силу (nbf) токены принимаются бессрочно.',
    ],
    explanation: {
      rootCause:
        'Опция jwt.WithoutClaimsValidation() полностью отключает проверку временных клеймов exp и nbf, делая скомпрометированные токены вечными.',
      exploitation:
        'Утекший или истёкший access-токен остаётся действительным бесконечно долго.',
      fixCode: `parser := jwt.NewParser(
	jwt.WithValidMethods([]string{"RS256"}),
	jwt.WithLeeway(30*time.Second),
	jwt.WithAudience("billing-api"),
	jwt.WithIssuer("auth-service"),
)`,
      fixNotes:
        'Удалите jwt.WithoutClaimsValidation(); для компенсации рассинхронизации часов используйте jwt.WithLeeway(...) и добавьте проверки aud/iss.',
      interviewChecklist: [
        'Найти jwt.WithoutClaimsValidation()',
        'Предложить jwt.WithLeeway() + проверку aud/iss',
      ],
    },
  },
  {
    id: 'go-jwt-parse-unverified-03',
    title: 'Go (golang-jwt/jwt/v5): Извлечение данных через ParseUnverified без проверки подписи',
    language: 'go',
    category: 'jwt-session',
    difficulty: 'junior',
    tags: ['go', 'jwt', 'parse-unverified'],
    isVulnerable: true,
    vulnerableLines: [22],
    code: `package gateway

import (
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

type SessionClaims struct {
	SubjectID string \`json:"sub"\`
	IsAdmin   bool   \`json:"is_admin"\`
	jwt.RegisteredClaims
}

func ExtractUserContext(r *http.Request) (*SessionClaims, error) {
	header := r.Header.Get("Authorization")
	tokenString := strings.TrimPrefix(header, "Bearer ")

	claims := &SessionClaims{}
	parser := jwt.NewParser()
	_, _, err := parser.ParseUnverified(tokenString, claims)
	if err != nil {
		return nil, err
	}

	return claims, nil
}`,
    hints: [
      'Проверяется ли здесь криптографическая подпись JWT?',
      'Обратите внимание на название метода: parser.ParseUnverified(...).',
      'Любой клиент может подставить {"sub":"1","is_admin":true} в Base64-строку токена.',
    ],
    explanation: {
      rootCause:
        'Метод ParseUnverified декодирует полезную нагрузку JWT без проверки подписи и срока действия.',
      exploitation:
        'Злоумышленник формирует произвольный JSON с is_admin: true, кодирует в Base64Url и передаёт с пустой/любой подписью.',
      fixCode: `token, err := jwt.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (any, error) {
	return pubKey, nil
}, jwt.WithValidMethods([]string{"RS256"}))`,
      fixNotes:
        'Для аутентификации используйте исключительно jwt.ParseWithClaims с ключом проверки и jwt.WithValidMethods(...).',
      interviewChecklist: [
        'Указать на ParseUnverified без проверки подписи',
        'Заменить на jwt.ParseWithClaims + WithValidMethods',
      ],
    },
  },
  {
    id: 'php-jwt-alg-none-04',
    title: 'PHP: Прием неподписанных токенов с alg: none в кастомном обработчике',
    language: 'php',
    category: 'jwt-session',
    difficulty: 'junior',
    tags: ['php', 'jwt', 'alg-none'],
    isVulnerable: true,
    vulnerableLines: [20, 21],
    code: `<?php

declare(strict_types=1);

function verifyLegacyJwt(string $jwt, string $hmacSecret): array
{
    $parts = explode('.', $jwt);
    if (count($parts) !== 3) {
        throw new InvalidArgumentException('Malformed JWT structure');
    }

    [$encodedHeader, $encodedPayload, $encodedSig] = $parts;
    $header = json_decode(base64_decode(strtr($encodedHeader, '-_', '+/')), true);
    $payload = json_decode(base64_decode(strtr($encodedPayload, '-_', '+/')), true);

    if (!is_array($header) || !is_array($payload)) {
        throw new InvalidArgumentException('Invalid JWT encoding');
    }

    if (strtolower((string) ($header['alg'] ?? '')) === 'none') {
        return $payload;
    }

    $expectedSig = hash_hmac('sha256', $encodedHeader . '.' . $encodedPayload, $hmacSecret, true);
    $actualSig = base64_decode(strtr($encodedSig, '-_', '+/'));

    if (!is_string($actualSig) || !hash_equals($expectedSig, $actualSig)) {
        throw new RuntimeException('Signature verification failed');
    }

    return $payload;
}`,
    hints: [
      'Посмотрите на условие проверки $header[\'alg\'] перед hash_hmac().',
      'Ветка alg === "none" возвращает $payload без проверки подписи!',
      'Кроме того, в функции не проверяются exp / aud / iss.',
    ],
    explanation: {
      rootCause:
        'Явная поддержка alg === "none" позволяет полностью обойти проверку HMAC-подписи при передаче токена с пустой третьей частью.',
      exploitation:
        'Атакующий отправляет base64url({"alg":"none","typ":"JWT"}).base64url({"sub":1,"role":"admin"}). и проходит аутентификацию.',
      fixCode: `if (($header['alg'] ?? '') !== 'HS256') {
    throw new RuntimeException('Unsupported JWT algorithm');
}
// + проверка exp/nbf после hash_equals (лучше использовать firebase/php-jwt)`,
      fixNotes:
        'Удалите поддержку alg: none, строго сверяйте $header["alg"] === "HS256", проверяйте exp и используйте проверенную библиотеку (firebase/php-jwt).',
      interviewChecklist: [
        'Найти ветку alg === "none"',
        'Строго требовать ожидаемый алгоритм ("HS256") и проверять exp',
      ],
    },
  },
  {
    id: 'php-jwt-missing-aud-iss-05',
    title: 'PHP (firebase/php-jwt): Отсутствие проверки aud и iss при общей инфраструктуре SSO',
    language: 'php',
    category: 'jwt-session',
    difficulty: 'middle',
    tags: ['php', 'jwt', 'sso', 'aud-iss'],
    isVulnerable: true,
    vulnerableLines: [10],
    code: `<?php

declare(strict_types=1);

use Firebase\\JWT\\JWT;
use Firebase\\JWT\\Key;

function authenticateBillingRequest(string $bearerToken, string $ssoPublicKey): object
{
    $decoded = JWT::decode($bearerToken, new Key($ssoPublicKey, 'RS256'));

    if (empty($decoded->sub)) {
        throw new RuntimeException('Missing subject claim');
    }

    return $decoded;
}`,
    hints: [
      'firebase/php-jwt проверяет подпись RS256 и временные метки exp/nbf. Что ещё нужно проверять при SSO?',
      'Если один SSO-сервер выпускает токены для разных сервисов, токен от другого приложения имеет валидную подпись $ssoPublicKey.',
      'Отсутствует проверка $decoded->iss (издатель) и $decoded->aud (целевая аудитория).',
    ],
    explanation: {
      rootCause:
        'JWT::decode() не проверяет клеймы aud (audience) и iss (issuer). В SSO-инфраструктуре токен, выпущенный для второстепенного сервиса, принимается биллинговым API.',
      exploitation:
        'Атакующий получает валидный JWT для менее привилегированного сервиса (или песочницы) от того же SSO и использует его в биллинге.',
      fixCode: `if (($decoded->iss ?? '') !== 'https://sso.marketplace.internal') {
    throw new RuntimeException('Invalid token issuer');
}
$aud = (array) ($decoded->aud ?? []);
if (!in_array('billing-api', $aud, true)) {
    throw new RuntimeException('Invalid token audience');
}`,
      fixNotes:
        'После декодирования всегда проверяйте соответствие $decoded->iss и наличие идентификатора текущего сервиса в $decoded->aud.',
      interviewChecklist: [
        'Понимать проблему Cross-Service Token Reuse (отсутствие aud/iss)',
        'Добавить строгую проверку $decoded->iss и $decoded->aud',
      ],
    },
  },
  {
    id: 'php-jwt-hardcoded-secret-06',
    title: 'PHP: Слабый захардкоженный секрет по умолчанию при отсутствии переменной окружения',
    language: 'php',
    category: 'jwt-session',
    difficulty: 'junior',
    tags: ['php', 'jwt', 'hardcoded-secret'],
    isVulnerable: true,
    vulnerableLines: [10],
    code: `<?php

declare(strict_types=1);

use Firebase\\JWT\\JWT;
use Firebase\\JWT\\Key;

function decodeSessionCookie(string $cookieValue): array
{
    $secret = getenv('APP_JWT_SECRET') ?: 'dev_local_secret_key_123';
    $payload = JWT::decode($cookieValue, new Key($secret, 'HS256'));

    return (array) $payload;
}`,
    hints: [
      'Посмотрите на формирование переменной $secret.',
      'Оператор ?: подставляет предсказуемую строку из исходного кода, если APP_JWT_SECRET не задана.',
      'С таким ключом злоумышленник сможет сам подписывать любые HS256-токены.',
    ],
    explanation: {
      rootCause:
        'Захардкоженный fallback-секрет в коде позволяет подделать любую подпись HS256, если переменная окружения APP_JWT_SECRET не установлена (а короткий строковый ключ ещё и легко брутится).',
      exploitation:
        'При ошибке конфигурации деплоя любой пользователь может подписывать произвольные JWT ключом "dev_local_secret_key_123".',
      fixCode: `$secret = getenv('APP_JWT_SECRET');
if (!is_string($secret) || strlen($secret) < 32) {
    throw new RuntimeException('APP_JWT_SECRET is missing or too short');
}`,
      fixNotes:
        'Уберите значение по умолчанию и завершайте работу сервиса с ошибкой при отсутствии криптографически стойкого секрета (>= 256 бит).',
      interviewChecklist: [
        'Найти fallback-секрет в getenv(...) ?: \'...\'',
        'Убрать дефолтный ключ и требовать >= 32 байт энтропии',
      ],
    },
  },
  {
    id: 'ts-jwt-missing-algorithms-07',
    title: 'TypeScript (Node.js + jsonwebtoken): Опущенный параметр algorithms при проверке публичным ключом',
    language: 'javascript',
    category: 'jwt-session',
    difficulty: 'middle',
    tags: ['typescript', 'nodejs', 'jsonwebtoken', 'alg-confusion'],
    isVulnerable: true,
    vulnerableLines: [16],
    code: `import fs from 'node:fs';
import jwt from 'jsonwebtoken';
import { Request, Response, NextFunction } from 'express';

const PUBLIC_KEY = fs.readFileSync('/etc/secrets/jwt_public.pem', 'utf8');

export function requireAuth(req: Request, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token required' });
  }

  const token = authHeader.slice(7);

  try {
    const claims = jwt.verify(token, PUBLIC_KEY);
    req.user = claims;
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}`,
    hints: [
      'Что передано вторым и третьим аргументом в jwt.verify(token, PUBLIC_KEY)?',
      'Отсутствует опция { algorithms: ["RS256"] }.',
      'В ряде версий/конфигураций это открывает атаку RS256 -> HS256 (Algorithm Confusion) с использованием PUBLIC_KEY как HMAC-секрета.',
    ],
    explanation: {
      rootCause:
        'Вызов jwt.verify(token, PUBLIC_KEY) без явного ограничения { algorithms: ["RS256"] } позволяет в уязвимых версиях/конфигурациях принять HS256-токен, подписанный содержимым публичного ключа.',
      exploitation:
        'Атакующий подписывает JWT алгоритмом HS256, используя PEM-текст публичного ключа в качестве секрета.',
      fixCode: `const claims = jwt.verify(token, PUBLIC_KEY, {
  algorithms: ['RS256'],
  audience: 'marketplace-api',
  issuer: 'auth-service',
});`,
      fixNotes:
        'Всегда явно передавайте { algorithms: ["RS256"] } (а также audience и issuer) третьим аргументом в jwt.verify().',
      interviewChecklist: [
        'Заметить отсутствие { algorithms: [\'RS256\'] } в jwt.verify()',
        'Объяснить риск Algorithm Confusion (RS256 -> HS256)',
      ],
    },
  },
  {
    id: 'ts-jwt-ignore-expiration-08',
    title: 'TypeScript (Node.js + jsonwebtoken): Включенный флаг ignoreExpiration и отсутствие audience',
    language: 'javascript',
    category: 'jwt-session',
    difficulty: 'junior',
    tags: ['typescript', 'nodejs', 'jsonwebtoken', 'exp'],
    isVulnerable: true,
    vulnerableLines: [13],
    code: `import jwt from 'jsonwebtoken';

interface AuthPayload {
  sub: string;
  role: string;
}

const JWT_SECRET = process.env.JWT_SIGNING_KEY!;

export function verifyServiceToken(token: string): AuthPayload {
  const decoded = jwt.verify(token, JWT_SECRET, {
    algorithms: ['HS256'],
    ignoreExpiration: true,
  });

  return decoded as AuthPayload;
}`,
    hints: [
      'Посмотрите на опции в jwt.verify().',
      'ignoreExpiration: true полностью отключает проверку срока жизни токена (exp).',
      'Также не проверяются audience и issuer.',
    ],
    explanation: {
      rootCause:
        'Опция ignoreExpiration: true делает токены бессрочными, а отсутствие audience и issuer позволяет переиспользовать токены из других сервисов.',
      exploitation:
        'Истёкшие или утекшие токены продолжают работать бесконечно долго.',
      fixCode: `const decoded = jwt.verify(token, JWT_SECRET, {
  algorithms: ['HS256'],
  audience: 'internal-service',
  issuer: 'auth-gateway',
});`,
      fixNotes:
        'Удалите ignoreExpiration: true и добавьте обязательную проверку audience и issuer.',
      interviewChecklist: [
        'Убрать ignoreExpiration: true',
        'Добавить проверки audience и issuer',
      ],
    },
  },
  {
    id: 'ts-session-fixation-secret-09',
    title: 'TypeScript (Express + express-session): Слабый секрет сессии и фиксация идентификатора при входе',
    language: 'javascript',
    category: 'jwt-session',
    difficulty: 'middle',
    tags: ['typescript', 'express-session', 'session-fixation'],
    isVulnerable: true,
    vulnerableLines: [9, 14, 25],
    code: `import express from 'express';
import session from 'express-session';

const app = express();
app.use(express.json());

app.use(
  session({
    secret: process.env.SESSION_SECRET || 'fallback-secret-key',
    resave: false,
    saveUninitialized: true,
    cookie: {
      httpOnly: true,
      secure: false,
    },
  }),
);

app.post('/api/v1/login', async (req, res) => {
  const user = await authenticateUser(req.body.email, req.body.password);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  req.session.userId = user.id;
  req.session.role = user.role;
  return res.json({ status: 'ok' });
});`,
    hints: [
      'Здесь три проблемы безопасности сессий: секрет, флаги cookie и поведение при логине.',
      'При входе данные записываются в старую сессию без перегенерации её ID (Session Fixation).',
      'Нужно вызывать req.session.regenerate(), убрать fallback-секрет и выставить secure: true, sameSite: "lax".',
    ],
    explanation: {
      rootCause:
        '1) Отсутствует req.session.regenerate() при аутентификации (Session Fixation). 2) Предсказуемый fallback-секрет "fallback-secret-key". 3) cookie.secure: false (передача по HTTP) и отсутствие sameSite.',
      exploitation:
        'Атакующий навязывает жертве известный session ID до входа (или подделывает подпись cookie с помощью fallback-секрета), а после входа жертвы использует ту же сессию.',
      fixCode: `// В конфиге: secret: process.env.SESSION_SECRET! (без fallback), saveUninitialized: false, cookie: { httpOnly: true, secure: true, sameSite: 'lax' }
// В /login:
req.session.regenerate((err) => {
  if (err) return res.status(500).end();
  req.session.userId = user.id;
  req.session.role = user.role;
  return res.json({ status: 'ok' });
});`,
      fixNotes:
        'Вызывайте req.session.regenerate() при успешной аутентификации, уберите fallback-секрет и включайте secure: true, sameSite: "lax".',
      interviewChecklist: [
        'Распознать Session Fixation (нет req.session.regenerate())',
        'Указать на слабый fallback-секрет и cookie.secure: false',
      ],
    },
  },
  {
    id: 'java-jwt-jjtw-parseclaimsjwt-10',
    title: 'Java (JJWT): Использование parseClaimsJwt() для разбора подписанных токенов',
    language: 'java',
    category: 'jwt-session',
    difficulty: 'middle',
    tags: ['java', 'jjwt', 'alg-none'],
    isVulnerable: true,
    vulnerableLines: [19],
    code: `package com.marketplace.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import java.security.Key;

public class JwtTokenValidator {

    private final Key signingKey;

    public JwtTokenValidator(Key signingKey) {
        this.signingKey = signingKey;
    }

    public Claims validateAndExtract(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(signingKey)
                .build()
                .parseClaimsJwt(token)
                .getBody();
    }
}`,
    hints: [
      'Внимательно посмотрите на название метода на строке 19: parseClaimsJwt vs parseClaimsJws.',
      'В JJWT метод parseClaimsJwt() предназначен ТОЛЬКО для неподписанных JWT (alg: none)!',
      'Для проверки криптографической подписи нужно вызывать parseClaimsJws(token) (или parseSignedClaims() в JJWT 0.12+).',
    ],
    explanation: {
      rootCause:
        'Метод parseClaimsJwt() в JJWT разбирает только неподписанные JWT и отклоняет/не проверяет подпись JWS, позволяя передавать токены с alg: none.',
      exploitation:
        'Любой пользователь передаёт токен с заголовком {"alg":"none"} и произвольными клеймами без подписи.',
      fixCode: `return Jwts.parserBuilder()
        .setSigningKey(signingKey)
        .requireAudience("marketplace-api")
        .build()
        .parseClaimsJws(token)
        .getBody();`,
      fixNotes:
        'Замените parseClaimsJwt(token) на parseClaimsJws(token) (или parseSignedClaims(token) в JJWT 0.12+).',
      interviewChecklist: [
        'Знать критическую разницу между parseClaimsJwt() и parseClaimsJws() в JJWT',
        'Заменить на parseClaimsJws() / parseSignedClaims()',
      ],
    },
  },
  {
    id: 'java-jwt-auth0-dynamic-alg-11',
    title: 'Java (Auth0 java-jwt): Динамический выбор алгоритма проверки из заголовка токена',
    language: 'java',
    category: 'jwt-session',
    difficulty: 'middle',
    tags: ['java', 'auth0-jwt', 'alg-confusion', 'alg-none'],
    isVulnerable: true,
    vulnerableLines: [19, 20, 22, 23],
    code: `package com.marketplace.security;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import java.security.interfaces.RSAPublicKey;

public class DynamicJwtVerifier {

    private final RSAPublicKey publicKey;
    private final byte[] rawPublicKeyBytes;

    public DynamicJwtVerifier(RSAPublicKey publicKey, byte[] rawPublicKeyBytes) {
        this.publicKey = publicKey;
        this.rawPublicKeyBytes = rawPublicKeyBytes;
    }

    public DecodedJWT verify(String token) {
        DecodedJWT unverified = JWT.decode(token);
        Algorithm alg = switch (unverified.getAlgorithm()) {
            case "RS256" -> Algorithm.RSA256(publicKey, null);
            case "HS256" -> Algorithm.HMAC256(rawPublicKeyBytes);
            case "none" -> Algorithm.none();
            default -> throw new SecurityException("Unsupported algorithm");
        };

        return JWT.require(alg).build().verify(token);
    }
}`,
    hints: [
      'Алгоритм проверки выбирается на основе unverified.getAlgorithm() из непроверенного токена.',
      'Здесь сразу две уязвимости: case "none" -> Algorithm.none() и case "HS256" -> HMAC256(rawPublicKeyBytes).',
      'Фиксируйте один ожидаемый алгоритм Algorithm.RSA256(publicKey, null) при создании JWTVerifier.',
    ],
    explanation: {
      rootCause:
        'Доверие полю alg из непроверенного заголовка токена позволяет обойти проверку подписи как через Algorithm.none(), так и через подмену RS256 -> HS256 с публичным ключом.',
      exploitation:
        'Атакующий передаёт токен с alg: "none" без подписи либо подписывает HS256-токен байтами rawPublicKeyBytes.',
      fixCode: `private final JWTVerifier verifier = JWT.require(Algorithm.RSA256(publicKey, null))
        .withIssuer("auth-service")
        .withAudience("marketplace-api")
        .build();`,
      fixNotes:
        'Создавайте JWTVerifier один раз с жёстко заданным Algorithm.RSA256(publicKey, null) и проверками withAudience/withIssuer.',
      interviewChecklist: [
        'Показать две уязвимости: Algorithm.none() и RS256 -> HS256',
        'Убрать switch и зафиксировать Algorithm.RSA256 + withAudience/withIssuer',
      ],
    },
  },
  {
    id: 'java-jwt-spring-default-secret-12',
    title: 'Java (Spring Boot + JJWT): Захардкоженный секрет в @Value и отсутствие проверки aud',
    language: 'java',
    category: 'jwt-session',
    difficulty: 'junior',
    tags: ['java', 'spring-boot', 'jjwt', 'hardcoded-secret'],
    isVulnerable: true,
    vulnerableLines: [17, 26],
    code: `package com.marketplace.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import javax.crypto.SecretKey;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class InternalTokenService {

    private final SecretKey key;

    public InternalTokenService(
            @Value("\${security.jwt.secret:default-secret-key-for-jwt-123456}") String secret
    ) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }

    public String getUserId(String token) {
        Claims claims = Jwts.parserBuilder()
                .setSigningKey(key)
                .build()
                .parseClaimsJws(token)
                .getBody();

        return claims.getSubject();
    }
}`,
    hints: [
      'Посмотрите на синтаксис Spring @Value("${property:default}") в конструкторе.',
      'Если свойство security.jwt.secret не задано, используется предсказуемый ключ из кода.',
      'Также в parserBuilder() отсутствуют requireAudience(...) и requireIssuer(...).',
    ],
    explanation: {
      rootCause:
        'Значение по умолчанию в @Value("${security.jwt.secret:...}") оставляет предсказуемый секрет в коде, а отсутствие requireAudience/requireIssuer позволяет использовать токены от других сервисов.',
      exploitation:
        'При незаданном свойстве в окружении (или утечке исходников) злоумышленник подписывает валидные токены известным ключом.',
      fixCode: `public InternalTokenService(@Value("\${security.jwt.secret}") String secret) { ... }
// и в парсере:
Jwts.parserBuilder()
    .setSigningKey(key)
    .requireAudience("internal-service")
    .requireIssuer("auth-service")
    .build()`,
      fixNotes:
        'Уберите значение по умолчанию из @Value (чтобы приложение падало при старте без ключа) и добавьте requireAudience / requireIssuer.',
      interviewChecklist: [
        'Найти дефолтный секрет в @Value("${...:default}")',
        'Добавить requireAudience и requireIssuer в parserBuilder',
      ],
    },
  },
]

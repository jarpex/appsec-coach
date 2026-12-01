import type { Snippet } from '../types/domain'

export const WEAK_CRYPTO_SNIPPETS: Snippet[] = [
  {
    id: 'go-crypto-math-rand-reset-01',
    title: 'Go: Генерация кода сброса пароля через math/rand и time.Now().UnixNano()',
    language: 'go',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['go', 'math/rand', 'prng'],
    isVulnerable: true,
    vulnerableLines: [5, 10, 11],
    code: `package auth

import (
	"fmt"
	"math/rand"
	"time"
)

func GenerateResetToken(userID int64) string {
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	code := r.Intn(900000) + 100000
	return fmt.Sprintf("%d-%d", userID, code)
}`,
    hints: [
      'Какой пакет используется для генерации случайных чисел в токене сброса пароля?',
      'math/rand не является криптографически стойким (CSPRNG), а seed от времени суток предсказуем.',
      'Для секретов и токенов в Go необходимо использовать crypto/rand.',
    ],
    explanation: {
      rootCause:
        'Использование детерминированного math/rand с seed от time.Now().UnixNano() для генерации токена сброса пароля (плюс всего 6 цифр без rate limit).',
      exploitation:
        'Зная примерное время запроса сброса пароля, атакующий перебирает seed/6-значный код и захватывает аккаунт.',
      fixCode: `b := make([]byte, 32)
if _, err := crypto_rand.Read(b); err != nil {
	return "", err
}
return base64.RawURLEncoding.EncodeToString(b), nil`,
      fixNotes:
        'Используйте crypto/rand (rand.Read или rand.Int) и генерируйте длинный случайный токен (>= 128-256 бит).',
      interviewChecklist: [
        'Заменить math/rand на crypto/rand',
        'Отметить предсказуемость seed от time.Now()',
      ],
    },
  },
  {
    id: 'php-crypto-mt-rand-reset-02',
    title: 'PHP: Генерация токена сброса пароля через mt_srand(crc32(...)) и mt_rand()',
    language: 'php',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['php', 'mt_rand', 'prng'],
    isVulnerable: true,
    vulnerableLines: [4, 7],
    code: `<?php

function createPasswordResetLink(string $email): string {
    mt_srand(crc32($email . microtime()));
    $token = '';
    for ($i = 0; $i < 16; $i++) {
        $token .= dechex(mt_rand(0, 15));
    }
    return "https://example.com/reset?token=" . $token;
}`,
    hints: [
      'Является ли mt_rand() (Mersenne Twister) криптографически стойким генератором?',
      'Нет! Кроме того, mt_srand() инициализируется от предсказуемого crc32($email . microtime()).',
      'В PHP для токенов нужно использовать random_bytes() (или random_int()).',
    ],
    explanation: {
      rootCause:
        'Mersenne Twister (mt_rand) не является CSPRNG, а crc32($email . microtime()) имеет всего 32-битный seed и легко перебирается.',
      exploitation:
        'Атакующий знает $email и примерное время запроса, восстанавливает внутреннее состояние mt_rand или перебирает seed и получает ссылку сброса пароля жертвы.',
      fixCode: `$token = bin2hex(random_bytes(32));
return "https://example.com/reset?token=" . $token;`,
      fixNotes:
        'Используйте встроенную криптографически стойкую функцию random_bytes(32) без ручного вызова mt_srand().',
      interviewChecklist: [
        'Указать на нестойкость mt_rand / mt_srand',
        'Заменить на bin2hex(random_bytes(32))',
      ],
    },
  },
  {
    id: 'python-crypto-random-apikey-03',
    title: 'Python: Генерация API-ключа через модуль random',
    language: 'python',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['python', 'random', 'prng'],
    isVulnerable: true,
    vulnerableLines: [1, 6],
    code: `import random
import string

def generate_api_key(length: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choice(alphabet) for _ in range(length))`,
    hints: [
      'Какой генератор случайных чисел используется в стандартном модуле random Python?',
      'random использует Mersenne Twister (не CSPRNG) — его внутреннее состояние восстанавливается по 624 32-битным выводам.',
      'Для секретов и API-ключей в Python 3.6+ нужен модуль secrets (secrets.token_urlsafe / secrets.choice).',
    ],
    explanation: {
      rootCause:
        'Стандартный модуль random в Python (Mersenne Twister) предсказуем и не предназначен для криптографических задач и генерации API-ключей.',
      exploitation:
        'Собрав серию сгенерированных ключей/значений, злоумышленник может восстановить состояние PRNG и предсказывать будущие API-ключи.',
      fixCode: `import secrets

def generate_api_key(length: int = 32) -> str:
    return secrets.token_urlsafe(length)`,
      fixNotes:
        'Используйте модуль secrets (secrets.token_urlsafe() или secrets.choice()).',
      interviewChecklist: [
        'Заменить import random на import secrets',
        'Объяснить, что Mersenne Twister не является CSPRNG',
      ],
    },
  },
  {
    id: 'ts-crypto-md5-password-04',
    title: 'Node.js (TypeScript): Хеширование паролей через MD5 без соли и нестрогое сравнение',
    language: 'javascript',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['typescript', 'nodejs', 'md5', 'passwords'],
    isVulnerable: true,
    vulnerableLines: [4, 8],
    code: `import crypto from "crypto";

export function hashUserPassword(password: string): string {
  return crypto.createHash("md5").update(password).digest("hex");
}

export function verifyPassword(input: string, storedHash: string): boolean {
  return hashUserPassword(input) === storedHash;
}`,
    hints: [
      'Можно ли использовать быстрые хеш-функции вроде MD5 (или SHA-1/SHA-256) без соли для хранения паролей?',
      'MD5 устарел (коллизии) и вычисляется на GPU со скоростью миллиардов хешей в секунду; отсутствие соли позволяет использовать радужные таблицы.',
      'Для паролей используйте Argon2id, bcrypt или crypto.scrypt + crypto.timingSafeEqual.',
    ],
    explanation: {
      rootCause:
        'Использование быстрого устаревшего алгоритма MD5 без соли для паролей (и сравнение через === вместо timingSafeEqual).',
      exploitation:
        'При утечке базы хешей пароли мгновенно подбираются по радужным таблицам и перебором на GPU.',
      fixCode: `// Использовать argon2 (argon2id) или crypto.scrypt с уникальной случайной солью на пользователя`,
      fixNotes:
        'Для хеширования паролей используйте специализированные KDF с регулируемой стоимостью и солью: Argon2id, scrypt или bcrypt.',
      interviewChecklist: [
        'Указать на MD5 без соли для паролей',
        'Предложить Argon2id / scrypt / bcrypt',
      ],
    },
  },
  {
    id: 'java-crypto-sha1-password-05',
    title: 'Java: Хеширование паролей через SHA-1 без соли и растяжения ключа',
    language: 'java',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['java', 'sha1', 'passwords'],
    isVulnerable: true,
    vulnerableLines: [8, 9],
    code: `import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public class CredentialService {
    public String digestPassword(String rawPassword) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        byte[] hash = md.digest(rawPassword.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(hash);
    }
}`,
    hints: [
      'Подходит ли MessageDigest.getInstance("SHA-1") для хранения паролей пользователей?',
      'SHA-1 — быстрый устаревший хеш без соли и без фактора стоимости (work factor).',
      'В Java используйте Argon2PasswordEncoder / BCryptPasswordEncoder (Spring Security) или PBKDF2WithHmacSHA256.',
    ],
    explanation: {
      rootCause:
        'Использование быстрого несолёного SHA-1 для паролей делает базу уязвимой к радужным таблицам и высокоскоростному брутфорсу на GPU.',
      exploitation:
        'При компрометации БД одинаковые пароли имеют одинаковые хеши и быстро восстанавливаются перебором.',
      fixCode: `// Spring Security:
PasswordEncoder encoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(); // или BCryptPasswordEncoder`,
      fixNotes:
        'Используйте Argon2, bcrypt или PBKDF2WithHmacSHA256 с уникальной случайной солью.',
      interviewChecklist: [
        'Объяснить, почему SHA-1 (как и любой быстрый хеш без соли) непригоден для паролей',
        'Предложить Argon2 / BCrypt / PBKDF2',
      ],
    },
  },
  {
    id: 'cs-crypto-system-random-06',
    title: 'C# (.NET): Генерация Session ID через System.Random',
    language: 'csharp',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['csharp', 'dotnet', 'system-random', 'prng'],
    isVulnerable: true,
    vulnerableLines: [9, 11],
    code: `using System;
using System.Security.Cryptography;
using System.Text;

public class SessionManager
{
    public string IssueSessionId()
    {
        var rng = new Random();
        byte[] buffer = new byte[16];
        rng.NextBytes(buffer);
        return Convert.ToBase64String(buffer);
    }
}`,
    hints: [
      'Обратите внимание, что System.Security.Cryptography даже импортирован, но не используется!',
      'System.Random() не является криптографически стойким генератором.',
      'В .NET используйте RandomNumberGenerator.GetBytes(32).',
    ],
    explanation: {
      rootCause:
        'Использование некриптографического System.Random для генерации идентификаторов сессии делает их предсказуемыми (особенно в .NET Framework с seed от Environment.TickCount).',
      exploitation:
        'Атакующий может предсказывать чужие Session ID и перехватывать активные сессии пользователей.',
      fixCode: `byte[] buffer = RandomNumberGenerator.GetBytes(32);
return Convert.ToBase64String(buffer);`,
      fixNotes:
        'Используйте System.Security.Cryptography.RandomNumberGenerator.GetBytes(32) для любых токенов и сессий.',
      interviewChecklist: [
        'Заменить new Random() на RandomNumberGenerator.GetBytes()',
      ],
    },
  },
  {
    id: 'python-crypto-missing-hmac-07',
    title: 'Python (FastAPI): Проверка наличия заголовка X-Signature без проверки самой подписи HMAC',
    language: 'python',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['python', 'fastapi', 'hmac', 'webhook'],
    isVulnerable: true,
    vulnerableLines: [9, 10, 12],
    code: `from fastapi import FastAPI, Request, HTTPException
import json

app = FastAPI()

@app.post("/webhooks/payment")
async def payment_webhook(request: Request):
    raw_body = await request.body()
    signature = request.headers.get("X-Signature")
    if not signature:
        raise HTTPException(status_code=401, detail="Missing signature")
    event = json.loads(raw_body)
    if event.get("status") == "paid":
        activate_subscription(event["order_id"])
    return {"ok": True}`,
    hints: [
      'Обработчик извлекает X-Signature и проверяет if not signature.',
      'А где вычисляется и сверяется сама HMAC-подпись от raw_body?',
      'Любое непустое значение заголовка X-Signature: fake пройдёт проверку и активирует подписку!',
    ],
    explanation: {
      rootCause:
        'Проверяется только факт присутствия заголовка X-Signature, но криптографическая подпись HMAC тела запроса вообще не вычисляется и не сверяется.',
      exploitation:
        'Атакующий отправляет POST /webhooks/payment с заголовком X-Signature: anything и {"status": "paid", "order_id": 123}, бесплатно активируя подписку.',
      fixCode: `expected = hmac.new(WEBHOOK_SECRET, raw_body, hashlib.sha256).hexdigest()
if not hmac.compare_digest(expected, signature):
    raise HTTPException(status_code=401, detail="Invalid signature")`,
      fixNotes:
        'Вычисляйте HMAC-SHA256 по сырому телу запроса raw_body и сверяйте через hmac.compare_digest() (constant-time).',
      interviewChecklist: [
        'Заметить отсутствие верификации HMAC при наличии проверки заголовка',
        'Использовать hmac.new(..., hashlib.sha256) + hmac.compare_digest()',
      ],
    },
  },
  {
    id: 'go-crypto-hmac-timing-08',
    title: 'Go: Сравнение HMAC-подписи через == вместо hmac.Equal (Timing Attack)',
    language: 'go',
    category: 'weak-crypto',
    difficulty: 'middle',
    tags: ['go', 'hmac', 'timing-attack'],
    isVulnerable: true,
    vulnerableLines: [13],
    code: `package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

func ValidateSignature(payload []byte, headerSig string, secret []byte) bool {
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	return headerSig == expected
}`,
    hints: [
      'HMAC-SHA256 вычислен корректно. Посмотрите на последнюю строку функции.',
      'Оператор == сравнивает строки побайтово и завершается на первом несовпадении (non-constant time).',
      'Для сравнения MAC/подписей в Go необходимо декодировать hex и использовать hmac.Equal (или subtle.ConstantTimeCompare).',
    ],
    explanation: {
      rootCause:
        'Сравнение строк headerSig == expected выполняется за непостоянное время (short-circuit на первом несовпадающем байте), что создаёт уязвимость к Timing Attack.',
      exploitation:
        'По статистическому анализу времени ответа сервера атакующий может побайтово подобрать валидную подпись для произвольного payload.',
      fixCode: `sigBytes, err := hex.DecodeString(headerSig)
if err != nil {
	return false
}
return hmac.Equal(sigBytes, mac.Sum(nil))`,
      fixNotes:
        'Всегда сравнивайте криптографические подписи и токены в постоянном времени через hmac.Equal() (или crypto/subtle.ConstantTimeCompare).',
      interviewChecklist: [
        'Найти неконстантное сравнение headerSig == expected',
        'Заменить на hex.DecodeString + hmac.Equal()',
      ],
    },
  },
  {
    id: 'js-crypto-math-random-oauth-09',
    title: 'JavaScript (Browser): Генерация OAuth state через Math.random()',
    language: 'javascript',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['javascript', 'browser', 'math-random', 'oauth'],
    isVulnerable: true,
    vulnerableLines: [2],
    code: `export function startOAuthFlow(clientId, redirectUri) {
  const state = Math.random().toString(36).substring(2, 15);
  sessionStorage.setItem("oauth_state", state);
  const url = \`https://idp.example.com/auth?client_id=\${clientId}&redirect_uri=\${encodeURIComponent(redirectUri)}&state=\${state}\`;
  window.location.assign(url);
}`,
    hints: [
      'Зачем в OAuth 2.0 нужен параметр state?',
      'Параметр state защищает от Login CSRF и должен быть непредсказуемым.',
      'Math.random() не является криптографически стойким — в браузере используйте crypto.randomUUID() или crypto.getRandomValues().',
    ],
    explanation: {
      rootCause:
        'Использование Math.random() (xorshift128+ в V8) для генерации OAuth state, который является анти-CSRF токеном.',
      exploitation:
        'Предсказание state позволяет провести атаку Login CSRF и привязать аккаунт атакующего к сессии жертвы.',
      fixCode: `const bytes = new Uint8Array(16);
crypto.getRandomValues(bytes);
const state = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(""); // или crypto.randomUUID()`,
      fixNotes:
        'В браузере для генерации секретных токенов и state используйте Web Crypto API: crypto.getRandomValues() или crypto.randomUUID().',
      interviewChecklist: [
        'Заменить Math.random() на crypto.getRandomValues() / crypto.randomUUID()',
      ],
    },
  },
  {
    id: 'ts-crypto-math-random-nonce-10',
    title: 'TypeScript (SPA): Генерация криптографического nonce из Date.now() и Math.random()',
    language: 'javascript',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['typescript', 'spa', 'math-random', 'nonce'],
    isVulnerable: true,
    vulnerableLines: [3],
    code: `export function createClientNonce(): string {
  const ts = Date.now().toString(16);
  const rnd = Math.floor(Math.random() * 1e9).toString(16);
  return \`\${ts}-\${rnd}\`;
}`,
    hints: [
      'Достаточна ли энтропия у Date.now() + Math.random() для nonce?',
      'Оба источника предсказуемы (время известно, Math.random — не CSPRNG, всего ~30 бит).',
      'Используйте crypto.getRandomValues() или crypto.randomUUID().',
    ],
    explanation: {
      rootCause:
        'Генерация nonce из временной метки Date.now() и Math.random() (всего ~30 бит некриптографической энтропии).',
      exploitation:
        'Предсказуемый nonce позволяет подделывать запросы или вызывать коллизии в механизмах защиты от повтора (replay protection) / CSP.',
      fixCode: `export function createClientNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}`,
      fixNotes:
        'Всегда используйте crypto.getRandomValues() для генерации nonce.',
      interviewChecklist: [
        'Указать на низкую энтропию и нестойкость Math.random() + Date.now()',
        'Заменить на crypto.getRandomValues()',
      ],
    },
  },
  {
    id: 'js-crypto-jwt-atob-unverified-11',
    title: 'JavaScript: Доверие ролям из JWT через atob() без проверки подписи',
    language: 'javascript',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['javascript', 'jwt', 'atob', 'no-signature-check'],
    isVulnerable: true,
    vulnerableLines: [6],
    code: `export function getUserRoleFromToken(jwtToken) {
  const parts = jwtToken.split(".");
  if (parts.length !== 3) {
    return "guest";
  }
  const payload = JSON.parse(atob(parts[1]));
  return payload.role || "guest";
}`,
    hints: [
      'Проверяется ли здесь третья часть JWT (подпись)?',
      'Функция просто декодирует Base64-полезную нагрузку через atob() и доверяет полю payload.role.',
      'Авторизация не может опираться на неподписанный/непроверенный JWT; подпись должна проверяться (и в целом права проверяются на бэкенде).',
    ],
    explanation: {
      rootCause:
        'Декодирование JWT через split(".")[1] и atob() вообще не проверяет криптографическую подпись (и использует atob вместо Base64Url).',
      exploitation:
        'Любой пользователь подставляет в среднюю часть JWT строку btoa(\'{"role":"admin"}\') и получает роль admin в клиентской/SSR логике.',
      fixCode: `// Проверять подпись JWT с помощью jose / crypto на доверенной стороне
// и не принимать авторизационных решений только на клиенте`,
      fixNotes:
        'Для валидации JWT используйте криптографическую проверку подписи (библиотека jose) на сервере, а не ручное декодирование atob().',
      interviewChecklist: [
        'Указать на отсутствие проверки подписи при разборе JWT через atob()',
        'Отметить, что права доступа должны проверяться на сервере с верификацией подписи',
      ],
    },
  },
  {
    id: 'kotlin-crypto-util-random-otp-12',
    title: 'Kotlin (Android): Генерация OTP-кода через java.util.Random(System.currentTimeMillis())',
    language: 'kotlin',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['kotlin', 'android', 'java-util-random'],
    isVulnerable: true,
    vulnerableLines: [5, 6],
    code: `import java.util.Random

class OtpGenerator {
    fun nextCode(): String {
        val random = Random(System.currentTimeMillis())
        val code = 100000 + random.nextInt(900000)
        return code.toString()
    }
}`,
    hints: [
      'Надёжен ли java.util.Random(System.currentTimeMillis()) для генерации OTP-кодов?',
      'java.util.Random — 48-битный LCG, а seed от текущего времени в миллисекундах легко угадать.',
      'В Kotlin/JVM для OTP нужно использовать java.security.SecureRandom.',
    ],
    explanation: {
      rootCause:
        'Использование линейного конгруэнтного генератора java.util.Random с предсказуемым seed от System.currentTimeMillis() для генерации OTP.',
      exploitation:
        'Зная время генерации OTP с точностью до секунды (1000 вариантов миллисекунд), атакующий мгновенно вычисляет сгенерированный код.',
      fixCode: `import java.security.SecureRandom

class OtpGenerator {
    private val random = SecureRandom()
    fun nextCode(): String = (100000 + random.nextInt(900000)).toString()
}`,
      fixNotes:
        'Замените java.util.Random на переиспользуемый экземпляр java.security.SecureRandom.',
      interviewChecklist: [
        'Указать на java.util.Random + System.currentTimeMillis()',
        'Заменить на java.security.SecureRandom',
      ],
    },
  },
  {
    id: 'kotlin-crypto-md5-pin-13',
    title: 'Kotlin (Android): Хранение PIN-кода в SharedPreferences в виде несолёного MD5',
    language: 'kotlin',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['kotlin', 'android', 'md5', 'sharedpreferences'],
    isVulnerable: true,
    vulnerableLines: [6, 7],
    code: `import android.content.SharedPreferences
import java.security.MessageDigest

class PinStorage(private val prefs: SharedPreferences) {
    fun savePin(pin: String) {
        val md = MessageDigest.getInstance("MD5")
        val digest = md.digest(pin.toByteArray()).joinToString("") { "%02x".format(it) }
        prefs.edit().putString("user_pin_hash", digest).apply()
    }
}`,
    hints: [
      'Сколько комбинаций у 4–6-значного PIN-кода и как быстро они перебираются в MD5?',
      'Несолёный MD5 в обычном SharedPreferences перебирается за микросекунды.',
      'Используйте Android Keystore + EncryptedSharedPreferences / PBKDF2 / Argon2.',
    ],
    explanation: {
      rootCause:
        'Хеширование короткого PIN-кода через быстрый MD5 без соли и сохранение в незашифрованный SharedPreferences.',
      exploitation:
        'При получении доступа к файлам приложения (root/бэкап) PIN-код из 4–6 цифр восстанавливается из MD5-хеша мгновенно.',
      fixCode: `// Использовать EncryptedSharedPreferences (AndroidX Security) + ключ в AndroidKeyStore,
// а для проверки PIN — PBKDF2WithHmacSHA256 с солью / биометрию с CryptoObject`,
      fixNotes:
        'Храните чувствительные данные через EncryptedSharedPreferences / Android Keystore и применяйте KDF с солью (PBKDF2/Argon2).',
      interviewChecklist: [
        'Отметить несолёный MD5 для короткого PIN и открытый SharedPreferences',
        'Предложить EncryptedSharedPreferences + Android Keystore / KDF',
      ],
    },
  },
  {
    id: 'swift-crypto-drand48-pairing-14',
    title: 'Swift (iOS): Генерация токена сопряжения через srand48(time) и drand48()',
    language: 'swift',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['swift', 'ios', 'drand48', 'prng'],
    isVulnerable: true,
    vulnerableLines: [4, 5],
    code: `import Foundation

func generatePairingToken() -> String {
    srand48(Int(Date().timeIntervalSince1970))
    let value = Int(drand48() * 1_000_000_000)
    return String(format: "%09d", value)
}`,
    hints: [
      'Что такое srand48 / drand48?',
      'Это устаревший некриптографический LCG-генератор из C stdlib, к тому же засеянный текущим временем в секундах!',
      'В iOS/Swift используйте SecRandomCopyBytes или CryptoKit (SymmetricKey).',
    ],
    explanation: {
      rootCause:
        'Использование некриптографического drand48() с посевом srand48() от текущего времени в секундах.',
      exploitation:
        'Зная секунду, в которую был сгенерирован pairing-токен, атакующий вычисляет точное значение.',
      fixCode: `import Security
var bytes = [UInt8](repeating: 0, count: 32)
let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)`,
      fixNotes:
        'Для генерации токенов в Swift/iOS используйте SecRandomCopyBytes (или CryptoKit SymmetricKey).',
      interviewChecklist: [
        'Указать на srand48(time) / drand48()',
        'Заменить на SecRandomCopyBytes / CryptoKit',
      ],
    },
  },
  {
    id: 'swift-crypto-sha1-hmac-timing-15',
    title: 'Swift (iOS): Использование Insecure.SHA1 в HMAC и неконстантное сравнение строк',
    language: 'swift',
    category: 'weak-crypto',
    difficulty: 'middle',
    tags: ['swift', 'ios', 'sha1', 'timing-attack'],
    isVulnerable: true,
    vulnerableLines: [5, 7],
    code: `import CryptoKit
import Foundation

func verifyPayload(data: Data, signatureHex: String, key: SymmetricKey) -> Bool {
    let authCode = HMAC<Insecure.SHA1>.authenticationCode(for: data, using: key)
    let computed = authCode.map { String(format: "%02x", $0) }.joined()
    return computed == signatureHex
}`,
    hints: [
      'В коде сразу два замечания к криптографии: алгоритм и способ сравнения.',
      'CryptoKit явно помечает SHA1 как Insecure.SHA1; кроме того, computed == signatureHex не является constant-time (и чувствительно к регистру hex).',
      'Используйте HMAC<SHA256>.isValidAuthenticationCode(signatureData, authenticating: data, using: key).',
    ],
    explanation: {
      rootCause:
        'Использование устаревшего Insecure.SHA1 вместо SHA256 и строкового == вместо встроенной constant-time верификации CryptoKit.',
      exploitation:
        'Сравнение строк == открывает timing side-channel (а также чувствительно к верхнему/нижнему регистру hex), а SHA-1 считается устаревшим.',
      fixCode: `guard let sigData = Data(hexString: signatureHex) else { return false }
return HMAC<SHA256>.isValidAuthenticationCode(sigData, authenticating: data, using: key)`,
      fixNotes:
        'Перейдите на HMAC<SHA256> и используйте встроенный метод isValidAuthenticationCode(), который сравнивает MAC за постоянное время.',
      interviewChecklist: [
        'Заменить Insecure.SHA1 на SHA256',
        'Заменить == на HMAC<SHA256>.isValidAuthenticationCode()',
      ],
    },
  },
  {
    id: 'c-crypto-srand-rand-16',
    title: 'C: Генерация криптографического challenge через srand(time(NULL)) и rand()',
    language: 'c',
    category: 'weak-crypto',
    difficulty: 'junior',
    tags: ['c', 'rand', 'srand', 'prng'],
    isVulnerable: true,
    vulnerableLines: [7, 9],
    code: `#include <stdio.h>
#include <stdlib.h>
#include <time.h>

void generate_challenge(char *out, size_t len) {
    const char charset[] = "0123456789abcdef";
    srand((unsigned int)time(NULL));
    for (size_t i = 0; i < len - 1; i++) {
        out[i] = charset[rand() % 16];
    }
    out[len - 1] = '\\0';
}`,
    hints: [
      'Надёжна ли функция rand() с seed от time(NULL) в C?',
      'rand() — не CSPRNG, а time(NULL) меняется раз в секунду: все вызовы в течение одной секунды дадут одинаковый challenge!',
      'Используйте getrandom() (Linux), arc4random_buf() (BSD/macOS) или OpenSSL RAND_bytes().',
    ],
    explanation: {
      rootCause:
        'Стандартный rand() в C не является CSPRNG, а инициализация srand(time(NULL)) даёт одинаковый результат для всех вызовов в пределах одной секунды.',
      exploitation:
        'Атакующий узнаёт точный challenge, сгенерировав его в ту же секунду с тем же time(NULL).',
      fixCode: `// Linux: getrandom(buf, n, 0) / OpenSSL: RAND_bytes(buf, n) / BSD: arc4random_buf()`,
      fixNotes:
        'Используйте системный CSPRNG: getrandom() / /dev/urandom, arc4random_buf() или OpenSSL RAND_bytes().',
      interviewChecklist: [
        'Указать на rand() + srand(time(NULL))',
        'Предложить getrandom() / arc4random_buf() / RAND_bytes()',
      ],
    },
  },
  {
    id: 'cpp-crypto-mt19937-secret-17',
    title: 'C++: Генерация секрета сессии через std::mt19937 с seed от system_clock',
    language: 'cpp',
    category: 'weak-crypto',
    difficulty: 'middle',
    tags: ['cpp', 'mt19937', 'prng'],
    isVulnerable: true,
    vulnerableLines: [6, 7],
    code: `#include <chrono>
#include <random>
#include <string>

std::string make_session_secret() {
    auto seed = std::chrono::system_clock::now().time_since_epoch().count();
    std::mt19937 gen(static_cast<unsigned int>(seed));
    std::uniform_int_distribution<int> dist(0, 255);

    std::string secret;
    for (int i = 0; i < 16; ++i) {
        secret.push_back(static_cast<char>(dist(gen)));
    }
    return secret;
}`,
    hints: [
      'Является ли std::mt19937 (Mersenne Twister) криптографически стойким?',
      'Нет! Плюс static_cast<unsigned int>(seed) обрезает timestamp до 32 бит.',
      'Для секретов в C++ используйте OpenSSL RAND_bytes() или системный CSPRNG (getrandom / BCryptGenRandom).',
    ],
    explanation: {
      rootCause:
        'std::mt19937 — не криптографический генератор, а приведение timestamp к 32-битному unsigned int резко снижает пространство seed.',
      exploitation:
        'Атакующий перебирает возможные 32-битные значения seed вокруг времени создания сессии и восстанавливает секрет.',
      fixCode: `// Использовать OpenSSL RAND_bytes(buf, 32) или системный CSPRNG (getrandom / BCryptGenRandom)`,
      fixNotes:
        'Никогда не используйте std::mt19937 для ключей и секретов; применяйте RAND_bytes() (OpenSSL) или системный CSPRNG.',
      interviewChecklist: [
        'Пояснить, почему std::mt19937 (и 32-битный cast seed) небезопасен для секретов',
        'Предложить RAND_bytes() или системный CSPRNG',
      ],
    },
  },
  {
    id: 'rust-crypto-defaulthasher-mac-18',
    title: 'Rust: Использование std::collections::hash_map::DefaultHasher в качестве MAC',
    language: 'rust',
    category: 'weak-crypto',
    difficulty: 'middle',
    tags: ['rust', 'defaulthasher', 'siphash', 'mac'],
    isVulnerable: true,
    vulnerableLines: [5, 8],
    code: `use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

pub fn compute_token_mac(secret_key: &str, payload: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    secret_key.hash(&mut hasher);
    payload.hash(&mut hasher);
    hasher.finish()
}`,
    hints: [
      'Для чего предназначен DefaultHasher в стандартной библиотеке Rust?',
      'DefaultHasher (SipHash-1-3) предназначен только для защиты HashMap от HashDoS, имеет 64-битный выход и не является криптографическим MAC!',
      'Также secret_key.hash(); payload.hash() не защищён от удлинения и не гарантирует стабильности между версиями Rust. Используйте крейт hmac + sha2.',
    ],
    explanation: {
      rootCause:
        'DefaultHasher в Rust — некриптографический хешер для HashMap (не гарантирует стабильности алгоритма между версиями, имеет всего 64-битный выход u64 и фиксированный внутренний ключ в DefaultHasher::new()).',
      exploitation:
        '64-битный тег подвержен коллизиям, а отсутствие криптографического HMAC позволяет злоупотреблять структурной неоднозначностью при склейке secret_key + payload.',
      fixCode: `use hmac::{Hmac, Mac};
use sha2::Sha256;
// type HmacSha256 = Hmac<Sha256>; + verify_slice() (constant-time)`,
      fixNotes:
        'Используйте крейты hmac + sha2 (Hmac<Sha256>) и проверяйте тег методом verify_slice() за постоянное время.',
      interviewChecklist: [
        'Знать, что DefaultHasher предназначен только для HashMap, а не для MAC/криптографии',
        'Заменить на hmac + sha2 с verify_slice()',
      ],
    },
  },
]

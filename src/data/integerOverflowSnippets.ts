import type { Snippet } from '../types/domain'

export const INTEGER_OVERFLOW_SNIPPETS: Snippet[] = [
  {
    id: 'go-int-truncation-order-01',
    title: 'Go (int64 -> int32): Усечение старших битов при расчете суммы заказа',
    language: 'go',
    category: 'integer-overflow',
    difficulty: 'middle',
    tags: ['go', 'int32', 'truncation'],
    isVulnerable: true,
    vulnerableLines: [18, 21],
    code: `package billing

import (
	"errors"
)

type OrderItem struct {
	PriceKopecks int64
	Quantity     int64
}

func CalculateOrderTotalCents(items []OrderItem) (int32, error) {
	var total int64
	for _, item := range items {
		if item.PriceKopecks < 0 || item.Quantity <= 0 {
			return 0, errors.New("invalid item values")
		}
		total += item.PriceKopecks * item.Quantity
	}

	payable := int32(total)
	if payable <= 0 {
		return 0, errors.New("total must be positive")
	}
	return payable, nil
}`,
    hints: [
      'Что происходит в Go при приведении int64 к int32?',
      'Приведение int32(total) молча отбрасывает старшие 32 бита без ошибки.',
      'Сумма 4294967396 копеек после int32(total) превратится в 100 копеек и пройдёт проверку payable <= 0!',
    ],
    explanation: {
      rootCause:
        'Приведение int32(total) отбрасывает старшие 32 бита без паники и ошибки (а также умножение item.PriceKopecks * item.Quantity может переполнить int64).',
      exploitation:
        'Заказ на сумму 4 294 967 396 копеек (~42.9 млн руб.) после int32(total) становится равен 100 копейкам (1 рубль) и проходит проверку payable <= 0.',
      fixCode: `// Возвращать int64 и проверять переполнение арифметики + верхнюю границу до конвертации:
if total > math.MaxInt32 {
	return 0, errors.New("order total overflow")
}`,
      fixNotes:
        'Для финансовых расчётов сохраняйте int64, проверяйте переполнение при умножении/сложении и сверяйте с math.MaxInt32 до сужающей конвертации.',
      interviewChecklist: [
        'Показать молчаливое усечение старших 32 бит в int32(total)',
        'Указать на обход проверки payable <= 0 (сумма 4294967396 -> 100)',
        'Использовать int64 + проверку math.MaxInt32 и переполнения арифметики',
      ],
    },
  },
  {
    id: 'go-int-negative-uint32-frame-02',
    title: 'Go (int64 -> uint32): Отрицательная длина кадра при выделении буфера',
    language: 'go',
    category: 'integer-overflow',
    difficulty: 'middle',
    tags: ['go', 'uint32', 'dos', 'oom'],
    isVulnerable: true,
    vulnerableLines: [17, 21, 22],
    code: `package protocol

import (
	"encoding/binary"
	"errors"
	"io"
)

const maxFrameSize = 1024 * 1024

func ReadPayloadFrame(r io.Reader) ([]byte, error) {
	var rawLen int64
	if err := binary.Read(r, binary.BigEndian, &rawLen); err != nil {
		return nil, err
	}

	if rawLen > maxFrameSize {
		return nil, errors.New("frame exceeds maximum size")
	}

	bufSize := uint32(rawLen)
	buf := make([]byte, bufSize)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}`,
    hints: [
      'Проверка rawLen > maxFrameSize проверяет только верхнюю границу. А нижняя?',
      'rawLen имеет знаковый тип int64 и может быть отрицательным (например, -1).',
      'uint32(-1) превращается в 4294967295 (~4 ГБ), вызывая OOM-падение процесса в make([]byte, bufSize).',
    ],
    explanation: {
      rootCause:
        'Проверка rawLen > maxFrameSize не проверяет отрицательные значения (rawLen < 0), а последующее приведение uint32(rawLen) превращает -1 в 4 294 967 295.',
      exploitation:
        'Отправка 8-байтового заголовка с длиной -1 заставляет make([]byte, bufSize) выделить 4 ГБ памяти и роняет сервис по OOM.',
      fixCode: `if rawLen <= 0 || rawLen > maxFrameSize {
	return nil, errors.New("invalid frame size")
}`,
      fixNotes:
        'Перед конвертацией знакового числа в беззнаковый тип обязательно проверяйте нижнюю границу (rawLen <= 0).',
      interviewChecklist: [
        'Заметить отсутствие проверки rawLen < 0 перед uint32(rawLen)',
        'Показать OOM DoS (выделение 4 ГБ при rawLen = -1)',
      ],
    },
  },
  {
    id: 'go-int-uint64-to-int64-03',
    title: 'Go (uint64 -> int64): Оборачивание большой суммы при проверке баланса',
    language: 'go',
    category: 'integer-overflow',
    difficulty: 'middle',
    tags: ['go', 'uint64', 'int64', 'signedness'],
    isVulnerable: true,
    vulnerableLines: [16, 17],
    code: `package wallet

import (
	"errors"
)

type Account struct {
	Balance int64
}

func (a *Account) CanAfford(requestedAmount uint64) (bool, error) {
	if requestedAmount == 0 {
		return false, errors.New("amount must be greater than zero")
	}

	signedAmount := int64(requestedAmount)
	return signedAmount <= a.Balance, nil
}`,
    hints: [
      'Что произойдёт при int64(requestedAmount), если requestedAmount > math.MaxInt64?',
      'Старший бит трактуется как знак минус: signedAmount становится отрицательным!',
      'Отрицательное signedAmount <= 0 (a.Balance) вернёт true даже при пустом счёте.',
    ],
    explanation: {
      rootCause:
        'При конвертации uint64 в int64 любое значение больше math.MaxInt64 оборачивается в отрицательное число.',
      exploitation:
        'Запрос CanAfford(1 << 63) превращает signedAmount в math.MinInt64 (< 0) и проходит проверку signedAmount <= a.Balance при нулевом балансе.',
      fixCode: `if requestedAmount > math.MaxInt64 {
	return false, errors.New("amount exceeds maximum int64")
}
return int64(requestedAmount) <= a.Balance, nil`,
      fixNotes:
        'Перед приведением uint64 к int64 всегда проверяйте requestedAmount > math.MaxInt64.',
      interviewChecklist: [
        'Показать оборачивание uint64 > MaxInt64 в отрицательный int64',
        'Добавить проверку requestedAmount > math.MaxInt64',
      ],
    },
  },
  {
    id: 'go-int-uint64-underflow-quota-04',
    title: 'Go (uint64): Целочисленный андерфлоу при вычислении остатка квоты',
    language: 'go',
    category: 'integer-overflow',
    difficulty: 'junior',
    tags: ['go', 'uint64', 'underflow'],
    isVulnerable: true,
    vulnerableLines: [4],
    code: `package quota

func RemainingQuota(monthlyLimit uint64, usedCount uint64) uint64 {
	remaining := monthlyLimit - usedCount
	if remaining > 0 {
		return remaining
	}
	return 0
}`,
    hints: [
      'Оба параметра имеют беззнаковый тип uint64.',
      'Что произойдёт при вычитании monthlyLimit - usedCount, если usedCount > monthlyLimit?',
      'В беззнаковой арифметике результат обернётся в ~1.84e19 вместо отрицательного числа!',
    ],
    explanation: {
      rootCause:
        'Беззнаковое вычитание monthlyLimit - usedCount при usedCount > monthlyLimit приводит к integer underflow (оборачиванию в область 2^64 - 1).',
      exploitation:
        'Как только usedCount превышает monthlyLimit на 1, remaining становится равен ~1.84 * 10^19, открывая безлимитную квоту.',
      fixCode: `if usedCount >= monthlyLimit {
	return 0
}
return monthlyLimit - usedCount`,
      fixNotes:
        'Перед вычитанием беззнаковых чисел всегда проверяйте if usedCount >= monthlyLimit { return 0 }.',
      interviewChecklist: [
        'Найти беззнаковый underflow в monthlyLimit - usedCount',
        'Добавить защиту if usedCount >= monthlyLimit { return 0 }',
      ],
    },
  },
  {
    id: 'php-type-loose-webhook-05',
    title: 'PHP (==): Обход проверки секрета вебхука через булево true из JSON',
    language: 'php',
    category: 'integer-overflow',
    difficulty: 'junior',
    tags: ['php', 'type-juggling', 'json'],
    isVulnerable: true,
    vulnerableLines: [12],
    code: `<?php

declare(strict_types=1);

function verifyWebhookSignature(string $rawJsonBody, string $configuredSecret): bool
{
    $data = json_decode($rawJsonBody, true);
    if (!is_array($data) || !isset($data['secret'])) {
        return false;
    }

    return $data['secret'] == $configuredSecret;
}`,
    hints: [
      'json_decode() сохраняет JSON-типы, включая boolean true.',
      'Что вернёт $data["secret"] == $configuredSecret в PHP, если передать {"secret": true}?',
      'true == "любой_непустой_секрет" даёт true! Нужна проверка is_string() и hash_equals().',
    ],
    explanation: {
      rootCause:
        'Нестрогое сравнение == в PHP при передаче boolean true из JSON приводит строку $configuredSecret к bool (true), возвращая true для любого непустого секрета.',
      exploitation:
        'Отправка {"secret": true} в теле вебхука обходит аутентификацию без знания секрета.',
      fixCode: `if (!is_array($data) || !isset($data['secret']) || !is_string($data['secret'])) {
    return false;
}
return hash_equals($configuredSecret, $data['secret']);`,
      fixNotes:
        'Проверяйте тип через is_string() и сравнивайте секреты только через hash_equals() (или === для несекретных строк).',
      interviewChecklist: [
        'Показать PHP type juggling: {"secret": true} == "secret"',
        'Добавить is_string() + hash_equals()',
      ],
    },
  },
  {
    id: 'php-type-in-array-strict-06',
    title: 'PHP (in_array): Проверка прав доступа без флага strict: true',
    language: 'php',
    category: 'integer-overflow',
    difficulty: 'junior',
    tags: ['php', 'in_array', 'type-juggling'],
    isVulnerable: true,
    vulnerableLines: [9],
    code: `<?php

declare(strict_types=1);

function hasAccessScope(mixed $requestedScope): bool
{
    $allowedScopes = ['orders.read', 'listings.edit', 'stats.view'];

    return in_array($requestedScope, $allowedScopes);
}`,
    hints: [
      'Какое значение имеет третий параметр функции in_array() по умолчанию?',
      'По умолчанию strict = false, то есть используется нестрогое сравнение ==.',
      'Передача boolean true (или 0 в PHP < 8.0) сопоставится с первым строковым элементом массива!',
    ],
    explanation: {
      rootCause:
        'Вызов in_array($requestedScope, $allowedScopes) без третьего аргумента true использует нестрогое сравнение ==.',
      exploitation:
        'Передача $requestedScope = true (например, из JSON) возвращает true, так как true == "orders.read".',
      fixCode: `return is_string($requestedScope) && in_array($requestedScope, $allowedScopes, true);`,
      fixNotes:
        'Во всех вызовах in_array() и array_search() всегда передавайте третьим параметром true (strict mode).',
      interviewChecklist: [
        'Найти in_array без третьего параметра true',
        'Показать обход через true (или 0 в старом PHP)',
      ],
    },
  },
  {
    id: 'php-type-switch-loose-07',
    title: 'PHP (switch): Нестрогое сравнение в маршрутизации действий модерации',
    language: 'php',
    category: 'integer-overflow',
    difficulty: 'middle',
    tags: ['php', 'switch', 'type-juggling'],
    isVulnerable: true,
    vulnerableLines: [7],
    code: `<?php

declare(strict_types=1);

function dispatchModerationAction(mixed $action, int $advertId): string
{
    switch ($action) {
        case 'approve_advert':
            return "Approved advert #{$advertId}";
        case 'reject_advert':
            return "Rejected advert #{$advertId}";
        default:
            return 'Unknown action';
    }
}`,
    hints: [
      'Какое сравнение использует оператор switch в PHP — строгое (===) или нестрогое (==)?',
      'switch в PHP всегда использует == !',
      'Если $action === true (из JSON), выполнится первый case "approve_advert". Используйте match ($action).',
    ],
    explanation: {
      rootCause:
        'Оператор switch в PHP сопоставляет $action с case через нестрогое сравнение ==.',
      exploitation:
        'Передача {"action": true} из JSON-запроса немедленно попадает в первый строковый case "approve_advert".',
      fixCode: `if (!is_string($action)) {
    return 'Unknown action';
}
return match ($action) {
    'approve_advert' => "Approved advert #{$advertId}",
    'reject_advert' => "Rejected advert #{$advertId}",
    default => 'Unknown action',
};`,
      fixNotes:
        'В PHP 8+ используйте выражение match ($action), которое выполняет строгое сравнение === (плюс проверку is_string).',
      interviewChecklist: [
        'Знать, что switch в PHP использует ==',
        'Заменить switch на match ($action) (===)',
      ],
    },
  },
  {
    id: 'php-type-magic-hash-0e-08',
    title: 'PHP (0e... Magic Hashes): Сравнение числовых строк в научной нотации через ==',
    language: 'php',
    category: 'integer-overflow',
    difficulty: 'middle',
    tags: ['php', 'magic-hash', 'type-juggling'],
    isVulnerable: true,
    vulnerableLines: [9],
    code: `<?php

declare(strict_types=1);

function verifyPromoSignature(string $promoCode, string $providedMac, string $hmacKey): bool
{
    $expectedMac = substr(hash_hmac('sha256', $promoCode, $hmacKey), 0, 12);

    return $providedMac == $expectedMac;
}`,
    hints: [
      'Оба операнда здесь — строки (string). Защищает ли это от type juggling при ==?',
      'Нет! Если обе строки выглядят как числа в научной нотации (0e12345...), PHP сравнивает их как float (0.0 == 0.0)!',
      'Используйте hash_equals($expectedMac, $providedMac).',
    ],
    explanation: {
      rootCause:
        'При нестрогом сравнении == двух числовых строк в научной нотации (0e + только цифры) PHP преобразует обе в float 0.0 (работает даже в PHP 8+).',
      exploitation:
        'Если усечённый HMAC начинается с 0e и содержит только цифры (например, 0e4918273645), любая строка вида 0e0000000000 проходит проверку ==.',
      fixCode: `return hash_equals($expectedMac, $providedMac);`,
      fixNotes:
        'Для сравнения хешей, подписей и MAC всегда используйте hash_equals() (защищает и от type juggling, и от timing attacks).',
      interviewChecklist: [
        'Объяснить Magic Hash (0e...) при нестрогом == двух строк',
        'Заменить на hash_equals($expectedMac, $providedMac)',
      ],
    },
  },
  {
    id: 'java-int-narrowing-cast-09',
    title: 'Java (long -> int): Сужающее приведение при расчете суммы корзины',
    language: 'java',
    category: 'integer-overflow',
    difficulty: 'junior',
    tags: ['java', 'narrowing-cast', 'overflow'],
    isVulnerable: true,
    vulnerableLines: [11],
    code: `package com.marketplace.checkout;

public class CartCalculator {

    public int calculatePayableCents(long unitPriceCents, int quantity) {
        if (unitPriceCents <= 0 || quantity <= 0) {
            throw new IllegalArgumentException("Invalid price or quantity");
        }

        long totalCents = unitPriceCents * quantity;
        return (int) totalCents;
    }
}`,
    hints: [
      'Бросает ли Java исключение при явном приведении (int) totalCents?',
      'Нет, (int) молча отбрасывает старшие 32 бита long.',
      'Используйте Math.toIntExact(totalCents) (и Math.multiplyExact для умножения) или возвращайте long / BigDecimal.',
    ],
    explanation: {
      rootCause:
        'Сужающее приведение (int) totalCents в Java не проверяет переполнение и молча отбрасывает старшие 32 бита (плюс unitPriceCents * quantity может переполнить long).',
      exploitation:
        'При сумме > Integer.MAX_VALUE результат оборачивается в отрицательное число или маленькую положительную сумму.',
      fixCode: `long totalCents = Math.multiplyExact(unitPriceCents, (long) quantity);
return Math.toIntExact(totalCents);`,
      fixNotes:
        'Используйте Math.toIntExact() и Math.multiplyExact(), которые выбрасывают ArithmeticException при переполнении (или храните суммы в long/BigDecimal).',
      interviewChecklist: [
        'Показать молчаливое усечение в (int) totalCents',
        'Предложить Math.toIntExact() + Math.multiplyExact() (или long/BigDecimal)',
      ],
    },
  },
  {
    id: 'java-int-overflow-limit-10',
    title: 'Java (int overflow): Обход проверки лимита при сложении целых чисел',
    language: 'java',
    category: 'integer-overflow',
    difficulty: 'junior',
    tags: ['java', 'int-overflow'],
    isVulnerable: true,
    vulnerableLines: [10],
    code: `package com.marketplace.wallet;

public class CreditLimitChecker {

    public boolean canIncreaseHold(int currentHoldCents, int additionalHoldCents, int maxLimitCents) {
        if (additionalHoldCents <= 0) {
            throw new IllegalArgumentException("Additional hold must be positive");
        }

        if (currentHoldCents + additionalHoldCents > maxLimitCents) {
            return false;
        }

        return true;
    }
}`,
    hints: [
      'Что произойдёт в Java, если currentHoldCents > 0, а additionalHoldCents = Integer.MAX_VALUE?',
      'Сумма currentHoldCents + additionalHoldCents переполнит int и станет отрицательной!',
      'Отрицательная сумма меньше maxLimitCents, поэтому метод вернёт true. Используйте Math.addExact().',
    ],
    explanation: {
      rootCause:
        'Сложение двух положительных int при превышении Integer.MAX_VALUE оборачивается в отрицательное число без исключения.',
      exploitation:
        'Передача additionalHoldCents = Integer.MAX_VALUE при currentHoldCents > 0 даёт отрицательную сумму и обходит проверку > maxLimitCents.',
      fixCode: `try {
    return Math.addExact(currentHoldCents, additionalHoldCents) <= maxLimitCents;
} catch (ArithmeticException ex) {
    return false;
}`,
      fixNotes:
        'Выполняйте арифметику над лимитами и суммами через Math.addExact() (или long / BigDecimal).',
      interviewChecklist: [
        'Показать int overflow при currentHoldCents + additionalHoldCents',
        'Заменить на Math.addExact() или вычитание maxLimitCents - currentHoldCents',
      ],
    },
  },
  {
    id: 'ts-int-bitwise-or-zero-11',
    title: 'TypeScript (| 0): Усечение 64-битного числа до 32 бит побитовым оператором',
    language: 'javascript',
    category: 'integer-overflow',
    difficulty: 'middle',
    tags: ['typescript', 'javascript', 'bitwise', 'int32'],
    isVulnerable: true,
    vulnerableLines: [5],
    code: `import { Request, Response } from 'express';

export function createTopUpIntent(req: Request, res: Response) {
  const rawAmount = Number(req.body?.amountCents);
  const amountCents = rawAmount | 0;

  if (amountCents <= 0) {
    return res.status(400).json({ error: 'Amount must be positive' });
  }

  return res.json({
    status: 'created',
    chargedCents: amountCents,
  });
}`,
    hints: [
      'Как работает побитовый оператор | 0 в JavaScript?',
      'Все побитовые операторы в JS (| 0, >> 0, ~~x) приводят число к знаковому 32-битному целому (ToInt32)!',
      'Число 4294967396 превращается в 100 (а большие значения могут стать отрицательными). Используйте Number.isSafeInteger().',
    ],
    explanation: {
      rootCause:
        'Идиома rawAmount | 0 в JavaScript применяет ToInt32, отбрасывая старшие биты и переводя NaN/Infinity в 0, а большие числа — по модулю 2^32.',
      exploitation:
        'Передача amountCents = 4294967396 даёт amountCents = 100 и проходит проверку amountCents <= 0.',
      fixCode: `if (!Number.isSafeInteger(rawAmount) || rawAmount <= 0 || rawAmount > 10_000_000) {
  return res.status(400).json({ error: 'Invalid amount' });
}`,
      fixNotes:
        'Для валидации целых чисел в JS/TS используйте Number.isSafeInteger(rawAmount) и явные границы диапазона (без | 0).',
      interviewChecklist: [
        'Знать, что | 0 в JS усекает число до signed 32-bit int',
        'Заменить на Number.isSafeInteger() + проверку границ',
      ],
    },
  },
  {
    id: 'rust-int-as-narrowing-12',
    title: 'Rust (as narrowing cast): Молчаливое усечение i64 в i32',
    language: 'rust',
    category: 'integer-overflow',
    difficulty: 'middle',
    tags: ['rust', 'as-cast', 'truncation'],
    isVulnerable: true,
    vulnerableLines: [7],
    code: `pub fn compute_total_price_cents(unit_price: i64, quantity: i64) -> Result<i32, &'static str> {
    if unit_price <= 0 || quantity <= 0 {
        return Err("invalid input");
    }

    let total = unit_price.checked_mul(quantity).ok_or("multiplication overflow")?;
    let payable = total as i32;

    if payable <= 0 {
        return Err("non-positive total");
    }

    Ok(payable)
}`,
    hints: [
      'checked_mul защитил умножение от переполнения i64. Что происходит на следующей строке?',
      'Оператор `as` в Rust (total as i32) ВСЕГДА молча усекает старшие биты — даже в debug-сборке!',
      'Замените `total as i32` на `i32::try_from(total).map_err(|_| "price out of range")?`.',
    ],
    explanation: {
      rootCause:
        'Хотя умножение защищено checked_mul, сужающее приведение total as i32 в Rust всегда молча отбрасывает старшие биты (как в debug, так и в release).',
      exploitation:
        'Значение total = 4294967396 после total as i32 превращается в 100 и успешно проходит проверку payable <= 0.',
      fixCode: `let payable = i32::try_from(total).map_err(|_| "price out of range")?;`,
      fixNotes:
        'Для сужения целочисленных типов в Rust вместо оператора as используйте TryFrom / try_into().',
      interviewChecklist: [
        'Знать, что оператор `as` в Rust молча усекает биты даже в debug-режиме',
        'Заменить на i32::try_from(total)?',
      ],
    },
  },
]

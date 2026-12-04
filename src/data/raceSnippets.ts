import type { Snippet } from '../types/domain'

export const RACE_SNIPPETS: Snippet[] = [
  {
    id: 'go-race-wallet-for-update-01',
    title: 'Go (database/sql + PostgreSQL): Списание с кошелька внутри транзакции без FOR UPDATE',
    language: 'go',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['p0-track', 'postgresql', 'for-update', 'toctou'],
    isVulnerable: true,
    vulnerableLines: [26, 36],
    code: `package billing

import (
	"context"
	"database/sql"
	"errors"
)

var ErrInsufficientFunds = errors.New("insufficient funds")

type WalletService struct {
	db *sql.DB
}

func (s *WalletService) Withdraw(ctx context.Context, userID int64, amount int64) error {
	if amount <= 0 {
		return errors.New("invalid amount")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var balance int64
	err = tx.QueryRowContext(ctx, "SELECT balance FROM wallets WHERE user_id = $1", userID).Scan(&balance)
	if err != nil {
		return err
	}

	if balance < amount {
		return ErrInsufficientFunds
	}

	_, err = tx.ExecContext(
		ctx,
		"UPDATE wallets SET balance = $1, updated_at = NOW() WHERE user_id = $2",
		balance-amount,
		userID,
	)
	if err != nil {
		return err
	}

	return tx.Commit()
}`,
    hints: [
      'Код обёрнут в BeginTx, но какой уровень изоляции используется по умолчанию в PostgreSQL?',
      'При READ COMMITTED обычный SELECT не блокирует строку от параллельного чтения.',
      'Две горутины прочитают один и тот же balance и перезапишут UPDATE balance-amount друг друга.',
    ],
    explanation: {
      rootCause:
        'При уровне изоляции READ COMMITTED по умолчанию обычный SELECT внутри транзакции не ставит строковую блокировку. Параллельные транзакции читают одинаковый баланс и перезаписывают итог друг друга.',
      exploitation:
        'Отправка двух или более параллельных запросов (single-packet attack) позволяет списать сумму больше реального баланса (double spend).',
      fixCode: `res, err := tx.ExecContext(
	ctx,
	"UPDATE wallets SET balance = balance - $1, updated_at = NOW() WHERE user_id = $2 AND balance >= $1",
	amount,
	userID,
)
// + проверка rowsAffected == 1 (или SELECT ... FOR UPDATE)`,
      fixNotes:
        'Используйте атомарное списание UPDATE wallets SET balance = balance - $1 WHERE user_id = $2 AND balance >= $1 с проверкой RowsAffected, либо SELECT balance FROM wallets WHERE user_id = $1 FOR UPDATE.',
      interviewChecklist: [
        'Объяснить, почему BeginTx (READ COMMITTED) не защищает от lost update',
        'Описать double-spend при параллельных запросах',
        'Предложить SELECT ... FOR UPDATE или атомарный UPDATE ... WHERE balance >= $1',
      ],
    },
  },
  {
    id: 'go-race-gorm-promo-limit-02',
    title: 'Go (GORM): Превышение лимита использований промокода',
    language: 'go',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['p0-track', 'gorm', 'promo-code'],
    isVulnerable: true,
    vulnerableLines: [29, 33, 48],
    code: `package promo

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
)

type PromoCode struct {
	ID        uint
	Code      string
	Discount  int64
	MaxUses   int
	UsedCount int
	ExpiresAt time.Time
}

type PromoUsage struct {
	ID      uint
	PromoID uint
	UserID  uint
	OrderID uint
}

func ApplyPromo(ctx context.Context, db *gorm.DB, userID, orderID uint, code string) (int64, error) {
	var promo PromoCode
	if err := db.WithContext(ctx).Where("code = ?", code).First(&promo).Error; err != nil {
		return 0, err
	}

	if time.Now().After(promo.ExpiresAt) || promo.UsedCount >= promo.MaxUses {
		return 0, errors.New("promo code is unavailable")
	}

	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&PromoUsage{
			PromoID: promo.ID,
			UserID:  userID,
			OrderID: orderID,
		}).Error; err != nil {
			return err
		}

		return tx.Model(&PromoCode{}).
			Where("id = ?", promo.ID).
			Update("used_count", gorm.Expr("used_count + 1")).Error
	})
	if err != nil {
		return 0, err
	}

	return promo.Discount, nil
}`,
    hints: [
      'Где проверяется условие promo.UsedCount >= promo.MaxUses относительно транзакции?',
      'Проверка лимита происходит ДО начала транзакции, а внутри транзакции UPDATE не проверяет лимит.',
      'При одновременных запросах все горутины видят UsedCount < MaxUses и создают записи в PromoUsage.',
    ],
    explanation: {
      rootCause:
        'Проверка promo.UsedCount >= promo.MaxUses выполняется до старта транзакции и без блокировки. Внутри транзакции UPDATE безусловно увеличивает used_count.',
      exploitation:
        'Одновременная отправка 20 запросов с одним промокодом (даже с лимитом 1) приводит к успешному применению промокода во всех запросах.',
      fixCode: `res := tx.Model(&PromoCode{}).
	Where("id = ? AND used_count < max_uses AND expires_at > ?", promo.ID, time.Now()).
	Update("used_count", gorm.Expr("used_count + 1"))
if res.Error != nil { return res.Error }
if res.RowsAffected == 0 { return errors.New("promo code limit reached") }`,
      fixNotes:
        'Перенесите условие лимита в WHERE при обновлении (used_count < max_uses), проверяйте RowsAffected == 1 и добавьте уникальный индекс на (promo_id, user_id).',
      interviewChecklist: [
        'Указать на проверку лимита вне транзакции (TOCTOU)',
        'Перенести условие used_count < max_uses в UPDATE + проверить RowsAffected == 1',
        'Упомянуть UNIQUE индекс на (promo_id, user_id)',
      ],
    },
  },
  {
    id: 'go-race-redis-get-incr-03',
    title: 'Go (go-redis): Обход лимита попыток из-за раздельных GET и INCR',
    language: 'go',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['p0-track', 'redis', 'rate-limit'],
    isVulnerable: true,
    vulnerableLines: [21, 31],
    code: `package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

var ErrLimitExceeded = errors.New("daily limit exceeded")

type WithdrawalLimiter struct {
	rdb *redis.Client
}

func (l *WithdrawalLimiter) CheckAndRecord(ctx context.Context, userID int64) error {
	key := fmt.Sprintf("withdraw:daily_count:%d", userID)

	count, err := l.rdb.Get(ctx, key).Int()
	if err != nil && !errors.Is(err, redis.Nil) {
		return err
	}

	if count >= 3 {
		return ErrLimitExceeded
	}

	pipe := l.rdb.Pipeline()
	pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, 24*time.Hour)
	_, err = pipe.Exec(ctx)
	return err
}`,
    hints: [
      'Хотя Pipeline отправляет команды пачкой, где происходит проверка count >= 3?',
      'Между l.rdb.Get(...) и выполнением Pipeline есть окно гонки.',
      'При параллельных запросах все горутины читают count < 3 до того, как сработает Incr.',
    ],
    explanation: {
      rootCause:
        'Между чтением счётчика через GET и его инкрементом через INCR возникает окно гонки (TOCTOU). Pipeline не делает пару GET+IF+INCR атомарной.',
      exploitation:
        'При счётчике 2 и лимите 3 отправка 10 параллельных запросов позволяет всем 10 пройти проверку count >= 3 до выполнения Pipeline.',
      fixCode: `var checkAndIncr = redis.NewScript(\`
local c = redis.call("INCR", KEYS[1])
if c == 1 then
  redis.call("EXPIRE", KEYS[1], tonumber(ARGV[1]))
end
if c > tonumber(ARGV[2]) then
  return 0
end
return 1
\`)`,
      fixNotes:
        'Используйте атомарный Lua-скрипт (redis.NewScript / EVAL), который выполняет проверку, INCR и установку TTL в рамках одной неделимой команды Redis.',
      interviewChecklist: [
        'Показать TOCTOU между Get и Pipeline Incr',
        'Отметить, что Pipeline не блокирует других клиентов между командами',
        'Предложить атомарный Lua-скрипт в Redis',
      ],
    },
  },
  {
    id: 'go-race-phantom-payout-04',
    title: 'Go (database/sql): Гонка при создании единственной активной заявки на вывод',
    language: 'go',
    category: 'race-condition',
    difficulty: 'senior',
    tags: ['p0-track', 'postgresql', 'phantom-read'],
    isVulnerable: true,
    vulnerableLines: [19, 32],
    code: `package payouts

import (
	"context"
	"database/sql"
	"errors"
)

func RequestPayout(ctx context.Context, db *sql.DB, sellerID int64, amount int64) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var pendingCount int
	err = tx.QueryRowContext(
		ctx,
		"SELECT COUNT(*) FROM payout_requests WHERE seller_id = $1 AND status = 'pending'",
		sellerID,
	).Scan(&pendingCount)
	if err != nil {
		return err
	}

	if pendingCount > 0 {
		return errors.New("active payout request already exists")
	}

	_, err = tx.ExecContext(
		ctx,
		"INSERT INTO payout_requests (seller_id, amount, status) VALUES ($1, $2, 'pending')",
		sellerID,
		amount,
	)
	if err != nil {
		return err
	}

	return tx.Commit()
}`,
    hints: [
      'Спасёт ли здесь простое добавление FOR UPDATE к SELECT COUNT(*)?',
      'Пока в таблице payout_requests нет ни одной строки со статусом pending, блокировать нечего (фантомное чтение).',
      'Обеспечить уникальность активной заявки можно частичным уникальным индексом или блокировкой родительской строки продавца.',
    ],
    explanation: {
      rootCause:
        'Фантомное чтение: при отсутствии активных заявок в payout_requests параллельные транзакции одновременно видят pendingCount == 0 и обе делают INSERT (даже FOR UPDATE не блокирует несуществующие строки).',
      exploitation:
        'Отправка нескольких параллельных запросов создаёт несколько активных заявок на вывод средств от одного продавца.',
      fixCode: `-- На уровне схемы PostgreSQL:
CREATE UNIQUE INDEX uniq_pending_payout_per_seller
ON payout_requests (seller_id)
WHERE status = 'pending';
-- Либо в транзакции: SELECT id FROM sellers WHERE id = $1 FOR UPDATE`,
      fixNotes:
        'Используйте частичный уникальный индекс (WHERE status = \'pending\') или берите FOR UPDATE на родительскую строку продавца в таблице sellers.',
      interviewChecklist: [
        'Понимать, почему FOR UPDATE на SELECT COUNT(*) не спасает при 0 строк',
        'Предложить частичный UNIQUE INDEX (WHERE status = \'pending\')',
        'Либо сериализовать через FOR UPDATE на родительской записи sellers',
      ],
    },
  },
  {
    id: 'php-race-laravel-bonus-05',
    title: 'PHP (Laravel Eloquent): Двойное списание бонусных баллов внутри DB::transaction',
    language: 'php',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['php', 'laravel', 'eloquent'],
    isVulnerable: true,
    vulnerableLines: [15, 21, 22],
    code: `<?php

namespace App\\Services;

use App\\Models\\BonusAccount;
use App\\Models\\BonusLedger;
use Illuminate\\Support\\Facades\\DB;
use RuntimeException;

class BonusRedemptionService
{
    public function spendPoints(int $userId, int $points, string $orderRef): void
    {
        DB::transaction(function () use ($userId, $points, $orderRef): void {
            $account = BonusAccount::where('user_id', $userId)->firstOrFail();

            if ($account->balance < $points) {
                throw new RuntimeException('Not enough bonus points');
            }

            $account->balance -= $points;
            $account->save();

            BonusLedger::create([
                'user_id' => $userId,
                'delta' => -$points,
                'order_ref' => $orderRef,
            ]);
        });
    }
}`,
    hints: [
      'DB::transaction открывает транзакцию, но блокирует ли firstOrFail() строку в БД?',
      'firstOrFail() генерирует обычный SELECT без FOR UPDATE.',
      'Параллельные запросы читают одинаковый balance и оба выполняют save().',
    ],
    explanation: {
      rootCause:
        'Метод firstOrFail() выполняет обычный SELECT без блокировки строки, поэтому параллельные транзакции считывают один и тот же баланс до вызова save().',
      exploitation:
        'Атакующий отправляет параллельные запросы на оплату нескольких заказов бонусами при балансе только на один заказ.',
      fixCode: `$affected = BonusAccount::where('user_id', $userId)
    ->where('balance', '>=', $points)
    ->decrement('balance', $points);

if ($affected === 0) {
    throw new RuntimeException('Not enough bonus points');
}
// или ->lockForUpdate()->firstOrFail()`,
      fixNotes:
        'Используйте ->lockForUpdate()->firstOrFail() либо атомарный условный декремент where("balance", ">=", $points)->decrement(...) с проверкой $affected.',
      interviewChecklist: [
        'Показать, что DB::transaction без lockForUpdate() не защищает от гонки',
        'Предложить lockForUpdate() или атомарный where(...)->decrement()',
      ],
    },
  },
  {
    id: 'php-race-pdo-giftcard-06',
    title: 'PHP (PDO + MySQL): Многократная активация одного подарочного сертификата',
    language: 'php',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['php', 'pdo', 'mysql'],
    isVulnerable: true,
    vulnerableLines: [10, 18],
    code: `<?php

declare(strict_types=1);

function redeemGiftCard(PDO $pdo, int $userId, string $code): int
{
    $pdo->beginTransaction();

    try {
        $stmt = $pdo->prepare('SELECT id, amount, redeemed_by FROM gift_cards WHERE code = :code');
        $stmt->execute([':code' => $code]);
        $card = $stmt->fetch(PDO::FETCH_ASSOC);

        if (!$card || $card['redeemed_by'] !== null) {
            throw new RuntimeException('Gift card is invalid or already redeemed');
        }

        $updCard = $pdo->prepare('UPDATE gift_cards SET redeemed_by = :uid, redeemed_at = NOW() WHERE id = :id');
        $updCard->execute([':uid' => $userId, ':id' => $card['id']]);

        $updWallet = $pdo->prepare('UPDATE wallets SET balance = balance + :amount WHERE user_id = :uid');
        $updWallet->execute([':amount' => $card['amount'], ':uid' => $userId]);

        $pdo->commit();
        return (int) $card['amount'];
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
}`,
    hints: [
      'Первый SELECT выполняется без FOR UPDATE, а UPDATE проверяет только id = :id.',
      'Два параллельных запроса увидят redeemed_by === null.',
      'Нужно проверять redeemed_by IS NULL прямо в UPDATE и смотреть rowCount() === 1.',
    ],
    explanation: {
      rootCause:
        'SELECT без FOR UPDATE и безусловный UPDATE по id позволяют параллельным запросам прочитать redeemed_by === null и многократно начислить номинал сертификата.',
      exploitation:
        'Параллельная отправка запросов с одним кодом сертификата многократно пополняет баланс пользователя.',
      fixCode: `$updCard = $pdo->prepare(
    'UPDATE gift_cards SET redeemed_by = :uid, redeemed_at = NOW() WHERE id = :id AND redeemed_by IS NULL'
);
$updCard->execute([':uid' => $userId, ':id' => $card['id']]);
if ($updCard->rowCount() !== 1) {
    throw new RuntimeException('Gift card already redeemed');
}`,
      fixNotes:
        'Добавьте условие AND redeemed_by IS NULL в UPDATE и начисляйте баланс только при $updCard->rowCount() === 1.',
      interviewChecklist: [
        'Указать на отсутствие FOR UPDATE в SELECT и условия IS NULL в UPDATE',
        'Предложить атомарный UPDATE ... WHERE id = :id AND redeemed_by IS NULL + rowCount() === 1',
      ],
    },
  },
  {
    id: 'php-race-doctrine-stock-07',
    title: 'PHP (Symfony + Doctrine): Отрицательный остаток товара при параллельных заказах',
    language: 'php',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['php', 'symfony', 'doctrine'],
    isVulnerable: true,
    vulnerableLines: [18, 27],
    code: `<?php

namespace App\\Service;

use App\\Entity\\Listing;
use Doctrine\\ORM\\EntityManagerInterface;
use RuntimeException;

class InventoryReservationService
{
    public function __construct(
        private readonly EntityManagerInterface $em,
    ) {}

    public function reserveItem(int $listingId, int $quantity): void
    {
        $this->em->wrapInTransaction(function () use ($listingId, $quantity): void {
            $listing = $this->em->find(Listing::class, $listingId);
            if (!$listing) {
                throw new RuntimeException('Listing not found');
            }

            if ($listing->getAvailableStock() < $quantity) {
                throw new RuntimeException('Out of stock');
            }

            $listing->setAvailableStock($listing->getAvailableStock() - $quantity);
            $this->em->flush();
        });
    }
}`,
    hints: [
      'Ставит ли $this->em->find(Listing::class, $listingId) блокировку записи на уровне СУБД?',
      'При покупке последнего экземпляра две транзакции одновременно читают availableStock = 1.',
      'В Doctrine нужно передавать LockMode::PESSIMISTIC_WRITE или делать атомарный UPDATE.',
    ],
    explanation: {
      rootCause:
        'Метод $this->em->find() загружает сущность без пессимистической блокировки, поэтому параллельные транзакции читают одинаковый остаток и продают один товар дважды.',
      exploitation:
        'Два покупателя одновременно оформляют заказ на последний экземпляр товара и оба успешно его резервируют.',
      fixCode: `$listing = $this->em->find(Listing::class, $listingId, LockMode::PESSIMISTIC_WRITE);
// либо атомарный DQL/SQL UPDATE ... WHERE availableStock >= :quantity`,
      fixNotes:
        'Передавайте LockMode::PESSIMISTIC_WRITE в EntityManager::find() или выполняйте атомарный UPDATE с условием availableStock >= :quantity.',
      interviewChecklist: [
        'Показать отсутствие блокировки в $this->em->find()',
        'Предложить LockMode::PESSIMISTIC_WRITE или атомарный UPDATE',
      ],
    },
  },
  {
    id: 'php-race-welcome-bonus-08',
    title: 'PHP (PDO + PostgreSQL): Повторное получение приветственного бонуса (Idempotency Race)',
    language: 'php',
    category: 'race-condition',
    difficulty: 'junior',
    tags: ['php', 'pdo', 'idempotency'],
    isVulnerable: true,
    vulnerableLines: [7, 17],
    code: `<?php

declare(strict_types=1);

function claimWelcomeBonus(PDO $pdo, int $userId): bool
{
    $stmt = $pdo->prepare('SELECT welcome_bonus_claimed FROM users WHERE id = :id');
    $stmt->execute([':id' => $userId]);
    $claimed = (bool) $stmt->fetchColumn();

    if ($claimed) {
        return false;
    }

    $pdo->beginTransaction();
    try {
        $pdo->prepare('UPDATE users SET welcome_bonus_claimed = TRUE WHERE id = :id')
            ->execute([':id' => $userId]);

        $pdo->prepare('UPDATE wallets SET balance = balance + 500 WHERE user_id = :id')
            ->execute([':id' => $userId]);

        $pdo->commit();
        return true;
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
}`,
    hints: [
      'Флаг welcome_bonus_claimed проверяется до начала транзакции.',
      'А внутри транзакции UPDATE устанавливает TRUE, не проверяя старое значение.',
      'Нужно объединить проверку и установку флага в один UPDATE ... WHERE welcome_bonus_claimed = FALSE.',
    ],
    explanation: {
      rootCause:
        'Флаг welcome_bonus_claimed проверяется вне транзакции, а UPDATE внутри транзакции не проверяет исходное состояние флага.',
      exploitation:
        'Серия параллельных запросов от одного нового аккаунта успевает прочитать false и многократно начислить приветственный бонус.',
      fixCode: `$upd = $pdo->prepare(
    'UPDATE users SET welcome_bonus_claimed = TRUE WHERE id = :id AND welcome_bonus_claimed = FALSE'
);
$upd->execute([':id' => $userId]);
if ($upd->rowCount() !== 1) {
    $pdo->rollBack();
    return false;
}`,
      fixNotes:
        'Объедините проверку и установку флага в одну атомарную операцию UPDATE ... WHERE id = :id AND welcome_bonus_claimed = FALSE с проверкой rowCount() === 1.',
      interviewChecklist: [
        'Показать проверку флага вне транзакции и отсутствие условия в UPDATE',
        'Предложить атомарный UPDATE ... WHERE welcome_bonus_claimed = FALSE + rowCount() === 1',
      ],
    },
  },
  {
    id: 'java-race-jpa-nolock-09',
    title: 'Java (Spring Boot @Transactional): Потерянное обновление баланса без @Lock',
    language: 'java',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['java', 'spring-boot', 'jpa', 'lock'],
    isVulnerable: true,
    vulnerableLines: [33, 40, 41],
    code: `package com.marketplace.wallet;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.math.BigDecimal;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Entity
class Account {
    @Id
    private Long id;
    private BigDecimal balance;

    public BigDecimal getBalance() { return balance; }
    public void setBalance(BigDecimal balance) { this.balance = balance; }
}

interface AccountRepository extends JpaRepository<Account, Long> {}

@Service
public class TransferService {

    private final AccountRepository accountRepository;

    public TransferService(AccountRepository accountRepository) {
        this.accountRepository = accountRepository;
    }

    @Transactional
    public void debit(Long accountId, BigDecimal amount) {
        Account account = accountRepository.findById(accountId)
                .orElseThrow(() -> new IllegalArgumentException("Account not found"));

        if (account.getBalance().compareTo(amount) < 0) {
            throw new IllegalStateException("Insufficient balance");
        }

        account.setBalance(account.getBalance().subtract(amount));
        accountRepository.save(account);
    }
}`,
    hints: [
      'Аннотация @Transactional открывает транзакцию, но блокирует ли findById(accountId) строку?',
      'Несколько потоков одновременно прочитают один и тот же balance и перезапишут его при коммите.',
      'Нужно использовать @Lock(LockModeType.PESSIMISTIC_WRITE) или атомарный @Modifying UPDATE.',
    ],
    explanation: {
      rootCause:
        '@Transactional не защищает от одновременного чтения одной и той же сущности без блокировки и последующего lost update при коммите.',
      exploitation:
        'Параллельные запросы на списание средств с одного счёта читают одинаковый баланс и проводят списание несколько раз.',
      fixCode: `@Lock(LockModeType.PESSIMISTIC_WRITE)
@Query("SELECT a FROM Account a WHERE a.id = :id")
Optional<Account> findByIdForUpdate(@Param("id") Long id);
// или атомарный @Modifying UPDATE Account a SET a.balance = a.balance - :amount WHERE a.id = :id AND a.balance >= :amount`,
      fixNotes:
        'Добавьте метод выборки с @Lock(LockModeType.PESSIMISTIC_WRITE) либо перенесите вычитание в атомарный @Modifying JPQL-запрос с проверкой числа обновлённых строк.',
      interviewChecklist: [
        'Пояснить, почему @Transactional + findById подвержен lost update',
        'Предложить @Lock(LockModeType.PESSIMISTIC_WRITE) или атомарный @Modifying UPDATE',
      ],
    },
  },
  {
    id: 'java-race-jpa-sum-limit-10',
    title: 'Java (Spring Data JPA): Обход дневного лимита платежей через SUM()',
    language: 'java',
    category: 'race-condition',
    difficulty: 'senior',
    tags: ['java', 'spring-data-jpa', 'aggregate', 'phantom-read'],
    isVulnerable: true,
    vulnerableLines: [29, 36],
    code: `package com.marketplace.payments;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

interface PaymentRepository extends JpaRepository<Payment, Long> {
    @Query("SELECT COALESCE(SUM(p.amount), 0) FROM Payment p WHERE p.userId = :userId AND p.createdAt >= :since")
    BigDecimal sumUserPaymentsSince(Long userId, Instant since);
}

@Service
public class DailyLimitPaymentService {

    private static final BigDecimal DAILY_LIMIT = new BigDecimal("100000.00");
    private final PaymentRepository paymentRepository;

    public DailyLimitPaymentService(PaymentRepository paymentRepository) {
        this.paymentRepository = paymentRepository;
    }

    @Transactional
    public void createPayment(Long userId, BigDecimal amount) {
        Instant dayAgo = Instant.now().minus(24, ChronoUnit.HOURS);
        BigDecimal spentToday = paymentRepository.sumUserPaymentsSince(userId, dayAgo);

        if (spentToday.add(amount).compareTo(DAILY_LIMIT) > 0) {
            throw new IllegalStateException("Daily payment limit exceeded");
        }

        Payment payment = new Payment(userId, amount, Instant.now());
        paymentRepository.save(payment);
    }
}`,
    hints: [
      'Агрегатный запрос SUM() считает уже существующие строки, но может ли он заблокировать будущие INSERT?',
      'Несколько параллельных транзакций одновременно получат одинаковую сумму spentToday.',
      'Нужно сериализовать операции пользователя через пессимистическую блокировку на родительской записи пользователя/кошелька.',
    ],
    explanation: {
      rootCause:
        'Агрегирующий запрос SUM() не блокирует ещё не вставленные строки будущих платежей, поэтому параллельные транзакции одновременно получают одну и ту же сумму трат и превышают DAILY_LIMIT.',
      exploitation:
        'Атакующий отправляет 10 параллельных платежей по 50 000, проходя дневной лимит в 100 000 суммарно на 500 000.',
      fixCode: `// Перед sumUserPaymentsSince взять блокировку на родительскую сущность:
userRepository.findByIdWithPessimisticLock(userId);
BigDecimal spentToday = paymentRepository.sumUserPaymentsSince(userId, dayAgo);`,
      fixNotes:
        'Для сериализации операций конкретного пользователя возьмите PESSIMISTIC_WRITE блокировку на родительской записи пользователя или его кошелька до подсчёта SUM().',
      interviewChecklist: [
        'Объяснить, почему SUM() не защищает от параллельных INSERT (phantom read)',
        'Предложить PESSIMISTIC_WRITE блокировку на родительской записи пользователя/кошелька',
      ],
    },
  },
  {
    id: 'java-race-jdbc-referral-11',
    title: 'Java (JDBC): Повторная активация реферального бонуса приглашенным пользователем',
    language: 'java',
    category: 'race-condition',
    difficulty: 'junior',
    tags: ['java', 'jdbc', 'unique-constraint'],
    isVulnerable: true,
    vulnerableLines: [21, 33],
    code: `package com.marketplace.referrals;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import javax.sql.DataSource;

public class ReferralDao {

    private final DataSource dataSource;

    public ReferralDao(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public boolean redeemReferral(long inviteeId, long referrerId) throws SQLException {
        try (Connection conn = dataSource.getConnection()) {
            conn.setAutoCommit(false);

            try (PreparedStatement check = conn.prepareStatement(
                    "SELECT COUNT(*) FROM referral_redemptions WHERE invitee_id = ?")) {
                check.setLong(1, inviteeId);
                try (ResultSet rs = check.executeQuery()) {
                    rs.next();
                    if (rs.getInt(1) > 0) {
                        conn.rollback();
                        return false;
                    }
                }
            }

            try (PreparedStatement ins = conn.prepareStatement(
                    "INSERT INTO referral_redemptions (invitee_id, referrer_id) VALUES (?, ?)")) {
                ins.setLong(1, inviteeId);
                ins.setLong(2, referrerId);
                ins.executeUpdate();
            }

            try (PreparedStatement reward = conn.prepareStatement(
                    "UPDATE wallets SET balance = balance + 1000 WHERE user_id = ?")) {
                reward.setLong(1, referrerId);
                reward.executeUpdate();
            }

            conn.commit();
            return true;
        }
    }
}`,
    hints: [
      'Что происходит, если два потока одновременно выполнят SELECT COUNT(*) при 0 записей?',
      'Без UNIQUE-индекса на invitee_id оба потока вставят строку и начислят бонус.',
      'Нужен UNIQUE индекс + INSERT ... ON CONFLICT (invitee_id) DO NOTHING с проверкой executeUpdate() == 1.',
    ],
    explanation: {
      rootCause:
        'Проверка SELECT COUNT(*) перед INSERT без ограничения уникальности на invitee_id приводит к гонке: два параллельных запроса получают 0 и оба начисляют реферальный бонус.',
      exploitation:
        'Приглашённый пользователь отправляет серию параллельных запросов и многократно начисляет вознаграждение рефереру.',
      fixCode: `// В схеме: UNIQUE (invitee_id)
try (PreparedStatement ins = conn.prepareStatement(
        "INSERT INTO referral_redemptions (invitee_id, referrer_id) VALUES (?, ?) ON CONFLICT (invitee_id) DO NOTHING")) {
    ins.setLong(1, inviteeId);
    ins.setLong(2, referrerId);
    if (ins.executeUpdate() != 1) {
        conn.rollback();
        return false;
    }
}`,
      fixNotes:
        'Добавьте UNIQUE индекс на invitee_id и используйте INSERT ... ON CONFLICT (invitee_id) DO NOTHING, начисляя бонус только при executeUpdate() == 1.',
      interviewChecklist: [
        'Показать несостоятельность SELECT COUNT(*) + INSERT без UNIQUE-ограничения',
        'Предложить UNIQUE индекс + ON CONFLICT DO NOTHING и проверку executeUpdate() == 1',
      ],
    },
  },
  {
    id: 'java-race-redis-quota-12',
    title: 'Java (Spring + Redis): Гонка при проверке и расходовании месячной квоты откликов',
    language: 'java',
    category: 'race-condition',
    difficulty: 'middle',
    tags: ['java', 'spring', 'redis', 'quota'],
    isVulnerable: true,
    vulnerableLines: [19, 22, 26],
    code: `package com.marketplace.quota;

import java.time.Duration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

@Service
public class ResponseQuotaService {

    private static final int MAX_FREE_RESPONSES = 10;
    private final StringRedisTemplate redisTemplate;

    public ResponseQuotaService(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    public boolean tryConsumeFreeResponse(long userId) {
        String key = "quota:responses:" + userId;
        String raw = redisTemplate.opsForValue().get(key);
        int used = raw == null ? 0 : Integer.parseInt(raw);

        if (used >= MAX_FREE_RESPONSES) {
            return false;
        }

        Long updated = redisTemplate.opsForValue().increment(key);
        if (updated != null && updated == 1L) {
            redisTemplate.expire(key, Duration.ofDays(30));
        }
        return true;
    }
}`,
    hints: [
      'Сколько сетевых обращений к Redis здесь делается до и после проверки used >= MAX_FREE_RESPONSES?',
      'Между get(key) и increment(key) несколько потоков успевают прочитать used == 9.',
      'Нужен атомарный Lua-скрипт (DefaultRedisScript) или increment() до проверки с откатом.',
    ],
    explanation: {
      rootCause:
        'Раздельное чтение значения через get() и изменение через increment() создаёт окно гонки: при used == 9 десять одновременных запросов проходят проверку и инкрементируют счётчик до 19.',
      exploitation:
        'Параллельная отправка откликов при остатке квоты 1 позволяет бесплатно потратить больше лимита MAX_FREE_RESPONSES.',
      fixCode: `// Атомарный Lua-скрипт через DefaultRedisScript:
// INCR key; if == 1 then EXPIRE; if > MAX then return 0 else return 1`,
      fixNotes:
        'Выполняйте проверку, инкремент и установку TTL атомарно через Lua-скрипт (DefaultRedisScript) либо вызывайте increment() до проверки и откатывайте (decrement) при превышении.',
      interviewChecklist: [
        'Указать на TOCTOU между redisTemplate.get и increment',
        'Предложить Lua-скрипт (DefaultRedisScript) для атомарности',
      ],
    },
  },
]

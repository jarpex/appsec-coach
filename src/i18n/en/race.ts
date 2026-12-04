import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'go-race-promo-01': {
    title: 'Applying a promo code to a balance in Go',
    hints: [
      'Although the code is wrapped in a transaction, look at the default isolation level (Read Committed in PostgreSQL).',
      'What happens if you send 10 parallel requests with the same code?',
      'A plain SELECT takes no row lock — all goroutines will read used = false before the first one commits.',
    ],
    explanation: {
      rootCause: 'Classic TOCTOU (Time-of-Check to Time-of-Use): at the Read Committed isolation level, several parallel transactions simultaneously read used = false from the SELECT and credit the bonus multiple times.',
      exploitation: 'An attacker sends 20 parallel HTTP requests (for example, via Turbo Intruder or a single-packet attack) with the same promo code and repeatedly increases the balance.',
      fixNotes: 'The most reliable approach is an atomic UPDATE ... WHERE used = false RETURNING bonus (a row lock in the DB guarantees exactly one request succeeds). An alternative is SELECT ... FOR UPDATE inside a transaction.',
      interviewChecklist: [
        'Explain why an ordinary transaction (Read Committed) does not protect against the race',
        'Describe the parallel-request scenario (single-packet attack)',
        'Propose an atomic UPDATE ... WHERE used = false RETURNING or SELECT ... FOR UPDATE',
      ],
    },
  },
  'go-race-wallet-for-update-01': {
    title: 'Go (database/sql + PostgreSQL): Debiting from a wallet inside a transaction without FOR UPDATE',
    hints: [
      'The code is wrapped in BeginTx, but what isolation level does PostgreSQL use by default?',
      'At READ COMMITTED a plain SELECT does not lock the row against concurrent reads.',
      'Two goroutines will read the same balance and overwrite each other\'s UPDATE balance - amount.',
    ],
    explanation: {
      rootCause: 'At the default READ COMMITTED isolation level, a plain SELECT inside a transaction takes no row lock. Parallel transactions read the same balance and overwrite each other\'s result.',
      exploitation: 'Sending two or more parallel requests (single-packet attack) lets an attacker debit more than the actual balance (double spend).',
      fixNotes: 'Use an atomic debit UPDATE wallets SET balance = balance - $1 WHERE user_id = $2 AND balance >= $1 with a RowsAffected check, or SELECT balance FROM wallets WHERE user_id = $1 FOR UPDATE.',
      interviewChecklist: [
        'Explain why BeginTx (READ COMMITTED) does not protect against a lost update',
        'Describe the double-spend with parallel requests',
        'Propose SELECT ... FOR UPDATE or an atomic UPDATE ... WHERE balance >= $1',
      ],
    },
  },
  'go-race-gorm-promo-limit-02': {
    title: 'Go (GORM): Exceeding a promo code\'s usage limit',
    hints: [
      'Where is the condition promo.UsedCount >= promo.MaxUses checked relative to the transaction?',
      'The limit check happens BEFORE the transaction starts, and the UPDATE inside the transaction does not check the limit.',
      'Under concurrent requests all goroutines see UsedCount < MaxUses and create PromoUsage records.',
    ],
    explanation: {
      rootCause: 'The promo.UsedCount >= promo.MaxUses check runs before the transaction starts and without any lock. Inside the transaction the UPDATE unconditionally increments used_count.',
      exploitation: 'Sending 20 concurrent requests with the same promo code (even with a limit of 1) results in the promo being successfully applied in all requests.',
      fixNotes: 'Move the limit condition into the WHERE clause of the update (used_count < max_uses), check that RowsAffected == 1, and add a unique index on (promo_id, user_id).',
      interviewChecklist: [
        'Point out the limit check outside the transaction (TOCTOU)',
        'Move the used_count < max_uses condition into the UPDATE + check RowsAffected == 1',
        'Mention the UNIQUE index on (promo_id, user_id)',
      ],
    },
  },
  'go-race-redis-get-incr-03': {
    title: 'Go (go-redis): Bypassing the attempt limit due to separate GET and INCR',
    hints: [
      'Although Pipeline sends commands in a batch, where does the count >= 3 check happen?',
      'There is a race window between l.rdb.Get(...) and the Pipeline execution.',
      'Under parallel requests all goroutines read count < 3 before the Incr takes effect.',
    ],
    explanation: {
      rootCause: 'A race window (TOCTOU) opens between reading the counter via GET and incrementing it via INCR. Pipeline does not make the GET + IF + INCR sequence atomic.',
      exploitation: 'With a counter at 2 and a limit of 3, sending 10 parallel requests lets all 10 pass the count >= 3 check before the Pipeline executes.',
      fixNotes: 'Use an atomic Lua script (redis.NewScript / EVAL) that performs the check, INCR, and TTL set within a single indivisible Redis command.',
      interviewChecklist: [
        'Show the TOCTOU between Get and Pipeline Incr',
        'Note that Pipeline does not block other clients between commands',
        'Propose an atomic Lua script in Redis',
      ],
    },
  },
  'go-race-phantom-payout-04': {
    title: 'Go (database/sql): Race when creating a single active payout request',
    hints: [
      'Would simply adding FOR UPDATE to SELECT COUNT(*) help here?',
      'As long as the payout_requests table has no row with pending status, there is nothing to lock (phantom read).',
      'Uniqueness of the active request can be ensured by a partial unique index or by locking the parent seller row.',
    ],
    explanation: {
      rootCause: 'Phantom read: when there are no active requests in payout_requests, parallel transactions simultaneously see pendingCount == 0 and both perform an INSERT (even FOR UPDATE does not lock non-existent rows).',
      exploitation: 'Sending several parallel requests creates multiple active payout requests for one seller.',
      fixNotes: 'Use a partial unique index (WHERE status = \'pending\') or take FOR UPDATE on the parent seller row in the sellers table.',
      interviewChecklist: [
        'Understand why FOR UPDATE on SELECT COUNT(*) does not help when there are 0 rows',
        'Propose a partial UNIQUE INDEX (WHERE status = \'pending\')',
        'Or serialize via FOR UPDATE on the parent record in sellers',
      ],
    },
  },
  'php-race-laravel-bonus-05': {
    title: 'PHP (Laravel Eloquent): Double debit of bonus points inside DB::transaction',
    hints: [
      'DB::transaction opens a transaction, but does firstOrFail() lock the row in the DB?',
      'firstOrFail() generates a plain SELECT without FOR UPDATE.',
      'Parallel requests read the same balance and both call save().',
    ],
    explanation: {
      rootCause: 'The firstOrFail() method executes a plain SELECT without a row lock, so parallel transactions read the same balance before save() is called.',
      exploitation: 'An attacker sends parallel requests to pay for several orders with bonus points while the balance is only enough for one order.',
      fixNotes: 'Use ->lockForUpdate()->firstOrFail() or an atomic conditional decrement where("balance", ">=", $points)->decrement(...) with an $affected check.',
      interviewChecklist: [
        'Show that DB::transaction without lockForUpdate() does not protect against the race',
        'Propose lockForUpdate() or an atomic where(...)->decrement()',
      ],
    },
  },
  'php-race-pdo-giftcard-06': {
    title: 'PHP (PDO + MySQL): Multiple activation of a single gift certificate',
    hints: [
      'The first SELECT runs without FOR UPDATE, and the UPDATE checks only id = :id.',
      'Two parallel requests will see redeemed_by === null.',
      'You need to check redeemed_by IS NULL directly in the UPDATE and look at rowCount() === 1.',
    ],
    explanation: {
      rootCause: 'A SELECT without FOR UPDATE and an unconditional UPDATE by id let parallel requests read redeemed_by === null and credit the certificate value multiple times.',
      exploitation: 'Sending parallel requests with the same certificate code repeatedly tops up the user\'s balance.',
      fixNotes: 'Add the condition AND redeemed_by IS NULL to the UPDATE and credit the balance only when $updCard->rowCount() === 1.',
      interviewChecklist: [
        'Point out the missing FOR UPDATE in the SELECT and the IS NULL condition in the UPDATE',
        'Propose an atomic UPDATE ... WHERE id = :id AND redeemed_by IS NULL + rowCount() === 1',
      ],
    },
  },
  'php-race-doctrine-stock-07': {
    title: 'PHP (Symfony + Doctrine): Negative stock when orders are placed concurrently',
    hints: [
      'Does $this->em->find(Listing::class, $listingId) take a row lock at the DB level?',
      'When buying the last unit, two transactions simultaneously read availableStock = 1.',
      'In Doctrine you need to pass LockMode::PESSIMISTIC_WRITE or perform an atomic UPDATE.',
    ],
    explanation: {
      rootCause: 'The $this->em->find() method loads the entity without a pessimistic lock, so parallel transactions read the same stock and sell one item twice.',
      exploitation: 'Two buyers simultaneously place an order for the last unit of an item and both successfully reserve it.',
      fixNotes: 'Pass LockMode::PESSIMISTIC_WRITE to EntityManager::find() or execute an atomic UPDATE with the condition availableStock >= :quantity.',
      interviewChecklist: [
        'Show the absence of a lock in $this->em->find()',
        'Propose LockMode::PESSIMISTIC_WRITE or an atomic UPDATE',
      ],
    },
  },
  'php-race-welcome-bonus-08': {
    title: 'PHP (PDO + PostgreSQL): Receiving the welcome bonus again (Idempotency Race)',
    hints: [
      'The welcome_bonus_claimed flag is checked before the transaction begins.',
      'But inside the transaction the UPDATE sets it to TRUE without checking the old value.',
      'You need to combine the check and the flag set into a single UPDATE ... WHERE welcome_bonus_claimed = FALSE.',
    ],
    explanation: {
      rootCause: 'The welcome_bonus_claimed flag is checked outside the transaction, and the UPDATE inside the transaction does not check the flag\'s prior state.',
      exploitation: 'A series of parallel requests from one new account manages to read false and credit the welcome bonus multiple times.',
      fixNotes: 'Combine the check and the flag set into a single atomic operation UPDATE ... WHERE id = :id AND welcome_bonus_claimed = FALSE with a rowCount() === 1 check.',
      interviewChecklist: [
        'Show the flag check outside the transaction and the missing condition in the UPDATE',
        'Propose an atomic UPDATE ... WHERE welcome_bonus_claimed = FALSE + rowCount() === 1',
      ],
    },
  },
  'java-race-jpa-nolock-09': {
    title: 'Java (Spring Boot @Transactional): Lost update of the balance without @Lock',
    hints: [
      'The @Transactional annotation opens a transaction, but does findById(accountId) lock the row?',
      'Several threads will simultaneously read the same balance and overwrite it on commit.',
      'You need to use @Lock(LockModeType.PESSIMISTIC_WRITE) or an atomic @Modifying UPDATE.',
    ],
    explanation: {
      rootCause: '@Transactional does not protect against concurrent reads of the same entity without a lock, nor against the subsequent lost update on commit.',
      exploitation: 'Parallel requests to debit from one account read the same balance and perform the debit multiple times.',
      fixNotes: 'Add a fetch method with @Lock(LockModeType.PESSIMISTIC_WRITE), or move the subtraction into an atomic @Modifying JPQL query with a check of the number of updated rows.',
      interviewChecklist: [
        'Explain why @Transactional + findById is susceptible to a lost update',
        'Propose @Lock(LockModeType.PESSIMISTIC_WRITE) or an atomic @Modifying UPDATE',
      ],
    },
  },
  'java-race-jpa-sum-limit-10': {
    title: 'Java (Spring Data JPA): Bypassing the daily payment limit via SUM()',
    hints: [
      'The aggregate SUM() query counts existing rows, but can it lock future INSERTs?',
      'Several parallel transactions will simultaneously get the same spentToday total.',
      'You need to serialize the user\'s operations with a pessimistic lock on the parent user/wallet record.',
    ],
    explanation: {
      rootCause: 'The aggregate SUM() query does not lock rows that have not yet been inserted for future payments, so parallel transactions simultaneously get the same spending total and exceed DAILY_LIMIT.',
      exploitation: 'An attacker sends 10 parallel payments of 50,000 each, passing a daily limit of 100,000 for a total of 500,000.',
      fixNotes: 'To serialize operations for a specific user, take a PESSIMISTIC_WRITE lock on the parent user record or its wallet before computing SUM().',
      interviewChecklist: [
        'Explain why SUM() does not protect against parallel INSERTs (phantom read)',
        'Propose a PESSIMISTIC_WRITE lock on the parent user/wallet record',
      ],
    },
  },
  'java-race-jdbc-referral-11': {
    title: 'Java (JDBC): Re-activation of a referral bonus by the invited user',
    hints: [
      'What happens if two threads simultaneously run SELECT COUNT(*) with 0 rows?',
      'Without a UNIQUE index on invitee_id, both threads insert a row and credit the bonus.',
      'You need a UNIQUE index + INSERT ... ON CONFLICT (invitee_id) DO NOTHING with an executeUpdate() == 1 check.',
    ],
    explanation: {
      rootCause: 'A SELECT COUNT(*) check before INSERT without a uniqueness constraint on invitee_id leads to a race: two parallel requests both get 0 and both credit the referral bonus.',
      exploitation: 'The invited user sends a series of parallel requests and credits the referrer\'s reward multiple times.',
      fixNotes: 'Add a UNIQUE index on invitee_id and use INSERT ... ON CONFLICT (invitee_id) DO NOTHING, crediting the bonus only when executeUpdate() == 1.',
      interviewChecklist: [
        'Show that SELECT COUNT(*) + INSERT is unreliable without a UNIQUE constraint',
        'Propose a UNIQUE index + ON CONFLICT DO NOTHING and an executeUpdate() == 1 check',
      ],
    },
  },
  'java-race-redis-quota-12': {
    title: 'Java (Spring + Redis): Race when checking and consuming the monthly response quota',
    hints: [
      'How many Redis round trips are made here before and after the used >= MAX_FREE_RESPONSES check?',
      'Between get(key) and increment(key), several threads manage to read used == 9.',
      'You need an atomic Lua script (DefaultRedisScript) or increment() before the check with rollback.',
    ],
    explanation: {
      rootCause: 'Separately reading the value via get() and modifying it via increment() creates a race window: with used == 9, ten concurrent requests pass the check and increment the counter to 19.',
      exploitation: 'Sending responses in parallel while 1 unit of quota remains lets you spend more than the MAX_FREE_RESPONSES limit for free.',
      fixNotes: 'Perform the check, increment, and TTL set atomically via a Lua script (DefaultRedisScript), or call increment() before the check and roll it back (decrement) when exceeded.',
      interviewChecklist: [
        'Point out the TOCTOU between redisTemplate.get and increment',
        'Propose a Lua script (DefaultRedisScript) for atomicity',
      ],
    },
  },
  'python-race-sqlalchemy-balance-07': {
    title: 'Python (FastAPI / SQLAlchemy): Debiting bonus points without SELECT FOR UPDATE',
    hints: [
      'What happens if you send 10 parallel POST requests to debit all points?',
      'At the standard Read Committed isolation level all requests read the same wallet.points before the first one calls commit().',
      'You need an atomic UPDATE ... WHERE points >= :points or a lock via .with_for_update().',
    ],
    explanation: {
      rootCause: 'Classic TOCTOU (Check-Then-Act) in business logic: the balance is read with a plain SELECT, checked in Python, and decremented in the ORM\'s memory without a row lock and without an atomic conditional UPDATE.',
      exploitation: 'Sending a series of concurrent requests (race window) lets you debit or spend the same bonus points multiple times (balance going negative).',
      fixNotes: 'The preferred pattern is an atomic UPDATE with the condition WHERE balance >= amount and a rowcount == 1 check (or .with_for_update() inside a transaction).',
      interviewChecklist: [
        'Understand the problem of parallel reads at Read Committed',
        'Propose an atomic UPDATE ... WHERE points >= points or with_for_update()',
      ],
    },
  },
  'python-race-redis-promo-get-incr-08': {
    title: 'Python (Redis): Checking a promo code\'s activation limit via GET and INCR',
    hints: [
      'Are the two operations r.get(key) and r.incr(key) atomic?',
      'Between reading used == 99 and incrementing, several workers may slip past the used >= max_uses check.',
      'First perform the atomic INCR (or a Lua script), then compare the new value against max_uses!',
    ],
    explanation: {
      rootCause: 'A race window exists between r.get(key) and r.incr(key): under concurrent requests for the last slot, several clients see used < max_uses and get True.',
      exploitation: 'An attacker fires 50 parallel requests to activate a limited promo code at the moment the limit is reached and exceeds the max_uses quota.',
      fixNotes: 'In Redis, use an atomic Lua script (check and increment in a single indivisible operation) or increment before the check with rollback.',
      interviewChecklist: [
        'Find the TOCTOU between r.get and r.incr',
        'Propose an atomic Lua script in Redis',
      ],
    },
  },
  'go-safe-race-wallet-09': {
    title: 'Go (database/sql): Debiting from a user\'s balance',
    hints: [
      'Is there a gap between reading the balance and updating it (TOCTOU)?',
      'The balance >= $1 check and the debit balance - $1 happen in a single atomic SQL UPDATE expression.',
      'amountKopecks > 0 is also checked, so you cannot top up the balance with a negative debit.',
    ],
    explanation: {
      rootCause: 'This code is SAFE from a Race Condition (TOCTOU double debit).',
      exploitation: 'Under parallel requests PostgreSQL locks the wallet row for the duration of the UPDATE; the second request waits for the first to finish and sees the already-reduced balance, returning sql.ErrNoRows (ErrInsufficientFunds).',
      fixNotes: 'Check not only the atomicity of the UPDATE but also the amountKopecks > 0 validation (protection against negative amounts).',
      interviewChecklist: [
        'Confirm the absence of TOCTOU: check and debit in a single UPDATE',
        'Note the amountKopecks <= 0 check',
      ],
    },
  },
}
export default map
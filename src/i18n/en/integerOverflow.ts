import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'go-int-truncation-order-01': {
    title: 'Go (int64 -> int32): Truncation of high bits when computing an order total',
    hints: [
      'What happens in Go when you cast int64 to int32?',
      'The int32(total) cast silently discards the high 32 bits with no error.',
      'A total of 4294967396 kopecks becomes 100 kopecks after int32(total) and passes the payable <= 0 check!',
    ],
    explanation: {
      rootCause:
        'The int32(total) cast discards the high 32 bits without a panic or error (and the multiplication item.PriceKopecks * item.Quantity can also overflow int64).',
      exploitation:
        'An order totaling 4,294,967,396 kopecks (~42.9 million rubles) becomes 100 kopecks (1 ruble) after int32(total) and passes the payable <= 0 check.',
      fixNotes:
        'For financial calculations keep int64, check for overflow on multiplication/addition, and compare against math.MaxInt32 before any narrowing conversion.',
      interviewChecklist: [
        'Show the silent truncation of the high 32 bits in int32(total)',
        'Point out the bypass of the payable <= 0 check (4294967396 -> 100)',
        'Use int64 + a math.MaxInt32 check and arithmetic overflow validation',
      ],
    },
  },
  'go-int-negative-uint32-frame-02': {
    title: 'Go (int64 -> uint32): Negative frame length when allocating a buffer',
    hints: [
      'The rawLen > maxFrameSize check only validates the upper bound. What about the lower one?',
      'rawLen has the signed type int64 and can be negative (for example, -1).',
      'uint32(-1) turns into 4294967295 (~4 GB), causing an OOM crash of the process in make([]byte, bufSize).',
    ],
    explanation: {
      rootCause:
        'The rawLen > maxFrameSize check does not validate negative values (rawLen < 0), and the subsequent uint32(rawLen) cast turns -1 into 4,294,967,295.',
      exploitation:
        'Sending an 8-byte header with length -1 forces make([]byte, bufSize) to allocate 4 GB of memory and crashes the service with OOM.',
      fixNotes:
        'Before converting a signed number to an unsigned type, always check the lower bound (rawLen <= 0).',
      interviewChecklist: [
        'Notice the missing rawLen < 0 check before uint32(rawLen)',
        'Show the OOM DoS (4 GB allocation when rawLen = -1)',
      ],
    },
  },
  'go-int-uint64-to-int64-03': {
    title: 'Go (uint64 -> int64): Wrapping of a large amount in a balance check',
    hints: [
      'What happens with int64(requestedAmount) if requestedAmount > math.MaxInt64?',
      'The high bit is interpreted as a minus sign: signedAmount becomes negative!',
      'A negative signedAmount <= 0 (a.Balance) returns true even with an empty account.',
    ],
    explanation: {
      rootCause:
        'When converting uint64 to int64, any value greater than math.MaxInt64 wraps around to a negative number.',
      exploitation:
        'A CanAfford(1 << 63) request turns signedAmount into math.MinInt64 (< 0) and passes the signedAmount <= a.Balance check with a zero balance.',
      fixNotes:
        'Before casting uint64 to int64, always check requestedAmount > math.MaxInt64.',
      interviewChecklist: [
        'Show the wrapping of uint64 > MaxInt64 into a negative int64',
        'Add a requestedAmount > math.MaxInt64 check',
      ],
    },
  },
  'go-int-uint64-underflow-quota-04': {
    title: 'Go (uint64): Integer underflow when computing the remaining quota',
    hints: [
      'Both parameters have the unsigned type uint64.',
      'What happens when subtracting monthlyLimit - usedCount if usedCount > monthlyLimit?',
      'In unsigned arithmetic the result wraps around to ~1.84e19 instead of a negative number!',
    ],
    explanation: {
      rootCause:
        'Unsigned subtraction monthlyLimit - usedCount when usedCount > monthlyLimit causes an integer underflow (wrapping into the 2^64 - 1 range).',
      exploitation:
        'As soon as usedCount exceeds monthlyLimit by 1, remaining becomes ~1.84 * 10^19, opening unlimited quota.',
      fixNotes:
        "Before subtracting unsigned numbers, always check if usedCount >= monthlyLimit { return 0 }.",
      interviewChecklist: [
        'Find the unsigned underflow in monthlyLimit - usedCount',
        'Add the guard if usedCount >= monthlyLimit { return 0 }',
      ],
    },
  },
  'php-type-loose-webhook-05': {
    title: 'PHP (==): Bypassing webhook secret verification via boolean true from JSON',
    hints: [
      'json_decode() preserves JSON types, including boolean true.',
      'What does $data["secret"] == $configuredSecret return in PHP if you pass {"secret": true}?',
      'true == "any_non-empty_secret" evaluates to true! You need an is_string() check and hash_equals().',
    ],
    explanation: {
      rootCause:
        'The loose == comparison in PHP, when boolean true is passed from JSON, coerces the string $configuredSecret to bool (true), returning true for any non-empty secret.',
      exploitation:
        'Sending {"secret": true} in the webhook body bypasses authentication without knowing the secret.',
      fixNotes:
        'Check the type with is_string() and compare secrets only via hash_equals() (or === for non-secret strings).',
      interviewChecklist: [
        'Show PHP type juggling: {"secret": true} == "secret"',
        'Add is_string() + hash_equals()',
      ],
    },
  },
  'php-type-in-array-strict-06': {
    title: 'PHP (in_array): Access control check without the strict: true flag',
    hints: [
      'What is the default value of the third parameter of in_array()?',
      'By default strict = false, meaning the loose == comparison is used.',
      'Passing boolean true (or 0 in PHP < 8.0) will match the first string element of the array!',
    ],
    explanation: {
      rootCause:
        'The call in_array($requestedScope, $allowedScopes) without the third argument true uses the loose == comparison.',
      exploitation:
        'Passing $requestedScope = true (for example, from JSON) returns true, because true == "orders.read".',
      fixNotes:
        'In all in_array() and array_search() calls, always pass true as the third parameter (strict mode).',
      interviewChecklist: [
        'Find in_array without the third parameter true',
        'Show the bypass via true (or 0 in older PHP)',
      ],
    },
  },
  'php-type-switch-loose-07': {
    title: 'PHP (switch): Loose comparison in moderation action routing',
    hints: [
      'Does the switch statement in PHP use strict (===) or loose (==) comparison?',
      'switch in PHP always uses ==!',
      'If $action === true (from JSON), the first case "approve_advert" executes. Use match ($action).',
    ],
    explanation: {
      rootCause:
        'The switch statement in PHP matches $action against case values using the loose == comparison.',
      exploitation:
        'Passing {"action": true} from a JSON request immediately falls into the first string case "approve_advert".',
      fixNotes:
        'In PHP 8+ use the match ($action) expression, which performs strict === comparison (plus an is_string check).',
      interviewChecklist: [
        'Know that switch in PHP uses ==',
        'Replace switch with match ($action) (===)',
      ],
    },
  },
  'php-type-magic-hash-0e-08': {
    title: 'PHP (0e... Magic Hashes): Comparing numeric strings in scientific notation via ==',
    hints: [
      'Both operands here are strings (string). Does that protect against type juggling with ==?',
      'No! If both strings look like numbers in scientific notation (0e12345...), PHP compares them as float (0.0 == 0.0)!',
      'Use hash_equals($expectedMac, $providedMac).',
    ],
    explanation: {
      rootCause:
        'With the loose == comparison of two numeric strings in scientific notation (0e + digits only), PHP converts both to float 0.0 (this works even in PHP 8+).',
      exploitation:
        'If a truncated HMAC starts with 0e and contains only digits (for example, 0e4918273645), any string of the form 0e0000000000 passes the == check.',
      fixNotes:
        'For comparing hashes, signatures, and MACs always use hash_equals() (it protects against both type juggling and timing attacks).',
      interviewChecklist: [
        'Explain the Magic Hash (0e...) with a loose == of two strings',
        'Replace with hash_equals($expectedMac, $providedMac)',
      ],
    },
  },
  'java-int-narrowing-cast-09': {
    title: 'Java (long -> int): Narrowing cast when computing a cart total',
    hints: [
      'Does Java throw an exception on the explicit cast (int) totalCents?',
      'No, (int) silently discards the high 32 bits of the long.',
      'Use Math.toIntExact(totalCents) (and Math.multiplyExact for multiplication) or return long / BigDecimal.',
    ],
    explanation: {
      rootCause:
        'The narrowing cast (int) totalCents in Java does not check for overflow and silently discards the high 32 bits (plus unitPriceCents * quantity can overflow long).',
      exploitation:
        'With a total > Integer.MAX_VALUE the result wraps to a negative number or a small positive amount.',
      fixNotes:
        'Use Math.toIntExact() and Math.multiplyExact(), which throw ArithmeticException on overflow (or store totals in long/BigDecimal).',
      interviewChecklist: [
        'Show the silent truncation in (int) totalCents',
        'Suggest Math.toIntExact() + Math.multiplyExact() (or long/BigDecimal)',
      ],
    },
  },
  'java-int-overflow-limit-10': {
    title: 'Java (int overflow): Bypassing a limit check when adding integers',
    hints: [
      'What happens in Java if currentHoldCents > 0 and additionalHoldCents = Integer.MAX_VALUE?',
      'The sum currentHoldCents + additionalHoldCents overflows int and becomes negative!',
      'A negative sum is less than maxLimitCents, so the method returns true. Use Math.addExact().',
    ],
    explanation: {
      rootCause:
        'Adding two positive ints when exceeding Integer.MAX_VALUE wraps to a negative number without an exception.',
      exploitation:
        'Passing additionalHoldCents = Integer.MAX_VALUE with currentHoldCents > 0 yields a negative sum and bypasses the > maxLimitCents check.',
      fixNotes:
        'Perform arithmetic on limits and sums via Math.addExact() (or long / BigDecimal).',
      interviewChecklist: [
        'Show the int overflow in currentHoldCents + additionalHoldCents',
        'Replace with Math.addExact() or the subtraction maxLimitCents - currentHoldCents',
      ],
    },
  },
  'ts-int-bitwise-or-zero-11': {
    title: 'TypeScript (| 0): Truncating a 64-bit number to 32 bits with a bitwise operator',
    hints: [
      'How does the bitwise | 0 operator work in JavaScript?',
      'All bitwise operators in JS (| 0, >> 0, ~~x) coerce the number to a signed 32-bit integer (ToInt32)!',
      'The number 4294967396 becomes 100 (and large values can become negative). Use Number.isSafeInteger().',
    ],
    explanation: {
      rootCause:
        'The rawAmount | 0 idiom in JavaScript applies ToInt32, discarding high bits and converting NaN/Infinity to 0, and large numbers modulo 2^32.',
      exploitation:
        'Passing amountCents = 4294967396 yields amountCents = 100 and passes the amountCents <= 0 check.',
      fixNotes:
        'For integer validation in JS/TS use Number.isSafeInteger(rawAmount) and explicit range bounds (without | 0).',
      interviewChecklist: [
        'Know that | 0 in JS truncates a number to a signed 32-bit int',
        'Replace with Number.isSafeInteger() + a bounds check',
      ],
    },
  },
  'rust-int-as-narrowing-12': {
    title: 'Rust (as narrowing cast): Silent truncation of i64 to i32',
    hints: [
      'checked_mul protected the multiplication from i64 overflow. What happens on the next line?',
      'The `as` operator in Rust (total as i32) ALWAYS silently truncates high bits — even in a debug build!',
      'Replace `total as i32` with `i32::try_from(total).map_err(|_| "price out of range")?`.',
    ],
    explanation: {
      rootCause:
        'Although the multiplication is protected by checked_mul, the narrowing cast total as i32 in Rust always silently discards high bits (both in debug and release).',
      exploitation:
        'A value total = 4294967396 becomes 100 after total as i32 and successfully passes the payable <= 0 check.',
      fixNotes:
        'For narrowing integer types in Rust, use TryFrom / try_into() instead of the as operator.',
      interviewChecklist: [
        'Know that the `as` operator in Rust silently truncates bits even in debug mode',
        'Replace with i32::try_from(total)?',
      ],
    },
  },
}
export default map
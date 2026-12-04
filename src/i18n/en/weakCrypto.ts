import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'go-crypto-math-rand-reset-01': {
    title: 'Go: Generating a password reset code with math/rand and time.Now().UnixNano()',
    hints: [
      'Which package is used to generate random numbers in the password reset token?',
      'math/rand is not a cryptographically secure PRNG (CSPRNG), and a seed from the time of day is predictable.',
      'For secrets and tokens in Go you must use crypto/rand.',
    ],
    explanation: {
      rootCause:
        'Using the deterministic math/rand with a seed from time.Now().UnixNano() to generate a password reset token (plus only 6 digits and no rate limit).',
      exploitation:
        'Knowing the approximate time of the password reset request, an attacker brute-forces the seed / 6-digit code and takes over the account.',
      fixNotes:
        'Use crypto/rand (rand.Read or rand.Int) and generate a long random token (>= 128-256 bits).',
      interviewChecklist: [
        'Replace math/rand with crypto/rand',
        'Note the predictability of a seed from time.Now()',
      ],
    },
  },
  'php-crypto-mt-rand-reset-02': {
    title: 'PHP: Generating a password reset token via mt_srand(crc32(...)) and mt_rand()',
    hints: [
      'Is mt_rand() (Mersenne Twister) a cryptographically secure generator?',
      'No! Moreover, mt_srand() is seeded from the predictable crc32($email . microtime()).',
      'In PHP you need to use random_bytes() (or random_int()) for tokens.',
    ],
    explanation: {
      rootCause:
        'Mersenne Twister (mt_rand) is not a CSPRNG, and crc32($email . microtime()) has only a 32-bit seed and is easily brute-forced.',
      exploitation:
        'An attacker who knows $email and the approximate request time reconstructs the internal state of mt_rand or brute-forces the seed and obtains the victim’s password reset link.',
      fixNotes:
        'Use the built-in cryptographically secure function random_bytes(32) without manually calling mt_srand().',
      interviewChecklist: [
        'Point out the insecurity of mt_rand / mt_srand',
        'Replace with bin2hex(random_bytes(32))',
      ],
    },
  },
  'python-crypto-random-apikey-03': {
    title: 'Python: Generating an API key with the random module',
    hints: [
      'Which random number generator does Python’s standard random module use?',
      'random uses Mersenne Twister (not a CSPRNG) — its internal state can be reconstructed from 624 32-bit outputs.',
      'For secrets and API keys in Python 3.6+ you need the secrets module (secrets.token_urlsafe / secrets.choice).',
    ],
    explanation: {
      rootCause:
        'Python’s standard random module (Mersenne Twister) is predictable and not intended for cryptographic tasks or API key generation.',
      exploitation:
        'By collecting a series of generated keys/values, an attacker can reconstruct the PRNG state and predict future API keys.',
      fixNotes:
        'Use the secrets module (secrets.token_urlsafe() or secrets.choice()).',
      interviewChecklist: [
        'Replace import random with import secrets',
        'Explain that Mersenne Twister is not a CSPRNG',
      ],
    },
  },
  'ts-crypto-md5-password-04': {
    title: 'Node.js (TypeScript): Hashing passwords with unsalted MD5 and non-strict comparison',
    hints: [
      'Can fast hash functions like MD5 (or SHA-1/SHA-256) be used without a salt for storing passwords?',
      'MD5 is obsolete (collisions) and is computed on GPUs at billions of hashes per second; the lack of a salt allows the use of rainbow tables.',
      'For passwords use Argon2id, bcrypt, or crypto.scrypt + crypto.timingSafeEqual.',
    ],
    explanation: {
      rootCause:
        'Using a fast, obsolete MD5 algorithm without a salt for passwords (and comparing via === instead of timingSafeEqual).',
      exploitation:
        'If the password hash database leaks, passwords are cracked instantly via rainbow tables and GPU brute force.',
      fixNotes:
        'For password hashing use specialized KDFs with a tunable cost and a salt: Argon2id, scrypt, or bcrypt.',
      interviewChecklist: [
        'Point out MD5 without a salt for passwords',
        'Suggest Argon2id / scrypt / bcrypt',
      ],
    },
  },
  'java-crypto-sha1-password-05': {
    title: 'Java: Hashing passwords with unsalted SHA-1 and no key stretching',
    hints: [
      'Is MessageDigest.getInstance("SHA-1") suitable for storing user passwords?',
      'SHA-1 is a fast, obsolete hash with no salt and no work factor.',
      'In Java use Argon2PasswordEncoder / BCryptPasswordEncoder (Spring Security) or PBKDF2WithHmacSHA256.',
    ],
    explanation: {
      rootCause:
        'Using a fast, unsalted SHA-1 for passwords makes the database vulnerable to rainbow tables and high-speed GPU brute force.',
      exploitation:
        'If the database is compromised, identical passwords have identical hashes and are quickly recovered by brute force.',
      fixNotes:
        'Use Argon2, bcrypt, or PBKDF2WithHmacSHA256 with a unique random salt.',
      interviewChecklist: [
        'Explain why SHA-1 (like any fast unsalted hash) is unsuitable for passwords',
        'Suggest Argon2 / BCrypt / PBKDF2',
      ],
    },
  },
  'cs-crypto-system-random-06': {
    title: 'C# (.NET): Generating a Session ID with System.Random',
    hints: [
      'Note that System.Security.Cryptography is even imported but not used!',
      'System.Random() is not a cryptographically secure generator.',
      'In .NET use RandomNumberGenerator.GetBytes(32).',
    ],
    explanation: {
      rootCause:
        'Using the non-cryptographic System.Random to generate session identifiers makes them predictable (especially in .NET Framework with a seed from Environment.TickCount).',
      exploitation:
        'An attacker can predict other users’ Session IDs and hijack active user sessions.',
      fixNotes:
        'Use System.Security.Cryptography.RandomNumberGenerator.GetBytes(32) for any tokens and sessions.',
      interviewChecklist: [
        'Replace new Random() with RandomNumberGenerator.GetBytes()',
      ],
    },
  },
  'python-crypto-missing-hmac-07': {
    title: 'Python (FastAPI): Checking for the X-Signature header without verifying the HMAC signature itself',
    hints: [
      'The handler extracts X-Signature and checks if not signature.',
      'Where is the HMAC signature over raw_body actually computed and compared?',
      'Any non-empty value of the X-Signature header: fake will pass the check and activate the subscription!',
    ],
    explanation: {
      rootCause:
        'Only the presence of the X-Signature header is checked, but the cryptographic HMAC signature of the request body is never computed or compared.',
      exploitation:
        'An attacker sends POST /webhooks/payment with the header X-Signature: anything and {"status": "paid", "order_id": 123}, activating a subscription for free.',
      fixNotes:
        'Compute HMAC-SHA256 over the raw request body raw_body and compare via hmac.compare_digest() (constant-time).',
      interviewChecklist: [
        'Notice the absence of HMAC verification despite the header check',
        'Use hmac.new(..., hashlib.sha256) + hmac.compare_digest()',
      ],
    },
  },
  'go-crypto-hmac-timing-08': {
    title: 'Go: Comparing an HMAC signature with == instead of hmac.Equal (Timing Attack)',
    hints: [
      'The HMAC-SHA256 is computed correctly. Look at the last line of the function.',
      'The == operator compares strings byte by byte and stops at the first mismatch (non-constant time).',
      'For comparing MACs/signatures in Go you must decode the hex and use hmac.Equal (or subtle.ConstantTimeCompare).',
    ],
    explanation: {
      rootCause:
        'The string comparison headerSig == expected runs in non-constant time (short-circuits on the first differing byte), which creates a Timing Attack vulnerability.',
      exploitation:
        'By statistical analysis of the server’s response time, an attacker can recover a valid signature byte by byte for an arbitrary payload.',
      fixNotes:
        'Always compare cryptographic signatures and tokens in constant time via hmac.Equal() (or crypto/subtle.ConstantTimeCompare).',
      interviewChecklist: [
        'Find the non-constant-time comparison headerSig == expected',
        'Replace with hex.DecodeString + hmac.Equal()',
      ],
    },
  },
  'js-crypto-math-random-oauth-09': {
    title: 'JavaScript (Browser): Generating the OAuth state with Math.random()',
    hints: [
      'Why does OAuth 2.0 need the state parameter?',
      'The state parameter protects against Login CSRF and must be unpredictable.',
      'Math.random() is not cryptographically secure — in the browser use crypto.randomUUID() or crypto.getRandomValues().',
    ],
    explanation: {
      rootCause:
        'Using Math.random() (xorshift128+ in V8) to generate the OAuth state, which is an anti-CSRF token.',
      exploitation:
        'Predicting state enables a Login CSRF attack and binding the attacker’s account to the victim’s session.',
      fixNotes:
        'In the browser, use the Web Crypto API for generating secret tokens and state: crypto.getRandomValues() or crypto.randomUUID().',
      interviewChecklist: [
        'Replace Math.random() with crypto.getRandomValues() / crypto.randomUUID()',
      ],
    },
  },
  'ts-crypto-math-random-nonce-10': {
    title: 'TypeScript (SPA): Generating a cryptographic nonce from Date.now() and Math.random()',
    hints: [
      'Does Date.now() + Math.random() provide enough entropy for a nonce?',
      'Both sources are predictable (time is known, and Math.random is not a CSPRNG — only ~30 bits).',
      'Use crypto.getRandomValues() or crypto.randomUUID().',
    ],
    explanation: {
      rootCause:
        'Generating a nonce from the timestamp Date.now() and Math.random() (only ~30 bits of non-cryptographic entropy).',
      exploitation:
        'A predictable nonce allows forging requests or causing collisions in replay-protection / CSP mechanisms.',
      fixNotes:
        'Always use crypto.getRandomValues() to generate a nonce.',
      interviewChecklist: [
        'Point out the low entropy and insecurity of Math.random() + Date.now()',
        'Replace with crypto.getRandomValues()',
      ],
    },
  },
  'js-crypto-jwt-atob-unverified-11': {
    title: 'JavaScript: Trusting roles from a JWT via atob() without verifying the signature',
    hints: [
      'Is the third part of the JWT (the signature) checked here?',
      'The function simply decodes the Base64 payload via atob() and trusts the payload.role field.',
      'Authorization cannot rely on an unsigned/unverified JWT; the signature must be verified (and, in general, permissions are checked on the backend).',
    ],
    explanation: {
      rootCause:
        'Decoding the JWT via split(".")[1] and atob() does not verify the cryptographic signature at all (and uses atob instead of Base64Url).',
      exploitation:
        'Any user substitutes the string btoa(\'{"role":"admin"}\') into the middle part of the JWT and obtains the admin role in client/SSR logic.',
      fixNotes:
        'For JWT validation use cryptographic signature verification (the jose library) on the server, not manual atob() decoding.',
      interviewChecklist: [
        'Point out the absence of signature verification when parsing a JWT via atob()',
        'Note that permissions must be checked on the server with signature verification',
      ],
    },
  },
  'kotlin-crypto-util-random-otp-12': {
    title: 'Kotlin (Android): Generating an OTP code via java.util.Random(System.currentTimeMillis())',
    hints: [
      'Is java.util.Random(System.currentTimeMillis()) reliable for generating OTP codes?',
      'java.util.Random is a 48-bit LCG, and a seed from the current time in milliseconds is easy to guess.',
      'In Kotlin/JVM you need to use java.security.SecureRandom for OTP.',
    ],
    explanation: {
      rootCause:
        'Using the linear congruential generator java.util.Random with a predictable seed from System.currentTimeMillis() to generate an OTP.',
      exploitation:
        'Knowing the time the OTP was generated to within a second (1000 millisecond variants), an attacker instantly computes the generated code.',
      fixNotes:
        'Replace java.util.Random with a reusable instance of java.security.SecureRandom.',
      interviewChecklist: [
        'Point out java.util.Random + System.currentTimeMillis()',
        'Replace with java.security.SecureRandom',
      ],
    },
  },
  'kotlin-crypto-md5-pin-13': {
    title: 'Kotlin (Android): Storing a PIN in SharedPreferences as an unsalted MD5',
    hints: [
      'How many combinations does a 4–6-digit PIN have, and how fast are they brute-forced in MD5?',
      'An unsalted MD5 in plain SharedPreferences is brute-forced in microseconds.',
      'Use Android Keystore + EncryptedSharedPreferences / PBKDF2 / Argon2.',
    ],
    explanation: {
      rootCause:
        'Hashing a short PIN via fast MD5 without a salt and storing it in unencrypted SharedPreferences.',
      exploitation:
        'If an attacker gains access to the app files (root/backup), a 4–6-digit PIN is recovered from the MD5 hash instantly.',
      fixNotes:
        'Store sensitive data via EncryptedSharedPreferences / Android Keystore and apply a salted KDF (PBKDF2/Argon2).',
      interviewChecklist: [
        'Note the unsalted MD5 for a short PIN and the open SharedPreferences',
        'Suggest EncryptedSharedPreferences + Android Keystore / KDF',
      ],
    },
  },
  'swift-crypto-drand48-pairing-14': {
    title: 'Swift (iOS): Generating a pairing token via srand48(time) and drand48()',
    hints: [
      'What are srand48 / drand48?',
      'They are an obsolete non-cryptographic LCG generator from the C stdlib, and moreover seeded with the current time in seconds!',
      'In iOS/Swift use SecRandomCopyBytes or CryptoKit (SymmetricKey).',
    ],
    explanation: {
      rootCause:
        'Using the non-cryptographic drand48() seeded by srand48() from the current time in seconds.',
      exploitation:
        'Knowing the second in which the pairing token was generated, an attacker computes the exact value.',
      fixNotes:
        'For generating tokens in Swift/iOS use SecRandomCopyBytes (or CryptoKit SymmetricKey).',
      interviewChecklist: [
        'Point out srand48(time) / drand48()',
        'Replace with SecRandomCopyBytes / CryptoKit',
      ],
    },
  },
  'swift-crypto-sha1-hmac-timing-15': {
    title: 'Swift (iOS): Using Insecure.SHA1 in HMAC and non-constant-time string comparison',
    hints: [
      'The code has two cryptography issues right away: the algorithm and the comparison method.',
      'CryptoKit explicitly marks SHA1 as Insecure.SHA1; moreover, computed == signatureHex is not constant-time (and is case-sensitive for hex).',
      'Use HMAC<SHA256>.isValidAuthenticationCode(signatureData, authenticating: data, using: key).',
    ],
    explanation: {
      rootCause:
        'Using the obsolete Insecure.SHA1 instead of SHA256 and string == instead of CryptoKit’s built-in constant-time verification.',
      exploitation:
        'The string == comparison opens a timing side-channel (and is also case-sensitive for hex), while SHA-1 is considered obsolete.',
      fixNotes:
        'Switch to HMAC<SHA256> and use the built-in isValidAuthenticationCode() method, which compares the MAC in constant time.',
      interviewChecklist: [
        'Replace Insecure.SHA1 with SHA256',
        'Replace == with HMAC<SHA256>.isValidAuthenticationCode()',
      ],
    },
  },
  'c-crypto-srand-rand-16': {
    title: 'C: Generating a cryptographic challenge via srand(time(NULL)) and rand()',
    hints: [
      'Is the rand() function with a seed from time(NULL) reliable in C?',
      'rand() is not a CSPRNG, and time(NULL) changes once per second: all calls within the same second will produce the same challenge!',
      'Use getrandom() (Linux), arc4random_buf() (BSD/macOS), or OpenSSL RAND_bytes().',
    ],
    explanation: {
      rootCause:
        'The standard rand() in C is not a CSPRNG, and seeding with srand(time(NULL)) yields the same result for all calls within one second.',
      exploitation:
        'An attacker learns the exact challenge by generating it in the same second with the same time(NULL).',
      fixNotes:
        'Use a system CSPRNG: getrandom() / /dev/urandom, arc4random_buf(), or OpenSSL RAND_bytes().',
      interviewChecklist: [
        'Point out rand() + srand(time(NULL))',
        'Suggest getrandom() / arc4random_buf() / RAND_bytes()',
      ],
    },
  },
  'cpp-crypto-mt19937-secret-17': {
    title: 'C++: Generating a session secret via std::mt19937 with a seed from system_clock',
    hints: [
      'Is std::mt19937 (Mersenne Twister) cryptographically secure?',
      'No! Plus static_cast<unsigned int>(seed) truncates the timestamp to 32 bits.',
      'For secrets in C++ use OpenSSL RAND_bytes() or a system CSPRNG (getrandom / BCryptGenRandom).',
    ],
    explanation: {
      rootCause:
        'std::mt19937 is not a cryptographic generator, and casting the timestamp to a 32-bit unsigned int sharply reduces the seed space.',
      exploitation:
        'An attacker brute-forces the possible 32-bit seed values around the session creation time and recovers the secret.',
      fixNotes:
        'Never use std::mt19937 for keys and secrets; use RAND_bytes() (OpenSSL) or a system CSPRNG.',
      interviewChecklist: [
        'Explain why std::mt19937 (and the 32-bit seed cast) is unsafe for secrets',
        'Suggest RAND_bytes() or a system CSPRNG',
      ],
    },
  },
  'rust-crypto-defaulthasher-mac-18': {
    title: 'Rust: Using std::collections::hash_map::DefaultHasher as a MAC',
    hints: [
      'What is DefaultHasher in the Rust standard library intended for?',
      'DefaultHasher (SipHash-1-3) is intended only to protect HashMap against HashDoS, has a 64-bit output, and is not a cryptographic MAC!',
      'Also, secret_key.hash(); payload.hash() is not protected against length extension and does not guarantee stability across Rust versions. Use the hmac + sha2 crates.',
    ],
    explanation: {
      rootCause:
        'DefaultHasher in Rust is a non-cryptographic hasher for HashMap (it does not guarantee algorithm stability across versions, has only a 64-bit u64 output, and uses a fixed internal key in DefaultHasher::new()).',
      exploitation:
        'The 64-bit tag is susceptible to collisions, and the lack of a cryptographic HMAC allows abusing structural ambiguity when concatenating secret_key + payload.',
      fixNotes:
        'Use the hmac + sha2 crates (Hmac<Sha256>) and verify the tag with the constant-time verify_slice() method.',
      interviewChecklist: [
        'Know that DefaultHasher is intended only for HashMap, not for MAC/cryptography',
        'Replace with hmac + sha2 with verify_slice()',
      ],
    },
  },
  'go-safe-crypto-rand-token-13': {
    title: 'Go (crypto/rand): Generating a password reset token',
    hints: [
      'Which rand package is imported — math/rand or crypto/rand?',
      'How many bits of entropy are generated (make([]byte, 32))?',
      '256 bits from a cryptographically secure PRNG (crypto/rand) with error handling is a reference implementation.',
    ],
    explanation: {
      rootCause:
        'This code is SAFE against PRNG predictability.',
      exploitation:
        'A cryptographically secure generator crypto/rand is used with 256-bit entropy and a check of the returned error.',
      fixNotes:
        "On review it is important to check the import path (`crypto/rand` vs `math/rand`) and the buffer size (at least 16–32 bytes).",
      interviewChecklist: [
        'Check the crypto/rand import (not math/rand)',
        'Confirm sufficient length (32 bytes = 256 bits) and the err check',
      ],
    },
  },
}
export default map
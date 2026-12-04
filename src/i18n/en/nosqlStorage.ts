import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'python-nosql-mongo-login-operators-01': {
    title: 'Python (FastAPI / PyMongo): Substituting an unvalidated JSON body into find_one at login',
    hints: [
      'What will body.get("password") return if the client sends a JSON object {"password": {"$ne": ""}} instead of a string?',
      'PyMongo will pass the dict {"$ne": ""} into the find_one filter as a MongoDB operator.',
      'This allows logging into an account without knowing the password (Authentication Bypass), and also brute-forcing characters via $regex.',
    ],
    explanation: {
      rootCause:
        'Unvalidated JSON from request.json() is passed directly into the find_one() filter. The email and password fields are not checked for str type, so the client can pass objects with MongoDB operators ($ne, $gt, $regex).',
      exploitation:
        'A request {"email": "admin@corp.local", "password": {"$ne": ""}} will return the administrator record without knowing the password. In addition, storing and comparing the password in plain text in the DB is also a gross error.',
      fixNotes:
        'Use a strict Pydantic schema (guaranteeing str type) and never compare the password in the DB filter — look up the user only by email and verify the password hash in the application.',
      interviewChecklist: [
        'Show the authorization bypass via {"$ne": ""} or {"$regex": "^a"}',
        'Point out the need for strict input typing (Pydantic str)',
        'Note that the password must be verified by hash in code, not in find_one',
      ],
    },
  },
  'js-nosql-mongoose-query-operators-02': {
    title: 'Node.js (Express / Mongoose): Passing req.query directly into Order.find',
    hints: [
      'What does Express (the qs library) parse query parameters like ?department[$ne]=sales into?',
      'req.query.department becomes the object { "$ne": "sales" }.',
      'Passing req.query.* without a typeof === "string" check allows swapping filter operators.',
    ],
    explanation: {
      rootCause:
        'The qs query-string parser in Express converts nested parameters (?status[$ne]=cancelled) into JS objects that Mongoose interprets as MongoDB operators.',
      exploitation:
        'A request GET /api/orders?department[$ne]=public&status[$regex]=.* allows bypassing the expected department filter and extracting orders from other departments or triggering ReDoS via $regex.',
      fixNotes:
        'Explicitly check typeof === "string" (or validate via zod/joi) for every field from req.query / req.body before passing it to Mongoose.',
      interviewChecklist: [
        'Know the Express qs parser behavior for bracket parameters [$ne]',
        'Check the type (typeof === "string") or apply a validation schema (zod)',
      ],
    },
  },
  'python-nosql-mongo-where-js-injection-03': {
    title: 'Python (PyMongo): Dynamically building a JavaScript expression in the $where operator',
    hints: [
      'What does the $where operator execute inside the MongoDB server?',
      '$where runs the JavaScript engine for each document in the collection.',
      'Concatenating category into a string JS template gives a classic NoSQL/JS injection (reading hidden fields via boolean/time-based blind injection and DoS).',
    ],
    explanation: {
      rootCause:
        'The category parameter is interpolated into a JavaScript code string inside the $where operator without escaping and without using ordinary MongoDB query operators.',
      exploitation:
        'By passing category = "\' || sleep(5000) || \'" or "\' || (this.secret_flag && this.secret_flag.startsWith(\'a\')) || \'", the attacker extracts hidden fields character by character (blind NoSQL injection) or takes down the DB (DoS).',
      fixNotes:
        'Abandon $where entirely (modern MongoDB installations disable it altogether with the --noscripting flag) and use standard declarative operators like $gte.',
      interviewChecklist: [
        'Explain that $where executes JS on the MongoDB side for each document',
        'Show blind exfiltration and DoS via injection into js_condition',
        'Replace $where with a standard filter {"category": ..., "stock": {"$gte": ...}}',
      ],
    },
  },
  'js-nosql-mongo-aggregate-match-spread-04': {
    title: 'Node.js (MongoDB): Merging user customFilters into $match via spread',
    hints: [
      'What happens if the customFilters object contains a "tenantId" key?',
      'Since ...customFilters comes AFTER tenantId: tenantId, it overwrites tenantId!',
      'Also customFilters can contain $where, $expr or operators like $ne.',
    ],
    explanation: {
      rootCause:
        'The spread operator ...customFilters comes after tenantId and, without key filtering, allows overwriting the mandatory tenant isolation filter (tenantId) and injecting arbitrary MongoDB operators.',
      exploitation:
        'By passing customFilters = { tenantId: "victim_tenant" } or { tenantId: { $ne: null } }, the attacker reads aggregated analytics of other tenants (IDOR / Multi-tenant bypass).',
      fixNotes:
        'Never spread user objects via ...spread into $match. Build the filter explicitly from a field allowlist, validate value types and always pin tenantId last (or in a separate first $match stage).',
      interviewChecklist: [
        'See the tenantId overwrite due to key order in { tenantId, ...customFilters }',
        'Point out the ability to inject arbitrary MongoDB operators',
        'Propose a field allowlist and moving tenant isolation into a separate $match',
      ],
    },
  },
  'python-nosql-mongo-regex-unescaped-05': {
    title: 'Python (Motor / MongoDB): Unescaped user input in $regex (ReDoS)',
    hints: [
      'What happens if you pass a complex regular expression instead of plain text in search_term?',
      'MongoDB uses PCRE for $regex, which is susceptible to catastrophic backtracking.',
      'Besides ReDoS (DoS of the whole DB), $regex is used for blind brute-forcing of values when searching sensitive fields.',
    ],
    explanation: {
      rootCause:
        'The search_term string is passed into the $regex operator directly without escaping regex metacharacters (re.escape) and without a length limit.',
      exploitation:
        'The attacker passes a pattern with nested quantifiers like ^(a+)+$ or many .*.*, causing high CPU load on the MongoDB server (ReDoS).',
      fixNotes:
        'Escape user text via re.escape() and limit the length of search_term, or use a full-text index ($text) instead of $regex.',
      interviewChecklist: [
        'Note the ReDoS risk on the MongoDB side due to unescaped $regex',
        'Mention the use of $regex for blind brute-forcing if the query touches private fields',
        'Propose re.escape() + a length limit or a $text index',
      ],
    },
  },
  'python-nosql-mongo-set-mass-assignment-06': {
    title: 'Python (Flask / PyMongo): Update via $set with an unfiltered dict (Mass Assignment / Operator Injection)',
    hints: [
      'Which fields can the user pass in the body of a PATCH request?',
      'Besides Mass Assignment (role: "admin", is_verified: true), check whether authorization is enforced for user_id.',
      'updates can include nested paths like "billing.balance": 999999.',
    ],
    explanation: {
      rootCause:
        'Unfiltered JSON from request.get_json() is passed wholesale into {"$set": updates}. There is no allowlist of permitted profile fields (and no owner check for user_id — BOLA/IDOR).',
      exploitation:
        'The attacker sends {"role": "admin", "balance": 1000000} and escalates their privileges (Mass Assignment). If dot-notation keys are also passed, nested subdocuments can be overwritten precisely.',
      fixNotes:
        'Filter updated fields by a strict allowlist, validate value types and check the current user rights to modify user_id.',
      interviewChecklist: [
        'Recognize Mass Assignment via {"$set": updates}',
        'Mention dot-notation overwriting of nested fields and the lack of an owner check (IDOR)',
        'Apply a field allowlist and type checks',
      ],
    },
  },
  'python-redis-eval-lua-injection-07': {
    title: 'Python (Redis): Concatenating user input into a Lua script for EVAL',
    hints: [
      'How should dynamic keys and arguments be passed to Redis EVAL correctly?',
      'For this Redis has the KEYS and ARGV arrays, not f-string interpolation into the Lua script body!',
      'If client_id contains a single quote, the attacker exits the Lua string literal and runs any redis.call(...).',
    ],
    explanation: {
      rootCause:
        'client_id and limit are substituted into the Lua script text via f-string instead of being passed through the KEYS and ARGV parameters in r.eval().',
      exploitation:
        'By passing client_id = "\'); redis.call(\'FLUSHALL\'); --", the attacker injects arbitrary Lua and Redis commands (reading any keys, deleting data, bypassing rate limits). In addition, generating a unique script per client_id clutters the Redis Lua cache.',
      fixNotes:
        'Always use a static Lua script (via register_script / EVALSHA) and pass keys via KEYS[] and values via ARGV[].',
      interviewChecklist: [
        'Identify the Lua/Redis injection via f-string in r.eval()',
        'Show the fix via KEYS[1], ARGV[1] and register_script',
        'Note the script cache overflow problem in Redis with dynamic scripts',
      ],
    },
  },
  'python-redis-resp-crlf-injection-08': {
    title: 'Python (Redis / Socket): CRLF injection when forming a raw RESP protocol command',
    hints: [
      'How does the Redis protocol (inline/RESP) separate commands in a TCP stream?',
      'Commands are separated by \\r\\n (CRLF) characters, and arguments in inline format by spaces.',
      'If user_id or session_token contain \\r\\n, the attacker can append any next Redis command (SET, ACL SETUSER, CONFIG SET).',
    ],
    explanation: {
      rootCause:
        'The Redis command is assembled manually in text inline format with a \\r\\n separator and sent to a raw TCP socket without escaping spaces and line breaks (CRLF).',
      exploitation:
        'If session_token or user_id contains `abc\\r\\nSET role:attacker admin\\r\\n` (or `CONFIG SET ...`), the Redis server will execute the injected command right after SETEX.',
      fixNotes:
        'Never build Redis commands manually via string concatenation into a socket — use the official client (redis-py), which serializes arguments as binary-safe RESP Bulk Strings.',
      interviewChecklist: [
        'Understand the CRLF injection mechanism in the Redis text protocol (inline commands)',
        'Mention the risk of space-separated arguments',
        'Replace the raw socket with redis-py with binary-safe RESP serialization',
      ],
    },
  },
  'python-redis-execute-command-09': {
    title: 'Python (FastAPI / Redis): Executing an arbitrary command via execute_command',
    hints: [
      'Which commands can be passed to the op parameter of r.execute_command(op, ...)?',
      'There is no command allowlist: FLUSHALL, KEYS, CONFIG, EVAL, ACL and others are allowed.',
      'Also key is not restricted by prefix, which allows overwriting sessions and tokens of other services.',
    ],
    explanation: {
      rootCause:
        'The op parameter from the HTTP request is passed directly into r.execute_command() without an allowlist of permitted commands, and key is not isolated by namespace.',
      exploitation:
        'A call POST /internal/cache/op?op=CONFIG&key=GET&value=* will expose the Redis configuration and passwords, and op=FLUSHDB / op=SET will let you destroy data or swap sessions/permissions.',
      fixNotes:
        'Forbid arbitrary execute_command: use typed methods (get/set/delete) and an operation allowlist with a strict key prefix (namespace).',
      interviewChecklist: [
        'Point out the lack of an allowlist for the op command in execute_command',
        'Give examples of dangerous Redis commands (CONFIG, EVAL, FLUSHALL, ACL)',
        'Add a key prefix check (namespace isolation)',
      ],
    },
  },
  'python-redis-keys-wildcard-dos-10': {
    title: 'Python (Redis): Key namespace swapping and blocking DoS via KEYS',
    hints: [
      'What happens if you pass * or ? characters (or a colon) in tenant or user_slug?',
      'Calling r.keys(pattern) on a large Redis blocks the entire single-threaded event loop!',
      'Besides DoS, passing * allows deleting the cache of all users or other tenants.',
    ],
    explanation: {
      rootCause:
        'Unvalidated tenant and user_slug are substituted into the KEYS command glob pattern, which is also a blocking O(N) operation in single-threaded Redis.',
      exploitation:
        'By passing user_slug = "*", the attacker deletes the whole tenant cache (mass performance degradation), and with complex glob patterns and frequent r.keys() calls fully hangs Redis (DoS).',
      fixNotes:
        'Validate identifiers with a strict regex without *, ?, [, ] and :; replace blocking KEYS/DEL with scan_iter/UNLINK or an index Set.',
      interviewChecklist: [
        'Note the wildcard injection (*, ?) into the key pattern',
        'Explain why KEYS * is dangerous for production Redis (blocking O(N) DoS)',
        'Propose identifier validation + scan_iter / unlink',
      ],
    },
  },
  'js-redis-ioredis-spread-args-11': {
    title: 'Node.js (ioredis): Passing an unvalidated ...tags array and itemId',
    hints: [
      'What happens if tags in req.body is not an array of strings (for example, a string or a million elements, or missing)?',
      'What if itemId contains a colon or ../, for example "1:tags" or another key?',
      'Unvalidated ...tags (spread) can cause a crash (TypeError: not iterable), DoS with a huge array or data corruption with nested objects.',
    ],
    explanation: {
      rootCause:
        'The itemId and tags fields from req.body are not validated: tags is passed via spread (...tags) without checking it is a bounded array of strings, and itemId is substituted into the key name without a format check.',
      exploitation:
        'If tags is a string, ...tags splits it into individual characters; if null/number the server crashes with TypeError; if an array of 100,000 elements it blocks Redis. Swapping itemId (for example, "admin:roles") allows modifying other or service Set keys.',
      fixNotes:
        'Validate the itemId format (no colons or special characters) and validate tags as a non-empty array of strings of bounded length.',
      interviewChecklist: [
        'Note the lack of type/length checks for ...tags (DoS / TypeError / string-spread)',
        'Point out key-namespace injection via itemId with colons',
        'Apply strict validation of itemId and tags',
      ],
    },
  },
  'python-redis-sort-by-get-injection-12': {
    title: 'Python (Redis): Substituting user templates into SORT (by / get)',
    hints: [
      'What does the Redis SORT command allow with the BY and GET parameters?',
      'If the user controls sort_field / extra_field, they can pass spaces or arbitrary field names.',
      'Inside Hash product:* there may be internal fields (cost_price, supplier_secret), and an unbounded SORT without LIMIT/whitelist loads the Redis CPU.',
    ],
    explanation: {
      rootCause:
        'The sort_field and extra_field parameters are substituted into the BY and GET templates of the SORT command without an allowlist of permitted fields and without limiting the number of returned elements (start, num).',
      exploitation:
        'The attacker requests extra_field = "internal_margin" or "supplier_api_key", extracting private fields from Redis Hash product:*, and also triggers a heavy sort without LIMIT (DoS).',
      fixNotes:
        'Restrict the fields for BY and GET to a strict allowlist and always specify pagination (start, num) for SORT.',
      interviewChecklist: [
        'Identify the leak of arbitrary Hash fields via the get=f"product:*->{extra_field}" parameter',
        'Point out the need for an allowlist for sort_field and extra_field',
        'Note the absence of pagination (start/num) in SORT',
      ],
    },
  },
  'python-clickhouse-select-concat-sqli-13': {
    title: 'Python (clickhouse_connect): Concatenating string filters into SELECT',
    hints: [
      'How does clickhouse_connect support query parameterization?',
      'Instead of an f-string you need to use {name:Type} placeholders (or %(name)s) and a parameters dict.',
      'Concatenating org_id, severity, source_ip opens a classic SQL injection with UNION ALL / reading system.tables.',
    ],
    explanation: {
      rootCause:
        'The org_id, severity and source_ip parameters are glued directly into the SQL string via f-string instead of a parameterized clickhouse_connect query.',
      exploitation:
        'Through a single quote in any of the parameters the attacker injects UNION ALL SELECT ... FROM system.users (or the url() table function for SSRF) and bypasses org_id isolation.',
      fixNotes:
        'Use the built-in clickhouse_connect parameterization with explicit types ({org_id:String}) and pass parameters={...}.',
      interviewChecklist: [
        'Recognize SQLi in an analytical ClickHouse query',
        'Show the ClickHouse server parameter syntax ({param:Type})',
        'Note the risk of reading system tables and bypassing org_id isolation',
      ],
    },
  },
  'python-clickhouse-group-order-by-sqli-14': {
    title: 'Python (clickhouse_driver): Substituting a column and sort direction into GROUP BY / ORDER BY',
    hints: [
      'Why can column names and sort direction not be protected by ordinary value parameterization?',
      'ClickHouse parameters work only for data literals, not for SQL identifiers and ASC/DESC keywords.',
      'For group_column and sort_order a strict allowlist (mapping/dict) is required.',
    ],
    explanation: {
      rootCause:
        'The group_column identifier and sort direction sort_order are inserted into SQL directly via f-string without validation against an allowlist.',
      exploitation:
        'The attacker passes an arbitrary SQL expression in sort_order or group_column (for example, a sleep(3) call or a subquery in SELECT/ORDER BY), obtaining SQL injection.',
      fixNotes:
        'For column names (SELECT/GROUP BY) and sort direction (ASC/DESC) always use a strict dict mapping (allowlist), substituting only values from it into the query.',
      interviewChecklist: [
        'Understand that SQL placeholders do not protect identifiers and ASC/DESC',
        'Apply a strict allowlist/mapping for group_column and sort_order',
      ],
    },
  },
  'python-clickhouse-url-table-function-ssrf-15': {
    title: 'Python (ClickHouse): Injection and SSRF in the url() table function',
    hints: [
      'What does the url() table function do on the ClickHouse server?',
      'ClickHouse itself performs an HTTP request from the DB host to the specified feed_url (SSRF from inside the DB segment!).',
      'In addition, feed_url and data_format are inserted via f-string without parameterization (SQLi).',
    ],
    explanation: {
      rootCause:
        'The feed_url and data_format parameters are interpolated into SQL (SQLi), and the url() table function itself makes the ClickHouse server issue outbound HTTP requests to an arbitrary address without checking for internal networks (SSRF).',
      exploitation:
        'The attacker specifies feed_url = "http://169.254.169.254/latest/meta-data/" or an internal service (or breaks out of the quotes via SQLi) and reads responses from internal HTTP services on behalf of the ClickHouse node.',
      fixNotes:
        'ClickHouse table functions (url, s3, remote, mysql, postgresql) are a built-in SSRF vector. Restrict them at the ClickHouse configuration level (remote_url_allow_hosts) and validate URLs at the application level.',
      interviewChecklist: [
        'Identify both SQLi in the f-string and SSRF via the url() table function',
        'Know about the remote_url_allow_hosts setting in ClickHouse and the need for a domain allowlist',
      ],
    },
  },
  'go-clickhouse-in-clause-join-16': {
    title: 'Go (clickhouse-go): Gluing IN (...) via strings.Join and fmt.Sprintf',
    hints: [
      'Check how tenant and the userIDs slice are substituted into the query.',
      'ClickHouse and clickhouse-go natively support passing a slice to the IN (?) operator!',
      'fmt.Sprintf with strings.Join(userIDs, ",") opens SQL injection both via tenant and via any element of userIDs.',
    ],
    explanation: {
      rootCause:
        'Both the tenant string parameter and the userIDs slice are substituted into the query via fmt.Sprintf and strings.Join instead of clickhouse-go positional parameters.',
      exploitation:
        'By passing an element like "1) OR 1=1 --" in userIDs (or a quote in tenant), the attacker completely changes the WHERE logic and gets actions of users from other tenants.',
      fixNotes:
        'In clickhouse-go/v2 use ?-placeholders: the driver natively supports passing Go slices ([]string) for the IN (?) condition.',
      interviewChecklist: [
        'Find SQLi in tenant and strings.Join(userIDs, ",")',
        'Know that clickhouse-go supports passing []string as a parameter in IN (?)',
      ],
    },
  },
  'python-clickhouse-settings-injection-17': {
    title: 'Python (ClickHouse): Injecting user settings into the SETTINGS section',
    hints: [
      'Although account_id is parameterized, look at the last line of the SQL query.',
      'What can the user pass in custom_setting in the SETTINGS section?',
      'Via SETTINGS you can not only break the syntax and inject UNION/INTO OUTFILE, but also disable limits (max_execution_time=0, max_memory_usage=0) for DoS.',
    ],
    explanation: {
      rootCause:
        'The custom_setting string is substituted into the SETTINGS section directly via f-string without an allowlist of permitted settings and values.',
      exploitation:
        'The attacker can pass custom_setting = "max_threads=1024, max_memory_usage=1000000000000" (cluster DoS) or break out of the SETTINGS section into UNION ALL SELECT ... (SQLi).',
      fixNotes:
        'Allow only explicitly listed ClickHouse settings with strict numeric bounds (or pass settings via the client settings={} argument with a prior allowlist).',
      interviewChecklist: [
        'Understand that the SETTINGS section in ClickHouse is a point for both SQLi and DoS',
        'Restrict allowed settings with an allowlist and numeric ranges',
      ],
    },
  },
  'python-clickhouse-where-filter-expr-18': {
    title: 'Python (ClickHouse): Inserting a user logical expression filter_expr into WHERE',
    hints: [
      'Although service_name is passed via parameters, what is next to it in parentheses?',
      'The filter_expr parameter is an arbitrary user string inserted into WHERE.',
      'The attacker can close the parenthesis ) and write OR 1=1, UNION ALL or call url()/file().',
    ],
    explanation: {
      rootCause:
        'The filter builder inserts the raw SQL fragment filter_expr inside WHERE via f-string, despite the parameterization of service_name.',
      exploitation:
        'Passing filter_expr = "1=1) OR service != \'\' --" bypasses the service = %(service)s restriction and gives access to logs of all services, and also allows injecting UNION ALL or table functions.',
      fixNotes:
        'Never accept ready-made SQL expressions from the client for search filters. Implement a structured query builder (AST/JSON with a column and operator allowlist) and parameterize all values.',
      interviewChecklist: [
        'Point out that parameterizing one field does not save from SQLi in the adjacent {filter_expr}',
        'Show the bypass of the service = %(service)s condition via closing the parenthesis ) OR ...',
        'Propose a structured DSL/JSON filter with a column and operator allowlist',
      ],
    },
  },
  'python-safe-clickhouse-20': {
    title: 'Python (clickhouse_connect): Account view analytics',
    hints: [
      'Check both substituted values: col and account_id.',
      'col comes from the strict ALLOWED_GROUP_BY mapping, and account_id is a typed parameter {account_id:String}.',
    ],
    explanation: {
      rootCause:
        'This code is SAFE against SQL Injection in ClickHouse.',
      exploitation:
        'Injection is impossible: the grouping column is restricted by the ALLOWED_GROUP_BY dict, and the account_id value is passed via clickhouse_connect server-side parameterization.',
      fixNotes:
        'Distinguish raw substitution of {group_column} from a mapping by the ALLOWED_GROUP_BY dict.',
      interviewChecklist: [
        'Confirm the ALLOWED_GROUP_BY allowlist for the column',
        'Check the server-side placeholder {account_id:String}',
      ],
    },
  },
}
export default map
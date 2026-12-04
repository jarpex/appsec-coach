import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'go-sqli-gorm-order-01': {
    title: 'Go (GORM): Injecting a column name and direction into Order()',
    hints: [
      'The placeholders ? are used in Where, but look at the other methods in the GORM chain.',
      'The Order() method accepts a sort string \u2014 does GORM escape it?',
      'Order(sortBy + " " + sortDir) passes user parameters into SQL without validation.',
    ],
    explanation: {
      rootCause:
        'The Order() method in GORM accepts a raw SQL expression without escaping and parameterization, and the sortBy and sortDir parameters are concatenated into it directly.',
      exploitation:
        'Passing a subquery into sort or dir (for example, CASE WHEN (SELECT ...) THEN price ELSE id END) allows a boolean/time-based blind SQLi in the ORDER BY block.',
      fixNotes:
        'Validate the column name and sort direction against a strict whitelist (map) of allowed values.',
      interviewChecklist: [
        'Explain why prepared statements do not work for column names and ORDER BY',
        'Point out the raw expression in GORM Order()',
        'Propose a whitelist dictionary for the column and direction (asc/desc)',
      ],
    },
  },
  'go-sqli-gorm-select-02': {
    title: 'Go (GORM): Passing a list of requested columns into Select()',
    hints: [
      'Where does the string parameter fields get into this query?',
      'GORM Select(fields) does not split or escape the string as column names.',
      'Passing fields into Select() allows injecting subqueries and system functions into the SELECT list.',
    ],
    explanation: {
      rootCause:
        'The Select() method in GORM interprets the string argument as a SQL expression fragment, not as an escaped list of column identifiers.',
      exploitation:
        'Passing fields = "username, (SELECT password_hash FROM users WHERE id=1) AS city" or calling DBMS system functions extracts arbitrary data into the resulting map.',
      fixNotes:
        'Split the requested fields and filter each one against a whitelist of the model\u2019s allowed columns.',
      interviewChecklist: [
        'Show that GORM Select(string) accepts arbitrary SQL',
        'Describe extracting other users\u2019 data/fields via a subquery in SELECT',
        'Apply whitelist filtering for each field',
      ],
    },
  },
  'go-sqli-database-sql-in-03': {
    title: 'Go (database/sql): Building an IN clause via fmt.Sprintf',
    hints: [
      'Why did the developer use strings.Join and fmt.Sprintf for the IN clause?',
      'The standard database/sql does not expand slices into IN ($1) automatically.',
      'Any element of the codes slice with a single quote escapes the literal in IN (...).',
    ],
    explanation: {
      rootCause:
        'Concatenating the elements of the codes slice via strings.Join and fmt.Sprintf instead of generating placeholders ($1, $2, ...) allows escaping the string literal inside IN (...).',
      exploitation:
        'Passing an element "\') OR 1=1--" or a UNION injection in the codes array changes the query logic.',
      fixNotes:
        'Generate a separate placeholder for each element of the slice (or use ANY($1) with pq.Array / pgx in PostgreSQL).',
      interviewChecklist: [
        'Show escaping the string literal in IN (\'%s\')',
        'Propose WHERE promo_code = ANY($1) for Postgres or dynamic placeholders $1, $2, ...',
      ],
    },
  },
  'go-sqli-gorm-jsonb-04': {
    title: 'Go (GORM + PostgreSQL): Interpolating a JSONB field key in a filter condition',
    hints: [
      'The attrVal value is passed via the ? placeholder, but how is the condition itself formed?',
      'The JSONB object key name attrKey is substituted into the SQL string via fmt.Sprintf.',
      'Closing the single quote in attrKey modifies the WHERE condition.',
    ],
    explanation: {
      rootCause:
        'Although attrVal is passed via the ? placeholder, the JSONB key (attrKey) is interpolated into the SQL string via fmt.Sprintf("attributes->>\'%s\' = ?", attrKey).',
      exploitation:
        'Passing attrKey = "color\' = \'red\' OR 1=1 -- " allows changing the logic of the WHERE condition.',
      fixNotes:
        'Use the function jsonb_extract_path_text(attributes, ?) with parameterization of the key (or the @> operator with json.Marshal) and check attrKey against a whitelist/regex.',
      interviewChecklist: [
        'Notice fmt.Sprintf in the first argument of Where(condition, attrVal)',
        'Show injection via a single quote in attrKey',
        'Propose jsonb_extract_path_text(attributes, ?) or a key whitelist',
      ],
    },
  },
  'php-sqli-laravel-orderby-05': {
    title: 'PHP (Laravel Eloquent): Passing a user parameter into orderBy()',
    hints: [
      'The sort direction $direction is strictly checked. But what about the first argument of orderBy()?',
      'In Laravel Eloquent the orderBy() method supports JSON path syntax via ->.',
      'An unvalidated $sortBy opens the possibility of SQLi via JSON selectors.',
    ],
    explanation: {
      rootCause:
        'The $direction check creates an illusion of protection, but the first argument of orderBy($sortBy, $direction) in Laravel supports JSON path syntax (->) and does not escape arbitrary expressions.',
      exploitation:
        'Passing a construct with -> in sort (for example, meta->\'$."a")\'...) allows injecting arbitrary SQL code into the ORDER BY section.',
      fixNotes:
        'The column name for sorting must be strictly matched against a whitelist of the model\u2019s allowed fields.',
      interviewChecklist: [
        'Note that $direction validation does not protect the first argument of orderBy',
        'Point out the Laravel orderBy() peculiarity with the JSON operator ->',
        'Add a whitelist of allowed sort fields',
      ],
    },
  },
  'php-sqli-laravel-whereraw-06': {
    title: 'PHP (Laravel Query Builder): Interpolating a variable inside whereRaw()',
    hints: [
      'The binding of user_id via where() is safe. But what about min_amount?',
      'The $minAmount variable is interpolated directly into the string inside whereRaw().',
      'Without parameterization or casting to int, the user_id filter can be bypassed and SQLi performed.',
    ],
    explanation: {
      rootCause:
        'Interpolating the user parameter {$minAmount} directly into the SQL string inside whereRaw() passes input directly to the SQL parser.',
      exploitation:
        'Passing min_amount = "0 OR 1=1 -- " or a UNION payload bypasses the where("user_id", $userId) filter and reveals other users\u2019 transactions.',
      fixNotes:
        'Use the regular ->where("amount_cents", ">=", (int) $minAmount) or a positional ? placeholder with a bindings array in whereRaw.',
      interviewChecklist: [
        'Find the interpolation of {$minAmount} inside whereRaw',
        'Replace it with a parameterized whereRaw(\'... >= ?\', [...]) or a regular where()',
      ],
    },
  },
  'php-sqli-pdo-update-keys-07': {
    title: 'PHP (PDO): Injecting JSON body keys into column names during UPDATE',
    hints: [
      'Field values are protected by named placeholders :val_0, :val_1... But what is substituted to the left of =?',
      'The JSON object keys ($column) are substituted into the SQL query text as column names without checking.',
      'There are two problems here at once: SQLi via the key name and Mass Assignment to any table columns.',
    ],
    explanation: {
      rootCause:
        'PDO placeholders protect only the values ($value), while the user JSON keys ($column) are substituted into the SET section without escaping and a whitelist.',
      exploitation:
        'Passing a JSON key like "notify_email = \'x\', is_verified = 1 WHERE seller_id = 1 -- " allows modifying arbitrary fields or performing a SQL injection.',
      fixNotes:
        'Restrict allowed keys to a strict whitelist (in_array(..., true)) \u2014 this eliminates both SQLi and Mass Assignment at once.',
      interviewChecklist: [
        'Show that placeholders protect values, but not the JSON keys ($column)',
        'Note the accompanying Mass Assignment risk',
        'Filter keys by a strict whitelist',
      ],
    },
  },
  'php-sqli-pdo-orderby-08': {
    title: 'PHP (PDO): Dynamic sorting with only the ASC/DESC direction checked',
    hints: [
      'The $safeDir variable is cast to ASC/DESC, and :account_id is parameterized.',
      'Pay attention to $orderColumn in the ORDER BY clause.',
      'PDO does not parameterize column identifiers \u2014 $orderColumn gets into SQL as is.',
    ],
    explanation: {
      rootCause:
        'The sort direction is cast to the constants ASC/DESC, but the column name $orderColumn is substituted into the SQL string without checking.',
      exploitation:
        'Passing an arbitrary SQL expression into $orderColumn (for example, (SELECT CASE WHEN ... THEN id ELSE total_amount END)) yields blind SQLi.',
      fixNotes:
        'Choose the column name from an associative mapping array with predefined SQL identifiers.',
      interviewChecklist: [
        'Find the unescaped $orderColumn in ORDER BY',
        'Replace it with a whitelist mapping with a fallback value',
      ],
    },
  },
  'java-sqli-jpa-unsafesort-09': {
    title: 'Java (Spring Data JPA): Using JpaSort.unsafe() for dynamic sorting',
    hints: [
      'The regular Sort.by() in Spring Data JPA validates property names. What is different about JpaSort.unsafe()?',
      'JpaSort.unsafe deliberately disables character checking to support expressions/functions.',
      'Passing a user-supplied sortBy into JpaSort.unsafe opens a JPQL/SQL injection in ORDER BY.',
    ],
    explanation: {
      rootCause:
        'The JpaSort.unsafe(direction, sortBy) method disables the built-in character check in Spring Data JPA property names and passes sortBy directly into the JPQL ORDER BY.',
      exploitation:
        'Passing DBMS expressions/functions into sortBy opens a JPQL/SQL injection in the sort section.',
      fixNotes:
        'Replace JpaSort.unsafe with a regular Sort.by after checking the field name against a whitelist of allowed entity properties.',
      interviewChecklist: [
        'Understand the difference between Sort.by (checks property names) and JpaSort.unsafe',
        'Point out JPQL/SQLi via the sortBy parameter',
        'Use Sort.by + a whitelist of allowed fields',
      ],
    },
  },
  'java-sqli-hibernate-jpql-10': {
    title: 'Java (Hibernate / EntityManager): Concatenating a filter in a JPQL query',
    hints: [
      'tenantId is passed via setParameter. But how is eventType passed?',
      'Concatenating eventType into the JPQL string allows escaping the string literal.',
      'Via HQL/JPQL injection the tenantId filter can be bypassed or DB functions called.',
    ],
    explanation: {
      rootCause:
        'Mixing a named parameter (:tenantId) and string concatenation of eventType in the same JPQL query.',
      exploitation:
        'Passing eventType = "LOGIN\' OR 1=1 --" (or HQL subqueries) bypasses tenantId isolation and allows accessing other entities in the model.',
      fixNotes:
        'All user-supplied values in JPQL/HQL must be passed exclusively via setParameter.',
      interviewChecklist: [
        'Find the concatenation of eventType in the JPQL string',
        'Point out the bypass of the tenantId filter and access to other entities',
        'Pass eventType via .setParameter("eventType", eventType)',
      ],
    },
  },
  'java-sqli-jdbc-table-11': {
    title: 'Java (JDBC): Injecting a table partition name into a SQL query',
    hints: [
      'PreparedStatement protects serviceId. But how is the table name formed?',
      'The concatenation "metrics_" + region happens before the conn.prepareStatement(sql) call.',
      'An unvalidated region parameter allows changing the structure of the entire SQL query.',
    ],
    explanation: {
      rootCause:
        'Dynamic assembly of the table name from the region parameter ("metrics_" + region) is performed before compiling the query via PreparedStatement.',
      exploitation:
        'Passing an arbitrary SQL fragment into region (for example, "eu WHERE 1=1 UNION SELECT ...") allows executing arbitrary queries against the DB.',
      fixNotes:
        'Partition or table selection must be performed via a dictionary mapping allowed regions to constant table names.',
      interviewChecklist: [
        'Show that PreparedStatement does not protect the table name concatenation before prepareStatement()',
        'Propose a Map of allowed regions -> constant table names',
      ],
    },
  },
  'ts-sqli-typeorm-orderby-12': {
    title: 'TypeScript (TypeORM): Passing a user field into QueryBuilder.orderBy()',
    hints: [
      'The category and order parameters are handled safely. But what about sortBy?',
      'In TypeORM QueryBuilder the first argument of orderBy(sortBy, order) is not escaped from arbitrary expressions.',
      'Before calling orderBy the field name must be checked against a whitelist of the entity\u2019s columns.',
    ],
    explanation: {
      rootCause:
        'In TypeORM the where() method parameterizes values, but the first argument of orderBy(sortBy, order) is inserted into the resulting SQL without escaping.',
      exploitation:
        'Passing an arbitrary SQL expression in the sort query parameter allows a blind SQL injection in the ORDER BY block.',
      fixNotes:
        'Map sortBy against a whitelist of allowed entity columns before passing it to orderBy().',
      interviewChecklist: [
        'Notice the absence of sortBy validation before calling TypeORM orderBy()',
        'Propose a dictionary (Record) of allowed sort fields',
      ],
    },
  },
  'python-sqli-psycopg-fstring-05': {
    title: 'Python (psycopg / PostgreSQL): Searching transactions with an f-string and LIKE',
    hints: [
      'How is comment_query passed into the SQL query?',
      'The f-string interpolates comment_query directly into the ILIKE string literal.',
      'A single quote in comment_query allows executing UNION SELECT or substituting merchant_id.',
    ],
    explanation: {
      rootCause:
        'The comment_query (and merchant_id) parameter is substituted into SQL via an f-string instead of psycopg\u2019s parameterized placeholders (%s).',
      exploitation:
        'Passing comment_query = "\' OR 1=1 --", the attacker bypasses the merchant_id filter or extracts DB tables via UNION SELECT.',
      fixNotes:
        'Pass the whole LIKE pattern as a %s parameter in the second argument of cur.execute(sql, params) \u2014 if necessary also escape LIKE special characters (% and _).',
      interviewChecklist: [
        'Find SQLi via an f-string in ILIKE',
        'Show the correct LIKE parameterization via %s with an argument tuple',
      ],
    },
  },
  'python-sqli-django-raw-orderby-06': {
    title: 'Python (Django ORM): Sorting and filtering via extra() / RawSQL',
    hints: [
      'Does the Django ORM parameterize strings inside RawSQL(f"...", [])?',
      'Both RawSQL calls substitute user-supplied min_rating and sort_col directly into SQL!',
      'For filtering use the regular ORM .filter(rating__gte=...), and for order_by \u2014 a field whitelist.',
    ],
    explanation: {
      rootCause:
        'User parameters min_rating and sort_col are passed into RawSQL(...) with an f-string and an empty parameter list [] without validation.',
      exploitation:
        'Via the ?sort= or ?min_rating= parameter an attacker injects arbitrary SQL subqueries (blind/time-based SQLi via pg_sleep or data extraction).',
      fixNotes:
        'Avoid RawSQL/extra() in Django for user filters and check sort field names against a strict whitelist.',
      interviewChecklist: [
        'Recognize SQLi inside Django RawSQL()',
        'Propose a type-safe ORM .filter(rating__gte=...) and a whitelist for order_by',
      ],
    },
  },
  'go-safe-sqli-postgres-04': {
    title: "Go (database/sql): Fetching a tenant's orders with sorting",
    hints: [
      'Look at the concatenation of orderClause into the query string \u2014 where does orderClause come from?',
      'orderClause is taken from the static dictionary allowedOrderCols, not from sortKey directly.',
      'User values tenantID and status are passed as parameters $1 and $2.',
    ],
    explanation: {
      rootCause: 'This code is SAFE from SQL Injection.',
      exploitation:
        'Despite the concatenation of orderClause into ORDER BY, only constant strings from the allowedOrderCols map go there, while data is passed via parameterized placeholders $1 and $2.',
      fixNotes:
        'A classic example of a SAST false positive: concatenating a constant value from a map whitelist is not SQL injection.',
      interviewChecklist: [
        'Trace the origin of orderClause (static map allowedOrderCols)',
        'Confirm parameterization of $1, $2 in QueryContext',
      ],
    },
  },
  'go-safe-sqli-gorm-05': {
    title: 'Go (GORM): Searching listings with status filtering and sorting',
    hints: [
      'Check the arguments of the Where(...) and Order(...) methods in GORM.',
      'Where uses the parameterized query "status = ?", and Order is passed clause.OrderByColumn from the sortColumns dictionary.',
      'User input does not get into Order() as a raw string.',
    ],
    explanation: {
      rootCause: 'This code is SAFE from SQL Injection in GORM.',
      exploitation:
        'The dangerous pattern in GORM is passing a client string directly into db.Order(userSort) or db.Where(map/struct incorrectly). Here a whitelist sortColumns with a typed clause.OrderByColumn is used.',
      fixNotes:
        'Be able to distinguish safe GORM Where("col = ?", val) + clause.OrderByColumn from vulnerable Order(c.Query("sort")).',
      interviewChecklist: [
        'Confirm that status is passed as a parameter (?)',
        'Check that a typed clause.OrderByColumn from a whitelist goes into Order()',
      ],
    },
  },
  'python-safe-sqli-sqlite-19': {
    title: 'Python (sqlite3): Searching audit events by organization and date',
    hints: [
      'Check how {direction} is substituted and how org_id, severity are passed.',
      'direction is taken exclusively from the ALLOWED_SORTS dictionary.',
      'The org_id and severity values are passed as ? parameters with a tuple in cursor.execute.',
    ],
    explanation: {
      rootCause: 'This code is SAFE from SQL Injection.',
      exploitation:
        'The only string interpolation, {direction}, is limited to the constants "ASC" / "DESC" from a whitelist, and all user filters are passed via ? placeholders.',
      fixNotes:
        'The presence of an f-string in SQL does not yet mean SQLi \u2014 you need to check the source of the substituted variable (here it is the static dict ALLOWED_SORTS).',
      interviewChecklist: [
        'Trace the origin of direction (ALLOWED_SORTS)',
        'Confirm parameterization of org_id and severity via ?',
      ],
    },
  },
}
export default map
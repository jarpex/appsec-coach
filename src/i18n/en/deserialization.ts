import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'php-deser-cookie-unserialize-01': {
    title: 'PHP: Deserializing cart state from a cookie via unserialize()',
    hints: [
      'Does the is_array($cart) check after unserialize($decoded) actually protect you?',
      'Magic methods (__destruct, __wakeup) fire inside unserialize() before the value is even returned.',
      'Use json_decode($decoded, true) plus an HMAC signature for client-side cookies.',
    ],
    explanation: {
      rootCause:
        'Passing data from $_COOKIE into unserialize() without restrictions allows instantiating arbitrary classes and triggering POP chains (__destruct, __wakeup) before the is_array($cart) check ever runs.',
      exploitation:
        'An attacker assembles a POP chain from application or Composer dependency classes, base64-encodes it, and passes it in the cart_state cookie to achieve RCE or file deletion.',
      fixNotes:
        'Use json_decode() instead of unserialize() and sign client-side state with HMAC.',
      interviewChecklist: [
        'Explain that the is_array() check after unserialize() does not help (__destruct/__wakeup fire earlier)',
        'Mention POP chains (Property-Oriented Programming)',
        'Replace with json_decode() + HMAC signature',
      ],
    },
  },
  'php-deser-laravel-preset-02': {
    title: 'PHP (Laravel): Restoring saved search filters from a request',
    hints: [
      'In Laravel / Symfony, vendor/ already ships dozens of ready-made gadget classes.',
      'Calling unserialize($binary) on data from $request->input("preset") leads to RCE.',
      'Replace unserialize with json_decode($binary, true) + validation via Laravel Validator.',
    ],
    explanation: {
      rootCause:
        'Calling native unserialize() on user input in frameworks with many dependencies (Laravel/Symfony) opens a direct path to ready-made POP chains.',
      exploitation:
        'Generating a payload (e.g. via phpggc for Laravel) and passing it in the base64 preset parameter leads to RCE.',
      fixNotes:
        'Use json_decode($binary, true) followed by field validation through Laravel Validator.',
      interviewChecklist: [
        'Note the presence of ready-made gadget chains in Laravel/Symfony dependencies',
        'Replace unserialize() with json_decode() + Validator',
      ],
    },
  },
  'php-deser-phar-wrapper-03': {
    title: 'PHP: Deserialization via the phar:// wrapper when checking file existence',
    hints: [
      'There is no unserialize() call here. Why does this function fall under Insecure Deserialization?',
      'The str_contains(..., "..") check does not block PHP stream wrapper prefixes.',
      'When phar://uploads/avatar.jpg is passed, file_exists() automatically deserializes the PHAR archive metadata!',
    ],
    explanation: {
      rootCause:
        'Filtering ".." does not block the phar:// stream wrapper. PHP file functions (file_exists, is_file, filesize, getimagesize) automatically call unserialize() on archive metadata when accessing phar://.',
      exploitation:
        "An attacker uploads a PHAR archive disguised as an image (polyglot JPEG+PHAR) and passes the path phar://uploads/avatar.jpg, triggering a POP chain (automatically in older PHP < 8.0; 8.0+ requires explicit work with phar, but the wrappers are still dangerous).",
      fixNotes:
        'Block any stream schemes (phar://, php://, file://) in user-supplied paths and build the path strictly from the storage base directory with a realpath() check.',
      interviewChecklist: [
        'Know the PHAR deserialization vector via file_exists()/is_file()/getimagesize()',
        'Block stream wrappers (://) and build the path strictly from baseDir',
      ],
    },
  },
  'php-deser-allowed-classes-true-04': {
    title: 'PHP: Importing a profile settings file via unserialize()',
    hints: [
      'Pay attention to the second argument of unserialize().',
      'allowed_classes => true explicitly permits deserialization of any classes from the uploaded file.',
      'For unserialize() you should set allowed_classes => false, and better yet switch to json_decode() entirely.',
    ],
    explanation: {
      rootCause:
        'The "allowed_classes" => true flag explicitly permits instantiating any classes from the user-uploaded file.',
      exploitation:
        'Uploading a file with a serialized POP chain leads to arbitrary code execution when the settings are imported.',
      fixNotes:
        'Use json_decode() with strict schema validation, and when legacy unserialize() is unavoidable, pass ["allowed_classes" => false].',
      interviewChecklist: [
        'Spot ["allowed_classes" => true] in unserialize',
        'Suggest switching to json_decode() (or allowed_classes => false)',
      ],
    },
  },
  'java-deser-objectinputstream-05': {
    title: 'Java (Spring Boot): Reading the HTTP request body directly via ObjectInputStream',
    hints: [
      'Does the instanceof SearchCriteria check on the next line protect you?',
      'Gadget chains execute inside ois.readObject() before rawObject is even returned.',
      'Switch to JSON (Jackson) or configure a strict ObjectInputFilter.',
    ],
    explanation: {
      rootCause:
        'The instanceof SearchCriteria check runs only after ois.readObject(), whereas execution of gadget chains from the classpath (Spring, Apache Commons) happens inside readObject().',
      exploitation:
        'Sending a binary serialized payload (e.g. generated with ysoserial) to POST /api/v1/search/query leads to RCE.',
      fixNotes:
        'Use JSON serialization (Jackson) instead of native Java serialization, or configure a strict ObjectInputFilter with a class allowlist.',
      interviewChecklist: [
        'Explain that instanceof after readObject() does not protect against RCE',
        'Suggest switching to JSON (Jackson) or ObjectInputFilter (JEP 290)',
      ],
    },
  },
  'java-deser-header-base64-06': {
    title: 'Java (Servlet): Deserializing state from a Base64 request header',
    hints: [
      'Where do the bytes for ObjectInputStream come from?',
      'The X-Filter-State header is fully client-controlled, and the (Map<String, String>) cast happens only after readObject().',
      'Store simple key-value pairs as JSON (or in a signed JWT).',
    ],
    explanation: {
      rootCause:
        'ObjectInputStream deserializes data from the untrusted X-Filter-State HTTP header before the cast to Map<String, String>.',
      exploitation:
        'Replacing the X-Filter-State header with a base64-encoded gadget stream leads to arbitrary code execution.',
      fixNotes:
        'Pass key-value structures as JSON (Jackson) or a JWT with cryptographic signature verification.',
      interviewChecklist: [
        'Point out ObjectInputStream on an untrusted HTTP header',
        'Suggest JSON (Jackson) or a signed JWT',
      ],
    },
  },
  'java-deser-jackson-defaulttyping-07': {
    title: 'Java (Jackson): Polymorphic deserialization with LaissezFaireSubTypeValidator',
    hints: [
      'Jackson is usually safe for plain POJOs, but look at the ObjectMapper configuration in the constructor.',
      'activateDefaultTyping is enabled with LaissezFaireSubTypeValidator, and the payload field is of type Object.',
      'An attacker can pass an array ["@class", "com.sun.rowset.JdbcRowSetImpl", ...] for gadget-based RCE/JNDI.',
    ],
    explanation: {
      rootCause:
        'Globally enabling activateDefaultTyping with LaissezFaireSubTypeValidator.instance combined with an Object-typed field allows the client to instantiate any class on the classpath.',
      exploitation:
        'Passing a gadget class name in JSON (e.g. JdbcRowSetImpl with dataSourceName pointing at a malicious LDAP/RMI) triggers remote code execution or SSRF.',
      fixNotes:
        'Disable activateDefaultTyping and describe polymorphic types explicitly via @JsonTypeInfo + a closed allowlist of @JsonSubTypes.',
      interviewChecklist: [
        'Spot the dangerous combination activateDefaultTyping + LaissezFaireSubTypeValidator + Object payload',
        'Replace with @JsonTypeInfo and a closed @JsonSubTypes',
      ],
    },
  },
  'java-deser-amqp-wildcard-08': {
    title: 'Java (Spring AMQP): Configuring SimpleMessageConverter without a package allowlist',
    hints: [
      'What does SimpleMessageConverter do when a message arrives with content_type application/x-java-serialized-object?',
      'It invokes ObjectInputStream.',
      'The "*" pattern in setAllowedListPatterns disables the built-in protection against deserialization of arbitrary classes!',
    ],
    explanation: {
      rootCause:
        'SimpleMessageConverter uses ObjectInputStream for application/x-java-serialized-object, and the setAllowedListPatterns(List.of("*")) call disables the class allowlist.',
      exploitation:
        'Sending a message to a RabbitMQ queue with content_type application/x-java-serialized-object and a serialized gadget leads to RCE on the consumer.',
      fixNotes:
        'Use Jackson2JsonMessageConverter instead of SimpleMessageConverter, or strictly restrict setAllowedListPatterns to specific DTO packages/classes.',
      interviewChecklist: [
        'Understand that setAllowedListPatterns("*") disables SimpleMessageConverter protection',
        'Replace with Jackson2JsonMessageConverter or a strict package allowlist',
      ],
    },
  },
  'python-deser-flask-pickle-09': {
    title: 'Python (Flask): Deserializing a user-preferences cookie via pickle.loads()',
    hints: [
      'Is the pickle module safe for data coming from the client?',
      'The REDUCE opcode in pickle lets you call an arbitrary Python function during deserialization.',
      'Use json.loads() and sign cookies cryptographically (e.g. itsdangerous / Flask session).',
    ],
    explanation: {
      rootCause:
        'pickle.loads() on data from the client ui_prefs cookie lets the REDUCE opcode call any function (os.system, subprocess.Popen) with arbitrary arguments before isinstance(prefs, dict) even runs.',
      exploitation:
        'Crafting a malicious pickle stream with __reduce__ -> os.system(...) and passing it in the base64 ui_prefs cookie gives instant RCE.',
      fixNotes:
        'Replace pickle with json.loads() and protect client cookies with a signature (HMAC / itsdangerous).',
      interviewChecklist: [
        'Explain the danger of pickle.loads() and the REDUCE opcode',
        'Replace with json.loads() + cryptographic cookie signature',
      ],
    },
  },
  'python-deser-pyyaml-loader-10': {
    title: 'Python (PyYAML): Parsing a user-supplied configuration via yaml.load()',
    hints: [
      'Which Loader is passed to yaml.load()?',
      'yaml.Loader (and UnsafeLoader) support the !!python/object/apply tag.',
      'For untrusted YAML always use yaml.safe_load() or Loader=yaml.SafeLoader.',
    ],
    explanation: {
      rootCause:
        'The yaml.Loader supports tags that construct arbitrary Python objects (!!python/object/apply), leading to RCE when parsing the uploaded file.',
      exploitation:
        'Loading YAML with the content "!!python/object/apply:os.system [\'id\']" invokes a system command right inside yaml.load().',
      fixNotes:
        'For parsing untrusted YAML always use yaml.safe_load() or Loader=yaml.SafeLoader.',
      interviewChecklist: [
        'Point out Loader=yaml.Loader and the !!python/object/apply tags',
        'Replace with yaml.safe_load()',
      ],
    },
  },
  'python-deser-fastapi-cursor-11': {
    title: 'Python (FastAPI): Restoring a pagination cursor via pickle',
    hints: [
      'The pagination cursor arrives from the ?cursor=... query parameter.',
      'pickle.loads() is used to decode it.',
      'Replacing ?cursor= with base64(pickle_exploit) gives RCE.',
    ],
    explanation: {
      rootCause:
        'The pagination cursor state is handed to the client as a pickle dump and deserialized via pickle.loads().',
      exploitation:
        'Any user substitutes a malicious base64-encoded pickle payload into ?cursor= and executes code on the server.',
      fixNotes:
        'Encode the pagination cursor as JSON (json.loads / json.dumps) and validate the schema via Pydantic.',
      interviewChecklist: [
        'Find pickle.loads on the cursor query parameter',
        'Replace with JSON + Pydantic (and HMAC if needed)',
      ],
    },
  },
  'python-deser-jsonpickle-12': {
    title: 'Python (jsonpickle): Deserializing a JSON payload via jsonpickle.decode()',
    hints: [
      'Is the jsonpickle library safe for parsing untrusted JSON?',
      'Despite the word json in its name, jsonpickle recreates Python objects from the "py/object" and "py/reduce" keys.',
      'For parsing untrusted JSON use only the standard json.loads().',
    ],
    explanation: {
      rootCause:
        'jsonpickle.decode() recognizes the service keys "py/object" and "py/reduce" inside JSON and instantiates arbitrary classes / calls Python functions.',
      exploitation:
        'Sending {"py/reduce": [{"py/type": "os.system"}, {"py/tuple": ["id"]}]} leads to RCE.',
      fixNotes:
        'Use only the standard json.loads() module and structure validation (Pydantic / marshmallow).',
      interviewChecklist: [
        'Know that jsonpickle is not a safe JSON parser (py/object, py/reduce)',
        'Replace jsonpickle.decode() with json.loads()',
      ],
    },
  },
  'python-safe-deser-json-28': {
    title: 'Python (FastAPI): Restoring pagination from a cookie cursor',
    hints: [
      'Is pickle or yaml.load used here to decode the base64 cursor?',
      'A safe JSON parser is used via Pydantic (model_validate_json) + offset/limit bounds checking.',
    ],
    explanation: {
      rootCause: 'This code is SAFE against insecure deserialization (RCE).',
      exploitation:
        'The base64 is decoded into JSON and validated by the strict Pydantic CursorState schema; arbitrary code execution is impossible.',
      fixNotes:
        'Replacing pickle.loads with JSON + Pydantic is the correct fix for the insecure deserialization problem.',
      interviewChecklist: [
        'Confirm the use of JSON + Pydantic instead of pickle/yaml',
        'Note the offset and limit bounds validation',
      ],
    },
  },
}
export default map
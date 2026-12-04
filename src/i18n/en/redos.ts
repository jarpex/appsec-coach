import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  "ts-redos-nested-quantifiers-01": {
    title: "TypeScript (Node.js / Express): Nested quantifiers when validating listing tags",
    hints: [
      "Look at the structure of the TAGS_REGEX regular expression: ^([a-zA-Z0-9]+[-_]?)+$.",
      "The [-_]? quantifier is optional, so the inner + and the outer + create an exponential number of partitions.",
      "A string of 30 letters with \"!\" at the end will completely block Node.js's single-threaded event loop.",
    ],
    explanation: {
      rootCause: "Nested quantifiers ([a-zA-Z0-9]+[-_]?)+ with an optional separator cause exponential backtracking in V8 when there is a mismatch at the end of the string.",
      exploitation: "Sending {\"tags\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!\"} blocks the Node.js event loop for seconds/minutes with a single request (DoS).",
      fixNotes: "Make the [-_] separator mandatory between groups and limit the maximum length of the input string before calling the regex.",
      interviewChecklist: [
        "Find the nested quantifiers with an optional separator",
        "Point out the blocking of Node.js's single-threaded event loop",
        "Rewrite as /^[a-zA-Z0-9]+(?:[-_][a-zA-Z0-9]+)*$/ + a length limit",
      ],
    },
  },
  "ts-redos-user-regexp-02": {
    title: "TypeScript (Node.js): Passing a user regular expression into new RegExp()",
    hints: [
      "Where does the pattern string for new RegExp(pattern, \"i\") come from?",
      "The standard JS RegExp engine uses backtracking and has no timeout.",
      "The user can pass ?pattern=(a%2B)%2B$ or (.*a){20} and hang the Node.js process.",
    ],
    explanation: {
      rootCause: "Passing an arbitrary pattern from the client into new RegExp() allows formulating a malicious regex with catastrophic backtracking.",
      exploitation: "A short pattern from the attacker (for example, ([a-zA-Z ]+)+!) hangs the event loop when regex.test(entry.message) is called.",
      fixNotes: "Use a plain substring search (includes) or an engine with guaranteed linear execution time (the re2 library).",
      interviewChecklist: [
        "Notice new RegExp(userInput)",
        "Replace with includes() or the re2 library",
      ],
    },
  },
  "ts-redos-polynomial-trim-03": {
    title: "TypeScript (Node.js): Polynomial backtracking when trimming whitespace at text edges",
    hints: [
      "Although there are no nested quantifiers (+)+ here, look at ^\\s*(.*?)\\s*$.",
      "The dot (.) by default does not match \\n! What happens on a long string of spaces with \\n at the end?",
      "The engine backtracks in O(n^2) steps on each new start of \\s*. Use rawComment.trim().",
    ],
    explanation: {
      rootCause: "The pattern /^\\s*(.*?)\\s*$/ has quadratic O(n^2) complexity on long strings of spaces ending in \\n (since .*? does not match \\n).",
      exploitation: "Sending 50-100 KB of spaces with \\n at the end causes a noticeable CPU lockup in Node.js.",
      fixNotes: "For trimming whitespace at the edges always use the built-in String.prototype.trim() method.",
      interviewChecklist: [
        "Recognize the polynomial O(n^2) ReDoS in ^\\s*(.*?)\\s*$",
        "Replace with the built-in rawComment.trim()",
      ],
    },
  },
  "php-redos-pcre-backtrack-limit-04": {
    title: "PHP (preg_match): Overlapping alternation branches and the pcre.backtrack_limit trap",
    hints: [
      "There are two problems here at once: exponential backtracking in the pattern and checking the result of preg_match().",
      "Both alternation branches ([a-z0-9_.-]+|[a-z0-9.-]+)+ match the same characters.",
      "When pcre.backtrack_limit is exceeded, preg_match returns false (not 0!), so if ($result === 0) will return true!",
    ],
    explanation: {
      rootCause: "1) Overlapping alternation branches under the + quantifier cause ReDoS. 2) When pcre.backtrack_limit is reached, preg_match() returns false, so $result === 0 mistakenly lets invalid input through (return true).",
      exploitation: "A long string without @ loads the PHP-FPM worker and at the same time bypasses validation, because preg_match returns false.",
      fixNotes: "Simplify the pattern without overlapping alternation, limit the string length, and always check strictly $result === 1.",
      interviewChecklist: [
        "Show the ReDoS in the overlapping alternation +",
        "Point out the classic PHP bug: preg_match() === false at backtrack_limit bypasses $result === 0",
        "Check strictly === 1 and simplify the regex",
      ],
    },
  },
  "php-redos-bbcode-quote-05": {
    title: "PHP (preg_replace): Catastrophic backtracking in a user BBCode parser",
    hints: [
      "Look at the group ((?:[^\\[]+|\\[(?!\\/quote\\]))*) with the outer * quantifier.",
      "What happens on a long text with an unclosed [quote] and many [ characters?",
      "PCRE iterates the alternatives inside * and loads the PHP-FPM worker to 100% CPU.",
    ],
    explanation: {
      rootCause: "The * quantifier around a group with alternation and lookahead ((?:[^\\[]+|\\[(?!\\/quote\\]))*) causes deep backtracking on an unclosed [quote].",
      exploitation: "A long comment with [quote] and many [ without a closing [/quote] hangs the PHP-FPM worker.",
      fixNotes: "Use a specialized BBCode/Markdown parser instead of complex regexes and limit the comment length.",
      interviewChecklist: [
        "Find the group with alternation under the * quantifier",
        "Propose a finite-automaton parser and a length limit",
      ],
    },
  },
  "php-redos-user-preg-match-06": {
    title: "PHP (preg_match): Compiling a user pattern in auto-filtering rules",
    hints: [
      "Does str_replace(\"/\", \"\\/\", $userRegex) protect against ReDoS?",
      "The user can pass any pattern with nested quantifiers or backreferences.",
      "One request with a malicious pattern holds the PHP-FPM worker until timeout.",
    ],
    explanation: {
      rootCause: "Compiling the user's $userRegex in preg_match allows specifying a pattern with exponential backtracking.",
      exploitation: "A seller saves a rule (a+)+$ and sends the message aaaaaaaaaaaaaaaaaaaaaaaaaa!, blocking the PHP-FPM worker.",
      fixNotes: "Replace user regular expressions with keyword search (or validate/execute in an isolated linear engine RE2).",
      interviewChecklist: [
        "Point out the untrusted $userRegex in preg_match()",
        "Replace with substring search or the linear engine RE2",
      ],
    },
  },
  "java-redos-nested-sku-07": {
    title: "Java (java.util.regex.Pattern): Nested quantifiers when validating a list of SKUs",
    hints: [
      "java.util.regex uses a backtracking engine (no built-in timeout).",
      "Look at ^([A-Z0-9]+[-_]?)+$ in SKU_LIST_PATTERN.",
      "The string \"ABC1234567890123456789012345!\" will exhaust the Tomcat thread pool.",
    ],
    explanation: {
      rootCause: "Nested quantifiers ^([A-Z0-9]+[-_]?)+$ in java.util.regex cause exponential backtracking with no time limit.",
      exploitation: "Several parallel GET requests with ?codes=ABC1234567890123456789012345! fully occupy the web server's thread pool.",
      fixNotes: "Eliminate the nested quantifiers: ^[A-Z0-9]+(?:[-_][A-Z0-9]+)*$ (or use atomic grouping / a length limit on codes).",
      interviewChecklist: [
        "Find the nested quantifiers in Pattern.compile",
        "Rewrite without ambiguity (?:[-_][A-Z0-9]+)* and limit the input length",
      ],
    },
  },
  "java-redos-dynamic-pattern-08": {
    title: "Java (java.util.regex.Pattern): Dynamic compilation of a regular expression from the request",
    hints: [
      "The queryRegex parameter comes directly from the request and is compiled via java.util.regex.Pattern.",
      "The construct (.*a){20} will block the request-processing thread.",
      "For user regexes in Java use com.google.re2j (linear time O(n)).",
    ],
    explanation: {
      rootCause: "Passing a user queryRegex into java.util.regex.Pattern.compile() opens ReDoS (server thread DoS).",
      exploitation: "Passing a malicious regex in queryRegex blocks the Tomcat worker thread on header matching.",
      fixNotes: "Replace java.util.regex.Pattern with com.google.re2j.Pattern for user regexes in O(n), or use substring search.",
      interviewChecklist: [
        "Point out Pattern.compile(queryRegex) from the user",
        "Propose com.google.re2j or substring search",
      ],
    },
  },
  "java-redos-html-tag-09": {
    title: "Java (java.util.regex.Pattern): Double asterisk quantifier when validating HTML markup",
    hints: [
      "Look at the group (\\s+[a-zA-Z-]+=\"[^\"]*\")* before \\s*>.",
      "With many spaces and an invalid end of string, there are variants of distributing the spaces among the repetitions.",
      "For HTML parsing use a specialized parser (for example, Jsoup), not regular expressions.",
    ],
    explanation: {
      rootCause: "The combination of \\s+ inside a repeated group (...)* and a trailing \\s* produces polynomial/exponential backtracking on long strings with spaces but no >.",
      exploitation: "Passing a long string <div a=\"1\"              ! causes a sharp increase in the number of matching steps.",
      fixNotes: "Parse and validate HTML fragments with a specialized parser (Jsoup), not regular expressions.",
      interviewChecklist: [
        "Notice the ambiguity of the repetition with \\s+ and \\s*",
        "Propose a specialized HTML parser (Jsoup)",
      ],
    },
  },
  "python-redos-fastapi-url-10": {
    title: "Python (re + FastAPI): Blocking the asyncio event loop when validating a URL in async def",
    hints: [
      "Look at URL_PATTERN and the fact that the endpoint is declared as async def.",
      "In URL_PATTERN there is overlapping of the domain groups and a nested * in the path ((/...*)*).",
      "A synchronous call to URL_PATTERN.match() inside async def completely blocks the Uvicorn event loop for all clients!",
    ],
    explanation: {
      rootCause: "A complex regex with overlapping groups and a nested * in the path causes catastrophic backtracking, and the synchronous re.match() inside async def stops the entire FastAPI/Uvicorn event loop.",
      exploitation: "One request with a long invalid callback_url freezes the entire Uvicorn worker.",
      fixNotes: "Parse the URL via urllib.parse.urlparse (and limit the maximum string length) instead of complex regexes.",
      interviewChecklist: [
        "Find the ReDoS in URL_PATTERN (overlapping groups and nested *)",
        "Note the blocking of the asyncio event loop inside async def",
        "Replace with urllib.parse.urlparse + a length limit",
      ],
    },
  },
  "python-redos-user-compile-11": {
    title: "Python (re.search): Filtering text by a user regular expression",
    hints: [
      "Does the max_length=200 limit for pattern and max_length=2000 for text help?",
      "Even a short pattern ^(a+)+$ of 8 characters on a 35-letter string \"a!\" causes millions of backtracks.",
      "In Python the standard re has no timeout — use google-re2 or re.escape().",
    ],
    explanation: {
      rootCause: "Limiting the pattern length to 200 characters does not protect against ReDoS: the standard re module uses backtracking without a timeout.",
      exploitation: "Passing pattern=\"^(a+)+$\" and text=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!\" hangs the handler.",
      fixNotes: "Use bindings to the linear engine google-re2 (import re2) or escape user input via re.escape().",
      interviewChecklist: [
        "Show that max_length=200 does not protect against ReDoS",
        "Propose google-re2 or re.escape() / a plain substring search",
      ],
    },
  },
  "python-redos-resub-slug-12": {
    title: "Python (re.sub): Normalizing separators in a title with a nested quantifier",
    hints: [
      "Look at the regular expression in re.sub: ^([a-z0-9]+[-_]*)+$.",
      "The * quantifier on [-_]* allows 0 separators, so adjacent letters can be split in many ways.",
      "Make the separator mandatory between segments: ^[a-z0-9]+(?:[-_][a-z0-9]+)*$.",
    ],
    explanation: {
      rootCause: "Nested quantifiers ^([a-z0-9]+[-_]*)+$ with an optional [-_]* cause exponential backtracking in Python re when a character mismatches at the end of the string.",
      exploitation: "The string \"aaaaaaaaaaaaaaaaaaaaaaaaaaaa!\" causes the sanitize_listing_slug function to hang.",
      fixNotes: "Write the pattern with a mandatory separator between segments (^[a-z0-9]+(?:[-_][a-z0-9]+)*$) and limit the string length.",
      interviewChecklist: [
        "Find the nested quantifier with [-_]* inside (...)+",
        "Rewrite as ^[a-z0-9]+(?:[-_][a-z0-9]+)*$ + a length limit",
      ],
    },
  },
}
export default map

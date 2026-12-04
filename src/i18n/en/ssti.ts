import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'go-ssti-text-template-parse-01': {
    title: 'Go (text/template): Compiling a seller auto-reply template supplied by the user',
    hints: [
      'In Go text/template you cannot call exec.Command directly, but what can you do with the ctx object passed to Execute?',
      'The template can read any exported fields and call methods on ctx.',
      'The user can pass {{.APIToken}} (secret leakage) or {{.RotateToken}} (side effect).',
    ],
    explanation: {
      rootCause:
        'Compiling a user string via template.New().Parse(rawTemplate) allows access to exported fields (APIToken) and calls to methods (RotateToken) on the passed context object.',
      exploitation:
        'Passing template={{.APIToken}} leaks the secret token, and {{.RotateToken}} invokes a method with a side effect.',
      fixNotes:
        'Use safe substitutions without compilation (strings.NewReplacer) or pass a minimal DTO struct without secrets or methods into Execute.',
      interviewChecklist: [
        'Understand that SSTI in Go text/template gives field leakage of the context and calls to its methods',
        'Suggest strings.NewReplacer or a minimal DTO without secrets/methods',
      ],
    },
  },
  'go-ssti-html-template-sprintf-02': {
    title: 'Go (html/template): Substituting a user string before calling Parse()',
    hints: [
      'A safe html/template is used, but at what point does buyerName get into the template?',
      'buyerName is substituted via fmt.Sprintf BEFORE .Parse(raw) is called.',
      'Constructs like {{.InternalKey}} or {{.}} in buyerName will execute as template directives.',
    ],
    explanation: {
      rootCause:
        'The buyerName parameter is embedded into the template source text via fmt.Sprintf before the Parse() compile step, turning user input into template code.',
      exploitation:
        'Passing buyerName = "{{.InternalKey}}" or "{{.}}" exposes hidden fields of the OrderStatusData struct (and also opens XSS when HTML is inserted).',
      fixNotes:
        'The template must be a static constant, and all user values must be passed exclusively through the data structure into Execute.',
      interviewChecklist: [
        'Notice fmt.Sprintf before template.Parse()',
        'Make the template a static constant and pass BuyerName via Execute',
      ],
    },
  },
  'go-ssti-funcmap-getenv-03': {
    title: 'Go (text/template + FuncMap): A user template with dangerous functions in FuncMap',
    hints: [
      'Although a simple map[string]string is passed to Execute, what was passed to .Funcs(...)?',
      'The os.Getenv function has been added to template.FuncMap under the name "env".',
      'The expression {{env "DATABASE_URL"}} in userTpl will expose environment variables.',
    ],
    explanation: {
      rootCause:
        'Adding system functions like os.Getenv to template.FuncMap when compiling the untrusted userTpl template leads to leakage of environment secrets.',
      exploitation:
        'The user passes {{env "DATABASE_URL"}} or {{env "AWS_SECRET_ACCESS_KEY"}} and reads the server environment variables.',
      fixNotes:
        'For user templates, FuncMap may only contain pure formatting functions with no access to the environment, filesystem, or network.',
      interviewChecklist: [
        'Find os.Getenv in template.FuncMap when parsing userTpl',
        'Remove dangerous functions from FuncMap',
      ],
    },
  },
  'php-ssti-twig-createtemplate-04': {
    title: 'PHP (Twig): Compiling user-supplied text via createTemplate() without a sandbox',
    hints: [
      'Can you call an arbitrary PHP function in Twig through the built-in filters?',
      '$twig->createTemplate($customBody) compiles user input without SandboxExtension.',
      'Filters like {{ [\'id\']|filter(\'system\') }} or {{ [\'id\']|map(\'passthru\') }} give RCE.',
    ],
    explanation: {
      rootCause:
        'Passing a user string to $twig->createTemplate() without SandboxExtension allows calling arbitrary PHP functions through Twig built-in filters (filter, map, sort, reduce).',
      exploitation:
        'A payload {{ [\'id\']|filter(\'system\') }} or {{ [\'cat /etc/passwd\']|map(\'passthru\') }} in $customBody leads to immediate RCE.',
      fixNotes:
        'Enable Twig\\Extension\\SandboxExtension with a strict allowlist of tags, filters, and methods (or switch to safe placeholder substitution).',
      interviewChecklist: [
        'Know the Twig RCE vector via the |filter(\'system\') / |map(\'passthru\') filters',
        'Suggest SandboxExtension with an allowlist or drop createTemplate',
      ],
    },
  },
  'php-ssti-twig-interpolation-05': {
    title: 'PHP (Twig): Concatenating user input into a template before it is compiled',
    hints: [
      '$bonusPoints is passed safely via render(). What about $userNickname?',
      'The $userNickname variable is interpolated into the $source template string before createTemplate() is called.',
      'Any Twig payload in $userNickname will be compiled and executed (RCE).',
    ],
    explanation: {
      rootCause:
        'Interpolating {$userNickname} into the template source code before calling $twig->createTemplate($source) lets the user inject Twig directives.',
      exploitation:
        'The nickname {{ [\'id\']|filter(\'system\') }} is compiled by the engine and executes a system command on the server.',
      fixNotes:
        'The template must be static, and all user data must be passed through the render() context array.',
      interviewChecklist: [
        'Find the {$userNickname} interpolation before createTemplate()',
        'Pass the nickname through the render() argument array',
      ],
    },
  },
  'php-ssti-laravel-blade-render-06': {
    title: 'PHP (Laravel Blade): Dynamic rendering of user markup via Blade::render()',
    hints: [
      'What does a Blade template compile down to under the hood?',
      'Blade translates directives straight into native PHP code (without a sandbox).',
      'Calling Blade::render($templateMarkup, ...) gives RCE via @php ... @endphp or {{ system(\'id\') }}.',
    ],
    explanation: {
      rootCause:
        'Blade compiles templates directly into executable PHP code without a sandbox. Calling Blade::render() on a user string is equivalent to eval().',
      exploitation:
        'Passing markup = "@php system(\'id\'); @endphp" or "{{ system(\'id\') }}" leads to instant RCE.',
      fixNotes:
        'Never pass user input to Blade::render(). Use safe text substitutions or logic-restricted engines that do not execute code.',
      interviewChecklist: [
        'Understand that Blade::render() compiles input into native PHP (RCE via @php)',
        'Replace with safe placeholder substitution',
      ],
    },
  },
  'java-ssti-freemarker-default-07': {
    title: 'Java (Freemarker): Loading a user template via StringReader with default settings',
    hints: [
      'What does a default Freemarker Configuration allow for the built-in ?new() operator?',
      'By default ?new() can instantiate freemarker.template.utility.Execute!',
      'You need to set TemplateClassResolver.ALLOWS_NOTHING_RESOLVER and setAPIBuiltinEnabled(false).',
    ],
    explanation: {
      rootCause:
        'By default Freemarker allows the ?new() construct, which can create built-in utility classes (Execute, ObjectConstructor) and run system commands.',
      exploitation:
        'Passing <#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")} in userTemplateContent leads to RCE.',
      fixNotes:
        'Configure cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER) and cfg.setAPIBuiltinEnabled(false).',
      interviewChecklist: [
        'Know the Freemarker RCE vector via ?new() and utility.Execute',
        'Point out ALLOWS_NOTHING_RESOLVER + setAPIBuiltinEnabled(false)',
      ],
    },
  },
  'java-ssti-thymeleaf-preprocessing-08': {
    title: 'Java (Thymeleaf): Injection via expression preprocessing __${...}__',
    hints: [
      'Notice the double underscore __${...}__ inside #{...}.',
      'In Thymeleaf __${...}__ runs expression preprocessing before the main expression is parsed.',
      'Passing a SpEL expression like T(java.lang.Runtime).getRuntime().exec(...) in param.messageKey gives RCE.',
    ],
    explanation: {
      rootCause:
        'The __${param.messageKey}__ preprocessing in Thymeleaf evaluates the expression before #{...} is parsed, allowing arbitrary SpEL code from a request parameter to execute.',
      exploitation:
        'Passing a construct with a call to T(java.lang.Runtime).getRuntime().exec("id") in messageKey leads to code execution on the server.',
      fixNotes:
        'Avoid __${...}__ preprocessing on user parameters and validate the message key against a strict allowlist.',
      interviewChecklist: [
        'Recognize the dangerous __${...}__ preprocessing in Thymeleaf',
        'Point out SpEL execution (RCE) and remove preprocessing',
      ],
    },
  },
  'java-ssti-thymeleaf-viewname-09': {
    title: 'Java (Spring MVC + Thymeleaf): Controlling the returned view name from a request',
    hints: [
      'The controller returns a view-name string to ThymeleafViewResolver.',
      'How does Thymeleaf handle the fragment selector after "::"?',
      'If fragment contains __${T(java.lang.Runtime).getRuntime().exec(\'id\')}__::.x, Thymeleaf will evaluate SpEL!',
    ],
    explanation: {
      rootCause:
        'Concatenating a user parameter fragment into the returned view name ("promo/layouts :: " + fragment) is passed to ThymeleafViewResolver, where SpEL expression preprocessing is supported.',
      exploitation:
        'A request ?fragment=__${T(java.lang.Runtime).getRuntime().exec(\'id\')}__::.x triggers remote code execution when the fragment is resolved.',
      fixNotes:
        'The template or fragment name must be chosen from a fixed dictionary (Map) of allowed values.',
      interviewChecklist: [
        'Know the Thymeleaf View Name / Fragment Manipulation -> SpEL RCE vector',
        'Use a fixed Map of allowed fragments',
      ],
    },
  },
  'python-ssti-jinja2-from-string-10': {
    title: 'Python (Jinja2): Rendering a user template via Environment().from_string()',
    hints: [
      'Does autoescape=True in Environment protect against SSTI?',
      'autoescape=True protects only against XSS but does not restrict access to __class__, __mro__, __subclasses__().',
      'Use jinja2.sandbox.SandboxedEnvironment or string.Template.',
    ],
    explanation: {
      rootCause:
        'Environment(autoescape=True).from_string(req.template_text) compiles the user template without a sandbox, allowing access to internal Python attributes.',
      exploitation:
        'Through the chain {{ "".__class__.__mro__[1].__subclasses__() }} (or cycler/joiner.__init__.__globals__) an attacker finds os/subprocess.Popen and achieves RCE.',
      fixNotes:
        'Use jinja2.sandbox.SandboxedEnvironment (passing only primitives in the context) or non-compiling substitutions like string.Template.',
      interviewChecklist: [
        'Understand that autoescape=True protects against XSS but not SSTI',
        'Suggest SandboxedEnvironment or string.Template',
      ],
    },
  },
  'python-ssti-flask-fstring-11': {
    title: 'Python (Flask): Formatting an f-string before passing it to render_template_string()',
    hints: [
      'Where does the email variable go before render_template_string is called?',
      'The f-string substitutes email into the Jinja2 template source code.',
      'In Flask, {{ config[\'SECRET_KEY\'] }} and url_for.__globals__ (RCE) are reachable from the template.',
    ],
    explanation: {
      rootCause:
        'Embedding email via an f-string before calling render_template_string(template) turns user input into Jinja2 template code.',
      exploitation:
        'A request ?email={{config["SECRET_KEY"]}} exposes the Flask secret key, and ?email={{url_for.__globals__.os.popen("id").read()}} gives RCE.',
      fixNotes:
        'Keep the template as a static string/file and pass email as a named argument: render_template_string(TEMPLATE, email=email).',
      interviewChecklist: [
        'Find the f-string interpolation before render_template_string()',
        'Pass email as a parameter to render_template_string(TEMPLATE, email=email)',
      ],
    },
  },
  'python-ssti-jinja2-sandbox-context-12': {
    title: 'Python (Jinja2 SandboxedEnvironment): Passing sensitive objects into the sandbox',
    hints: [
      'SandboxedEnvironment is already used here! So what is the problem?',
      'SandboxedEnvironment blocks dunder attributes (__class__) but not the keys of a dict explicitly passed into render().',
      'Passing app.config into the context lets you read {{ app_config["SECRET_KEY"] }}.',
    ],
    explanation: {
      rootCause:
        'SandboxedEnvironment blocks access to dunder attributes (__class__, __globals__) but does not prohibit reading dict keys and public attributes of objects explicitly passed to tpl.render().',
      exploitation:
        'The user passes template = "{{ app_config[\'SECRET_KEY\'] }}" and extracts the JWT signing secret key.',
      fixNotes:
        'Pass only flat primitives specially prepared for display into the SandboxedEnvironment context (no app.config or ORM models).',
      interviewChecklist: [
        'Understand the limits of SandboxedEnvironment protection (it does not protect against leakage of the passed context)',
        'Remove app.config from tpl.render()',
      ],
    },
  },
  'python-safe-ssti-jinja2-26': {
    title: 'Python (Jinja2): Generating a personalized greeting',
    hints: [
      'Does username end up inside env.from_string(...) or only in the render(...) method?',
      'The template is compiled once from a constant string, and user data is passed as context variables.',
      'autoescape=True (XSS protection) and SandboxedEnvironment are enabled.',
    ],
    explanation: {
      rootCause: 'This code is SAFE against SSTI and XSS.',
      exploitation:
        'The string `{{7*7}}` or `<script>alert(1)</script>` in the username parameter is not evaluated as a Jinja2 template and is HTML-escaped at render time.',
      fixNotes:
        'When you see env.from_string in Jinja2, always check whether a constant or a user string is passed into it.',
      interviewChecklist: [
        'Confirm that from_string receives a constant template',
        'Check that username is passed via render() arguments and autoescape=True',
      ],
    },
  },
}
export default map
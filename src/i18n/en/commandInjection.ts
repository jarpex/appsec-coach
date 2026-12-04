import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'go-cmdi-sh-ping-01': {
    title: 'Go (os/exec): Passing a user-controlled host to exec.Command("sh", "-c", ...)',
    hints: [
      'Why is "sh" launched here with the "-c" flag?',
      'The sh interpreter parses metacharacters (; && | ` $()) inside cmdStr.',
      'Passing ?host=127.0.0.1;id executes an arbitrary command on the server.',
    ],
    explanation: {
      rootCause: 'Invoking the system shell sh -c makes the interpreter parse metacharacters and command separators inside the substituted string cmdStr.',
      exploitation: 'A request ?host=1.1.1.1;cat+/etc/passwd or $(id) leads to the execution of arbitrary system commands (RCE).',
      fixNotes: 'Run the binary directly without a shell via exec.CommandContext(ctx, "ping", "-c", "1", "--", host) after validating the format of host.',
      interviewChecklist: [
        'Point out the danger of exec.CommandContext(..., "sh", "-c", ...)',
        'Run the binary directly with separate arguments and host validation',
      ],
    },
  },
  'go-cmdi-bash-blacklist-02': {
    title: 'Go (os/exec): Partial character blacklist when calling bash -c',
    hints: [
      'Does strings.ContainsAny(branch, ";&|") block every way to execute a command in bash?',
      'bash has $(), backticks ``, newline \\n and redirections > <.',
      'Instead of bash -c, pass arguments directly to exec.Command("git", ...).',
    ],
    explanation: {
      rootCause: 'The ;&| blacklist does not block command substitution ($(...), `...`), newlines, or stream redirections in bash -c.',
      exploitation: 'Passing branch = "$(id>/tmp/pwn)" or one with a newline executes arbitrary code.',
      fixNotes: 'Abandon bash -c and pass the branch name as a separate argument after the -- separator in exec.Command("git", ...).',
      interviewChecklist: [
        'Show the bypass of the ;&| blacklist via $(), ``, \\n',
        'Remove bash -c and use -o outFile -- branch',
      ],
    },
  },
  'go-cmdi-tar-arg-injection-03': {
    title: 'Go (os/exec): Argument injection when passing a file name with a leading dash',
    hints: [
      'There is no sh -c here and filepath.Base is used. So where is the danger?',
      'What happens if cleanName starts with the dash character -?',
      'GNU tar interprets --checkpoint-action=exec=sh... as control flags (Argument Injection -> RCE).',
    ],
    explanation: {
      rootCause: 'Even when launched without a shell, an argument cleanName starting with a dash (-) is interpreted by the tar CLI utility as a flag.',
      exploitation: 'Passing a file name "--checkpoint=1" or "--checkpoint-action=exec=/tmp/evil.sh" (combined with another file) leads to the execution of arbitrary commands via tar.',
      fixNotes: 'Separate options from positional arguments with the -- separator and explicitly forbid a leading dash (or use the standard archive/tar library instead of invoking the CLI).',
      interviewChecklist: [
        'Recognize Argument Injection in the absence of a shell',
        'Mention tar flags like --checkpoint-action=exec=...',
        'Add -- and a !strings.HasPrefix(cleanName, "-") check (or use archive/tar)',
      ],
    },
  },
  'php-cmdi-shell-exec-ffmpeg-04': {
    title: 'PHP (shell_exec): Interpolating a parameter into the ffmpeg launch string',
    hints: [
      '$inputPath and $outputPath are escaped via escapeshellarg(). What about the third parameter?',
      'The $preset variable is substituted into the shell_exec command without escaping.',
      'Via $preset = "fast; id" an arbitrary command is executed in /bin/sh.',
    ],
    explanation: {
      rootCause: 'The paths $inputPath and $outputPath are escaped, but $preset is substituted into the string for shell_exec() directly without a whitelist or escapeshellarg().',
      exploitation: 'Passing $preset = "fast; cat /etc/passwd" launches an arbitrary command in the system interpreter.',
      fixNotes: 'Map $preset against a strict whitelist of allowed values (and additionally use escapeshellarg or proc_open with an array of arguments).',
      interviewChecklist: [
        'Find the unescaped {$preset} in the shell_exec command',
        'Add a whitelist for $preset (and/or escapeshellarg / proc_open with an array)',
      ],
    },
  },
  'php-cmdi-escapeshellcmd-05': {
    title: 'PHP (system + escapeshellcmd): Improper escaping of an argument',
    hints: [
      'What is the difference between escapeshellcmd() and escapeshellarg() in PHP?',
      'escapeshellcmd() neutralizes ; & | but leaves spaces!',
      'Through a space you can pass additional flags and arguments to the target utility (Argument Injection).',
    ],
    explanation: {
      rootCause: 'escapeshellcmd() is intended for escaping the entire command at once and preserves spaces, allowing arbitrary additional flags and arguments to be passed to the utility.',
      exploitation: 'Passing ?domain=-h%20internal-host%20... substitutes additional options (for example, -h for whois or dangerous flags for other utilities).',
      fixNotes: 'For escaping a single argument, always use escapeshellarg(), after first validating the domain format with a regular expression.',
      interviewChecklist: [
        'Explain the difference between escapeshellcmd (does not remove spaces) and escapeshellarg',
        'Replace with escapeshellarg($domain) + domain validation',
      ],
    },
  },
  'php-cmdi-proc-open-06': {
    title: 'PHP (proc_open): Passing a command line instead of an array of arguments',
    hints: [
      'How does proc_open() behave if a string is passed as the first argument?',
      'When a string is passed, proc_open() launches /bin/sh -c.',
      'Pass an array [\'zip\', \'-r\', $targetPath, \'.\'] to proc_open() to bypass the shell.',
    ],
    explanation: {
      rootCause: 'When a string is passed as the first argument to proc_open(), PHP launches the process through the system shell, which opens Command Injection via $archiveName.',
      exploitation: 'Passing $archiveName = "out.zip; id #" executes an arbitrary command.',
      fixNotes: 'Pass an array of arguments to proc_open() (available since PHP 7.4+) to launch the process directly without a shell, and validate the archive name.',
      interviewChecklist: [
        'Know the difference between a string (via /bin/sh) and an array in proc_open()',
        'Pass an array of arguments and sanitize $archiveName',
      ],
    },
  },
  'ts-cmdi-exec-convert-07': {
    title: 'TypeScript (Node.js child_process.exec): Building an image conversion command',
    hints: [
      'How does child_process.exec work in Node.js?',
      'exec always launches the command through the system shell (/bin/sh).',
      'Use execFile("convert", [...]) with an array of arguments and validation of fileId / dimensions.',
    ],
    explanation: {
      rootCause: 'child_process.exec always executes a string through the system shell, so metacharacters in fileId or dimensions lead to RCE.',
      exploitation: 'Passing dimensions = "100x100; id" or "$(curl ...)" executes arbitrary code on the server.',
      fixNotes: 'Replace exec with execFile using an array of arguments and strict validation of the fileId and dimensions format.',
      interviewChecklist: [
        'Point out that child_process.exec uses /bin/sh',
        'Replace it with execFile with an array of arguments + regex validation',
      ],
    },
  },
  'ts-cmdi-spawn-shell-true-08': {
    title: 'TypeScript (Node.js child_process.spawn): Enabling the shell: true flag',
    hints: [
      'Although the arguments are passed as an array [\'+short\', domain], look at the spawn options.',
      'The { shell: true } option makes Node.js concatenate the array back into a string for /bin/sh.',
      'Remove { shell: true } and validate domain.',
    ],
    explanation: {
      rootCause: 'The { shell: true } option in child_process.spawn disables safe array argument passing and passes the concatenated string to the command interpreter.',
      exploitation: 'Passing domain = "example.com; id" executes an arbitrary command in the shell.',
      fixNotes: 'Remove { shell: true } (false by default) and validate the domain name with a strict regular expression.',
      interviewChecklist: [
        'Notice the dangerous { shell: true } option in spawn',
        'Remove { shell: true } and add domain validation',
      ],
    },
  },
  'ts-cmdi-execsync-quotes-09': {
    title: 'TypeScript (Node.js execSync): Substituting a path inside double quotes',
    hints: [
      'Do the double quotes "${safePath}" in execSync protect against command execution in a POSIX shell?',
      'Inside double quotes in sh/bash, $(...), `...` and $VAR still work (and you can break out via the " itself).',
      'Use execFileSync("du", ["-sb", safePath]) or count via node:fs.',
    ],
    explanation: {
      rootCause: 'Enclosing the argument in double quotes inside execSync does not prevent the expansion of $(...) and backticks in a POSIX shell, nor breaking out via the " character.',
      exploitation: 'Passing tenantSlug = "$(id)" (or with a quote) in the name leads to command execution inside du -sb "/srv/tenants/$(id)".',
      fixNotes: 'Replace execSync with execFileSync("du", ["-sb", safePath]) or a recursive traversal via node:fs.',
      interviewChecklist: [
        'Know that double quotes in a shell do not block $() and ``',
        'Replace execSync with execFileSync with an array of arguments',
      ],
    },
  },
  'java-cmdi-runtime-sh-10': {
    title: 'Java (Runtime.getRuntime().exec): Explicitly launching /bin/sh -c',
    hints: [
      'Passing an array of strings to Runtime.exec is usually safe, but what exactly is in the first element of the array?',
      'The array launches "/bin/sh" "-c" with the concatenated string "nslookup " + hostname.',
      'Run ProcessBuilder("nslookup", hostname) directly without /bin/sh.',
    ],
    explanation: {
      rootCause: 'Explicitly launching /bin/sh -c with the concatenation of hostname lets metacharacters break out of the nslookup command and execute arbitrary code.',
      exploitation: 'Passing hostname = "example.com; id" executes the id command on the server.',
      fixNotes: 'Remove /bin/sh -c and run the process directly via new ProcessBuilder("nslookup", hostname) after validating the hostname format.',
      interviewChecklist: [
        'Notice /bin/sh -c inside the cmd array',
        'Replace with new ProcessBuilder("nslookup", hostname) + validation',
      ],
    },
  },
  'java-cmdi-processbuilder-bash-11': {
    title: 'Java (ProcessBuilder): Escaping single quotes in bash -c',
    hints: [
      'Using ProcessBuilder and single quotes inside bash -c does not protect against the \' character.',
      'A single quote in needle closes the string literal in bash -c.',
      'Run grep directly via ProcessBuilder("grep", "-F", "--", needle, ...).',
    ],
    explanation: {
      rootCause: 'The presence of a single quote (\') in the needle parameter closes the quotes inside the bash -c argument and opens up the execution of arbitrary shell instructions.',
      exploitation: 'Passing needle = "\'; id; #" leads to execution of the id command.',
      fixNotes: 'Form the grep call directly without bash -c with the -- separator before the user-supplied needle pattern.',
      interviewChecklist: [
        'Show escaping out of the single quotes in bash -c via \'',
        'Remove bash -c and use ProcessBuilder("grep", "-F", "--", needle, ...)',
      ],
    },
  },
  'java-cmdi-runtime-exec-string-12': {
    title: 'Java (Runtime.getRuntime().exec(String)): Splitting a single string on spaces',
    hints: [
      'In Java the Runtime.exec(String) overload does not launch /bin/sh, but how does it parse the passed string?',
      'Runtime.exec(String) splits the string with a StringTokenizer on whitespace characters (ignoring quotes).',
      'Through spaces in uploadedFileName you can pass additional arguments and paths to other files (and Path Traversal is also possible).',
    ],
    explanation: {
      rootCause: 'The Runtime.exec(String) overload splits the string on spaces without regard for quotes, allowing additional arguments to the exiftool utility to be injected through spaces.',
      exploitation: 'Passing uploadedFileName = "a.jpg /etc/secret.jpg" makes exiftool process arbitrary files (and for other utilities — pass dangerous flags).',
      fixNotes: 'Use ProcessBuilder with explicit separation of arguments and a check of the file path (Path.normalize + startsWith).',
      interviewChecklist: [
        'Explain the peculiarity of Runtime.exec(String) (StringTokenizer on spaces)',
        'Replace with ProcessBuilder with an array of arguments and path validation',
      ],
    },
  },
  'python-cmdi-subprocess-shell-true-11': {
    title: 'Python (FastAPI): DNS diagnostics via subprocess.check_output(..., shell=True)',
    hints: [
      'What is passed to subprocess.check_output?',
      'The shell=True parameter launches /bin/sh -c with the interpolated domain string.',
      'Passing domain=example.com;id executes an arbitrary command on the server.',
    ],
    explanation: {
      rootCause: 'The domain parameter is concatenated into the command line and launched through the system shell (shell=True).',
      exploitation: 'A request /api/tools/dns?domain=example.com$(cat%20/etc/passwd) or example.com;env gives immediate OS Command Injection (RCE).',
      fixNotes: 'Disable shell=True, pass arguments as a list with "--", and validate the domain format with a strict regex (or use a pure Python library dnspython / socket without the CLI).',
      interviewChecklist: [
        'Find shell=True + f-string -> RCE',
        'Remove shell=True, add domain validation and the "--" separator (or replace the CLI with a library)',
      ],
    },
  },
  'python-cmdi-tar-argument-injection-12': {
    title: 'Python (subprocess): Packing a directory via tar without flag protection (--checkpoint-action)',
    hints: [
      'shell=True is not enabled here! Can arbitrary code execution still happen?',
      'The GNU tar utility supports flags like --checkpoint=1 and --checkpoint-action=exec=sh -c ...!',
      'If target_pattern (or output_tar) starts with "--", tar will execute the specified command without any shell=True (Argument Injection).',
    ],
    explanation: {
      rootCause: 'Although shell=True is disabled, the user-supplied target_pattern argument is passed to GNU tar without the "--" options separator and without a check for a leading dash (Argument Injection).',
      exploitation: 'If an attacker controls at least two arguments or a wildcard/file name of the form `--checkpoint-action=exec=id` (or `-I` / `--use-compress-program=...`), GNU tar will run an arbitrary command.',
      fixNotes: 'The absence of shell=True does not guarantee safety when passing user strings to utilities like tar, git, curl, ffmpeg, find (Argument Injection).',
      interviewChecklist: [
        'Understand that Argument Injection works even with shell=False',
        'Know the dangerous GNU tar flags (--checkpoint-action=exec=..., --use-compress-program)',
        'Replace the tar CLI with the built-in tarfile module (or put "--" and forbid a leading dash)',
      ],
    },
  },
  'go-safe-cmdi-ping-02': {
    title: 'Go (net/http): Diagnostic host reachability check',
    hints: [
      'Check whether the system shell (sh -c) is launched in exec.CommandContext.',
      'The input value first goes through parsing via net.ParseIP.',
      'Arguments are passed as a separate list without a shell, and ip.String() is guaranteed to be a valid IP without dashes or special characters.',
    ],
    explanation: {
      rootCause: 'This code is SAFE from OS Command Injection and Argument Injection.',
      exploitation: 'The sh shell is not invoked (execve launches ping directly), and net.ParseIP filters out any shell metacharacters (;, |, $()) and leading dashes (-).',
      fixNotes: 'When you see exec.Command in code, always check two things: whether a shell is invoked (sh -c / bash -c) and whether flag substitution via a leading dash is possible.',
      interviewChecklist: [
        'Confirm the absence of a shell wrapper (sh -c)',
        'Note the strict validation via net.ParseIP before passing the argument',
      ],
    },
  },
  'python-safe-cmdi-subprocess-18': {
    title: 'Python (FastAPI): Converting an uploaded PDF to text',
    hints: [
      'Check three things: whether shell=True is enabled, whether doc_filename is validated, and whether Path Traversal / Argument Injection is possible.',
      'subprocess.run receives an array of arguments (shell=False by default) and the options separator "--".',
      'doc_filename is restricted to UUID.pdf and additionally checked with src_path.parent == WORK_DIR.',
    ],
    explanation: {
      rootCause: 'This code is SAFE from OS Command Injection, Argument Injection, and Path Traversal.',
      exploitation: 'The shell is not launched (shell=False), the file name is strictly restricted to the UUID format, and the "--" separator rules out interpreting the path as a flag.',
      fixNotes: 'Do not confuse any subprocess.run with a vulnerability: with shell=False, a validated name, and "--", command injection is impossible.',
      interviewChecklist: [
        'Confirm shell=False and passing arguments as a list',
        'Note the name whitelist (UUID.pdf), the WORK_DIR check, and "--"',
      ],
    },
  },
}
export default map
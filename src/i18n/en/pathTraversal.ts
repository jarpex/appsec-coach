import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'go-path-filepath-join-01': {
    title: 'Go (net/http): Direct path concatenation via filepath.Join when downloading attachments',
    hints: [
      'Does filepath.Join(base, userInput) constrain the resulting path to the bounds of base?',
      'filepath.Join calls filepath.Clean, which collapses ../ and lets you escape h.storageDir.',
      'Passing ?name=../../etc/passwd will serve an arbitrary file via http.ServeFile.',
    ],
    explanation: {
      rootCause: 'filepath.Join automatically calls filepath.Clean but does not constrain the resulting path to the bounds of the first argument (h.storageDir).',
      exploitation: 'Passing ?name=../../etc/passwd in the name parameter escapes storageDir, and http.ServeFile serves system or configuration files.',
      fixNotes: 'Use os.OpenRoot (Go 1.24+, also protects against symlinks) or check bounds via filepath.Rel / strings.HasPrefix(fullPath, cleanBase + string(os.PathSeparator)).',
      interviewChecklist: [
        'Understand that filepath.Join does not protect against ../',
        'Propose os.OpenRoot (Go 1.24+) or a check via filepath.Rel / HasPrefix with a separator',
      ],
    },
  },
  'go-path-prefix-separator-02': {
    title: 'Go (net/http): Bypassing a prefix check due to a missing directory separator',
    hints: [
      'There is already a strings.HasPrefix(target, cleanBase) check. What\'s the catch?',
      'What is stored in cleanBase? filepath.Clean("/var/data/reports") has no trailing slash.',
      'The path ../reports_private/finance.csv becomes /var/data/reports_private/finance.csv and passes HasPrefix!',
    ],
    explanation: {
      rootCause: 'filepath.Clean removes the trailing slash, so strings.HasPrefix(target, cleanBase) allows access to sibling directories with a common prefix (sibling directory bypass).',
      exploitation: 'If baseDir = "/var/data/reports", passing ?report=../reports_private/finance.csv yields "/var/data/reports_private/finance.csv", which starts with "/var/data/reports".',
      fixNotes: 'Append the os.PathSeparator when comparing prefixes: cleanBase + string(os.PathSeparator) (and EvalSymlinks if needed).',
      interviewChecklist: [
        'Find the sibling-directory bypass when os.PathSeparator is missing in HasPrefix',
        'Give a concrete example with ../reports_private/...',
        'Add + string(os.PathSeparator) to cleanBase',
      ],
    },
  },
  'go-path-zip-slip-03': {
    title: 'Go (archive/zip): Classic Zip Slip when extracting an uploaded archive',
    hints: [
      'Where does f.Name come from when reading a ZIP archive?',
      'f.Name is controlled by the archive\'s creator and can contain ../../.',
      'filepath.Join(destDir, f.Name) without a bounds check lets you overwrite files outside destDir (Zip Slip).',
    ],
    explanation: {
      rootCause: 'The entry names f.Name inside a ZIP archive are fully controlled by the sender and can contain ../. filepath.Join collapses them and allows writing outside destDir.',
      exploitation: 'Uploading an archive with an entry ../../../etc/cron.d/pwn or ../../templates/index.html overwrites arbitrary files on the server.',
      fixNotes: 'Before calling os.MkdirAll and os.OpenFile, check that targetPath starts with filepath.Clean(destDir) + string(os.PathSeparator).',
      interviewChecklist: [
        'Recognize Zip Slip via the unvalidated f.Name',
        'Point out arbitrary file overwrite on the server',
        'Add a prefix check with os.PathSeparator before MkdirAll/OpenFile',
      ],
    },
  },
  'go-path-tar-symlink-04': {
    title: 'Go (archive/tar): Escaping the directory via a symbolic link in the archive',
    hints: [
      'The string check strings.HasPrefix(target, cleanDest) here is done correctly with a separator. Where is the weak point?',
      'Look at the entry types (hdr.Typeflag) the extractor allows.',
      'First the archive creates tar.TypeSymlink sub -> /etc, then an ordinary file sub/cron.d/backdoor — the path is lexically inside destDir, but the write goes to /etc!',
    ],
    explanation: {
      rootCause: 'A lexical check of target does not account for symbolic links created inside the archive itself via tar.TypeSymlink with an arbitrary hdr.Linkname.',
      exploitation: '1) First archive entry: symlink sub -> /etc (hdr.Name = "sub", inside destDir). 2) Second entry: ordinary file "sub/cron.d/backdoor" passes HasPrefix, but os.OpenFile writes to /etc/cron.d/backdoor.',
      fixNotes: 'When extracting untrusted tar archives, forbid tar.TypeSymlink and tar.TypeLink (or use os.OpenRoot in Go 1.24+ / check the real path of the parent via filepath.EvalSymlinks).',
      interviewChecklist: [
        'Show the two-step symlink attack inside a tar archive',
        'Explain why lexical filepath.Clean + HasPrefix does not protect against symlinks',
        'Forbid tar.TypeSymlink/TypeLink or use os.OpenRoot',
      ],
    },
  },
  'php-path-str-replace-05': {
    title: 'PHP: Single-pass ../ removal via str_replace',
    hints: [
      'How does str_replace work in PHP — recursively or in a single pass?',
      'What remains of the string ....//....//etc/passwd after a single removal of ../?',
      'Use realpath() and check the prefix instead of string sanitization.',
    ],
    explanation: {
      rootCause: 'str_replace makes a single pass over the string and does not re-check the result after removing the found substrings.',
      exploitation: 'Passing ?file=....//....//etc/passwd collapses to ../../etc/passwd after the inner ../ are removed.',
      fixNotes: 'Instead of blacklist string sanitization, resolve the canonical path via realpath() and check the prefix with DIRECTORY_SEPARATOR.',
      interviewChecklist: [
        'Show the ....// -> ../ bypass with a single str_replace',
        'Replace sanitization with realpath() + str_starts_with using DIRECTORY_SEPARATOR',
      ],
    },
  },
  'php-path-realpath-prefix-06': {
    title: 'PHP: Bypassing a realpath() check for a sibling directory with a common prefix',
    hints: [
      'realpath() honestly returns the canonical path. But what exactly does realpath("/srv/app/public_docs") return?',
      'There is no DIRECTORY_SEPARATOR at the end of $realBase.',
      'The path ../public_docs_internal/keys.json passes str_starts_with($realTarget, $realBase).',
    ],
    explanation: {
      rootCause: 'realpath($baseDir) returns a path without a trailing slash, so str_starts_with($realTarget, $realBase) returns true for any sibling directory with the prefix public_docs.',
      exploitation: 'Passing ../public_docs_internal/keys.json yields /srv/app/public_docs_internal/keys.json, which starts with /srv/app/public_docs.',
      fixNotes: 'Always append DIRECTORY_SEPARATOR to the base canonical path: $realBase . DIRECTORY_SEPARATOR.',
      interviewChecklist: [
        'Find the sibling-directory bypass in str_starts_with($realTarget, $realBase)',
        'Add . DIRECTORY_SEPARATOR to $realBase',
      ],
    },
  },
  'php-path-ziparchive-07': {
    title: 'PHP (ZipArchive): Manual extraction of archive entries without validating the file name',
    hints: [
      'What might be contained in $entryName = $zip->getNameIndex($i)?',
      'When writing manually via file_put_contents, PHP does not check for ../ in the archive\'s file name.',
      'Writing ../../public/shell.php escapes $realTargetDir.',
    ],
    explanation: {
      rootCause: 'When manually iterating ZipArchive via getNameIndex($i) and writing with file_put_contents, the entry name is not validated to stay within $realTargetDir.',
      exploitation: 'An archive with an entry ../../public/shell.php writes a web shell directly into the web server\'s root (RCE).',
      fixNotes: 'Before writing the file, check the canonical path of the parent directory via realpath(dirname($destination)) for strict containment within $realTargetDir . DIRECTORY_SEPARATOR.',
      interviewChecklist: [
        'Recognize Zip Slip during manual extraction via getNameIndex + file_put_contents',
        'Show writing a PHP shell into the web root',
        'Check path bounds relative to $realTargetDir . DIRECTORY_SEPARATOR',
      ],
    },
  },
  'ts-path-join-startswith-08': {
    title: 'TypeScript (Express): Concatenation via path.join and a startsWith check without a separator',
    hints: [
      'TEMPLATES_DIR is /opt/service/templates (no trailing slash).',
      'What does resolvedPath.startsWith(TEMPLATES_DIR) return for ?name=../templates_secret/config.yaml?',
      'Use TEMPLATES_DIR + path.sep or path.relative().',
    ],
    explanation: {
      rootCause: 'path.resolve("/opt/service/templates") has no trailing separator, so startsWith(TEMPLATES_DIR) allows access to sibling directories with a common prefix.',
      exploitation: 'A request ?name=../templates_secret/config.yaml yields /opt/service/templates_secret/config.yaml and passes the startsWith check.',
      fixNotes: 'Compare the prefix against TEMPLATES_DIR + path.sep (or check that path.relative(TEMPLATES_DIR, resolvedPath) has no ".." and !path.isAbsolute).',
      interviewChecklist: [
        'Find the sibling-directory bypass in startsWith(TEMPLATES_DIR)',
        'Add + path.sep (or use path.relative)',
      ],
    },
  },
  'ts-path-resolve-leading-slash-09': {
    title: 'TypeScript (Node.js): Root path substitution when a leading slash is passed to path.resolve',
    hints: [
      'The filename.includes("..") check blocks .., but how does path.resolve(base, arg) work?',
      'If the second argument starts with /, path.resolve discards the first argument!',
      'Passing filename = "/var/app/config/prod.env" will lead to the deletion of the configuration file.',
    ],
    explanation: {
      rootCause: 'The ".." filtering does not account for path.resolve()\'s behavior: when an absolute path (starting with /) is passed as the second argument, the first argument UPLOADS_ROOT is completely ignored.',
      exploitation: 'An attacker passes {"filename": "/var/app/config/prod.env"} and deletes an arbitrary file on the server via fs.unlink.',
      fixNotes: 'After path.resolve, always check that the result belongs to UPLOADS_ROOT + path.sep (do not rely on the ".." substring check).',
      interviewChecklist: [
        'Know the path.resolve() behavior with an argument with a leading /',
        'Show that the includes("..") check does not help',
        'Check the path.resolve result with startsWith(UPLOADS_ROOT + path.sep)',
      ],
    },
  },
  'ts-path-yauzl-zipslip-10': {
    title: 'TypeScript (Node.js + yauzl): Zip Slip during streaming archive extraction',
    hints: [
      'Does the streaming yauzl library check entry.fileName for ../?',
      'path.join(outputDir, entry.fileName) collapses ../ and can escape outputDir.',
      'Before creating directories and the writeStream, you need a check of resolve(destPath).startsWith(resolve(outputDir) + path.sep).',
    ],
    explanation: {
      rootCause: 'yauzl returns entry.fileName without sanitization, and path.join(outputDir, entry.fileName) lets ../ overwrite files outside outputDir.',
      exploitation: 'An archive with an entry ../../../app/package.json or .env overwrites application files during extraction.',
      fixNotes: 'Compute root = path.resolve(outputDir) + path.sep and check path.resolve(outputDir, entry.fileName).startsWith(root) before any FS operations.',
      interviewChecklist: [
        'Recognize Zip Slip in streaming extraction with yauzl',
        'Add a path.resolve(...).startsWith(root + path.sep) check before mkdirSync/createWriteStream',
      ],
    },
  },
  'java-path-nio-normalize-11': {
    title: 'Java (java.nio.file.Path): Calling resolve().normalize() without a prefix check',
    hints: [
      'Does .normalize() prevent the path from escaping manualsRoot?',
      'normalize() only removes redundant . and .. but does not check bounds (and with doc = "/etc/passwd" resolve just returns /etc/passwd).',
      'After normalize() you need a check of targetPath.startsWith(manualsRoot).',
    ],
    explanation: {
      rootCause: 'Calling manualsRoot.resolve(doc).normalize() collapses .. and accepts an absolute path in doc, but does not check whether targetPath remains inside manualsRoot.',
      exploitation: 'Passing ?doc=../../../etc/passwd or ?doc=/etc/passwd reads arbitrary files from the server.',
      fixNotes: 'Add a check of !targetPath.startsWith(manualsRoot) after normalize(). In Java NIO, Path.startsWith(Path) compares whole segments and is robust against sibling-directory bypass.',
      interviewChecklist: [
        'Understand that normalize() does not check for escaping the root',
        'Mention that Path.startsWith(Path) in Java NIO is safer than String.startsWith',
      ],
    },
  },
  'java-path-zip-canonical-12': {
    title: 'Java (ZipInputStream): Zip Slip with an incomplete getCanonicalPath() check',
    hints: [
      'The getCanonicalPath() + startsWith check is already here. What is the subtle mistake?',
      'The String canonicalDestDir does not contain a trailing File.separator.',
      'Writing ../extract_evil/file.txt with targetDirectory = /tmp/extract will pass startsWith(canonicalDestDir).',
    ],
    explanation: {
      rootCause: 'File.getCanonicalPath() returns a string without a trailing separator, so String.startsWith(canonicalDestDir) allows extraction into a sibling directory with the same prefix.',
      exploitation: 'With targetDirectory = /tmp/extract, writing ../extract_evil/file.txt yields /tmp/extract_evil/file.txt and bypasses the startsWith check.',
      fixNotes: 'Append File.separator when comparing strings: canonicalOutFile.startsWith(canonicalDestDir + File.separator) (or use java.nio.file.Path.startsWith(Path)).',
      interviewChecklist: [
        'Notice the missing File.separator in canonicalOutFile.startsWith(canonicalDestDir)',
        'Give an example of sibling-directory bypass',
        'Add + File.separator or switch to NIO Path.startsWith(Path)',
      ],
    },
  },
  'python-path-traversal-os-join-09': {
    title: 'Python (Flask): Downloading a user report via os.path.join',
    hints: [
      'What does os.path.join("/var/app/reports", "/etc/passwd") return in Python?',
      'In Python, os.path.join completely discards the base path when it encounters an argument starting with "/".',
      'Sequences of ../../ and escape via symlinks also work.',
    ],
    explanation: {
      rootCause: 'The filename from the query parameter is passed directly into os.path.join(REPORTS_DIR, filename) without canonicalizing the path or checking the bounds of the base directory.',
      exploitation: 'By passing ?name=../../etc/passwd or ?name=/etc/passwd (os.path.join discards REPORTS_DIR), an attacker downloads arbitrary files from the server (Arbitrary File Read).',
      fixNotes: 'Use Path.resolve() + target.is_relative_to(base) (or flask.send_from_directory with a clean file name) and remember the os.path.join trap with a leading "/".',
      interviewChecklist: [
        'Know the os.path.join behavior with an absolute path',
        'Apply Path.resolve() + is_relative_to() or send_from_directory',
      ],
    },
  },
  'python-path-traversal-startswith-sibling-10': {
    title: 'Python (FastAPI): Path prefix check via str.startswith without a separator',
    hints: [
      'The developer called os.path.realpath and checked resolved.startswith(BASE_DIR), but what is missing in BASE_DIR?',
      'Imagine a folder /srv/data/public_secrets/keys.txt exists nearby.',
      'The path /srv/data/public_secrets/keys.txt starts with "/srv/data/public", so startswith returns True!',
    ],
    explanation: {
      rootCause: 'A string check of resolved.startswith(BASE_DIR) without a trailing separator (os.sep) allows access to sibling directories whose names start with the same prefix (sibling directory attack).',
      exploitation: 'By passing ?path=../public_secrets/tokens.json, an attacker gets resolved = "/srv/data/public_secrets/tokens.json", which passes startswith("/srv/data/public").',
      fixNotes: 'Use pathlib.Path.is_relative_to() or os.path.commonpath([BASE_DIR, resolved]) == BASE_DIR (never check a path with a bare str.startswith without os.sep).',
      interviewChecklist: [
        'Recognize the sibling directory bypass with str.startswith without os.sep',
        'Replace it with Path.is_relative_to() or os.path.commonpath()',
      ],
    },
  },
  'go-safe-path-01': {
    title: 'Go (net/http): Downloading a report from file storage',
    hints: [
      'Check whether the strings.HasPrefix condition in this code can be bypassed.',
      'Note cleanBase + string(os.PathSeparator) and target == cleanBase.',
      'The separator character at the end of the prefix protects against bypass via the sibling folder /var/app/uploads_secret.',
    ],
    explanation: {
      rootCause: 'This code is SAFE from Path Traversal (provided there are no symlinks inside baseDir pointing to external directories).',
      exploitation: 'Attempting to pass ../../etc/passwd or ../uploads_secret/data.txt after filepath.Clean yields a path that does not start with "/var/app/uploads/", and it is rejected with status 403.',
      fixNotes: 'In an interview it is important to be able to distinguish a false positive from a real bug: here, after filepath.Clean, both equality with cleanBase and the prefix with the os.PathSeparator separator are checked.',
      interviewChecklist: [
        'Confirm that ../ and the sibling-dir (/uploads_secret) are blocked',
        'Note the importance of string(os.PathSeparator) in HasPrefix',
        'Mention the symlink nuance (EvalSymlinks / os.Root)',
      ],
    },
  },
  'python-safe-path-traversal-21': {
    title: 'Python (FastAPI): Reading a report template from disk',
    hints: [
      'Check the order of operations with Path(...).resolve() and is_relative_to().',
      'resolve() expands both ../ and symlinks, and then is_relative_to(TEMPLATES_ROOT) guarantees being inside the base folder.',
      'Note: in Python >= 3.9 the is_relative_to method accounts for path component boundaries (unlike str.startswith).',
    ],
    explanation: {
      rootCause: 'This code is SAFE from Path Traversal and sibling-dir bypass.',
      exploitation: 'Attempts to pass .., /etc/passwd or a symlink pointing outside will be rejected by the candidate.is_relative_to(TEMPLATES_ROOT) check after resolve().',
      fixNotes: 'An important difference: str.startswith("/srv/app/templates") is vulnerable to /srv/app/templates_secret, whereas Path.is_relative_to() is safe.',
      interviewChecklist: [
        'Confirm the check after resolve() (not before)',
        'Know that Path.is_relative_to() checks path segment boundaries',
      ],
    },
  },
}
export default map
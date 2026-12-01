import type { Snippet } from '../types/domain'

export const COMMAND_INJECTION_SNIPPETS: Snippet[] = [
  {
    id: 'go-cmdi-sh-ping-01',
    title: 'Go (os/exec): Передача пользовательского хоста в exec.Command("sh", "-c", ...)',
    language: 'go',
    category: 'command-injection',
    difficulty: 'junior',
    tags: ['go', 'os/exec', 'sh'],
    isVulnerable: true,
    vulnerableLines: [21, 22],
    code: `package diagnostics

import (
	"context"
	"fmt"
	"net/http"
	"os/exec"
	"time"
)

func PingHostHandler(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if host == "" {
		http.Error(w, "missing host", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	cmdStr := fmt.Sprintf("ping -c 1 %s", host)
	out, err := exec.CommandContext(ctx, "sh", "-c", cmdStr).CombinedOutput()
	if err != nil {
		http.Error(w, "ping failed", http.StatusBadGateway)
		return
	}

	w.Write(out)
}`,
    hints: [
      'Зачем здесь запускается "sh" с флагом "-c"?',
      'Интерпретатор sh разбирает метасимволы (; && | ` $()) внутри cmdStr.',
      'Передача ?host=127.0.0.1;id выполнит произвольную команду на сервере.',
    ],
    explanation: {
      rootCause:
        'Вызов системной оболочки sh -c заставляет интерпретатор разбирать метасимволы и разделители команд внутри подставленной строки cmdStr.',
      exploitation:
        'Запрос ?host=1.1.1.1;cat+/etc/passwd или $(id) приводит к выполнению произвольных системных команд (RCE).',
      fixCode: `// Валидировать host (net.ParseIP или строгая регулярка hostname) и запускать напрямую:
out, err := exec.CommandContext(ctx, "ping", "-c", "1", "--", host).CombinedOutput()`,
      fixNotes:
        'Запускайте бинарный файл напрямую без оболочки через exec.CommandContext(ctx, "ping", "-c", "1", "--", host) после валидации формата host.',
      interviewChecklist: [
        'Указать на опасность exec.CommandContext(..., "sh", "-c", ...)',
        'Запустить бинарник напрямую с отдельными аргументами и валидацией host',
      ],
    },
  },
  {
    id: 'go-cmdi-bash-blacklist-02',
    title: 'Go (os/exec): Частичный черный список символов при вызове bash -c',
    language: 'go',
    category: 'command-injection',
    difficulty: 'middle',
    tags: ['go', 'os/exec', 'bash', 'blacklist'],
    isVulnerable: true,
    vulnerableLines: [10, 14, 15],
    code: `package release

import (
	"fmt"
	"os/exec"
	"strings"
)

func ExportBranchArchive(repoDir, branch, outFile string) error {
	if strings.ContainsAny(branch, ";&|") {
		return fmt.Errorf("invalid branch name")
	}

	command := fmt.Sprintf("git -C %s archive --format=tar %s > %s", repoDir, branch, outFile)
	cmd := exec.Command("bash", "-c", command)
	return cmd.Run()
}`,
    hints: [
      'Блокирует ли strings.ContainsAny(branch, ";&|") все способы выполнить команду в bash?',
      'В bash есть $(), обратные кавычки ``, перенос строки \\n и перенаправления > <.',
      'Вместо bash -c передавайте аргументы напрямую в exec.Command("git", ...).',
    ],
    explanation: {
      rootCause:
        'Чёрный список ;&| не блокирует подстановку команд ($(...), `...`), переносы строк и перенаправления потоков в bash -c.',
      exploitation:
        'Передача branch = "$(id>/tmp/pwn)" или с переносом строки выполняет произвольный код.',
      fixCode: `cmd := exec.Command("git", "-C", repoDir, "archive", "--format=tar", "-o", outFile, "--", branch)
return cmd.Run()`,
      fixNotes:
        'Откажитесь от bash -c и передавайте имя ветки отдельным аргументом после разделителя -- в exec.Command("git", ...).',
      interviewChecklist: [
        'Показать обход blacklist ;&| через $(), ``, \\n',
        'Убрать bash -c и использовать -o outFile -- branch',
      ],
    },
  },
  {
    id: 'go-cmdi-tar-arg-injection-03',
    title: 'Go (os/exec): Аргументная инъекция при передаче имени файла с ведущим дефисом',
    language: 'go',
    category: 'command-injection',
    difficulty: 'senior',
    tags: ['go', 'os/exec', 'argument-injection', 'tar'],
    isVulnerable: true,
    vulnerableLines: [10],
    code: `package backup

import (
	"os/exec"
	"path/filepath"
)

func PackUserFile(workDir, userFileName, archivePath string) error {
	cleanName := filepath.Base(userFileName)
	cmd := exec.Command("tar", "-czf", archivePath, cleanName)
	cmd.Dir = workDir
	return cmd.Run()
}`,
    hints: [
      'Здесь нет sh -c и используется filepath.Base. В чём тогда опасность?',
      'Что произойдёт, если cleanName начинается с символа дефиса - ?',
      'GNU tar интерпретирует --checkpoint-action=exec=sh... как управляющие флаги (Argument Injection -> RCE).',
    ],
    explanation: {
      rootCause:
        'Даже при запуске без оболочки аргумент cleanName, начинающийся с дефиса (-), интерпретируется CLI-утилитой tar как флаг.',
      exploitation:
        'Передача имени файла "--checkpoint=1" или "--checkpoint-action=exec=/tmp/evil.sh" (в сочетании с другим файлом) приводит к выполнению произвольных команд через tar.',
      fixCode: `if strings.HasPrefix(cleanName, "-") {
	return errors.New("invalid filename")
}
cmd := exec.Command("tar", "-czf", archivePath, "--", cleanName)`,
      fixNotes:
        'Отделяйте опции от позиционных аргументов разделителем -- и явно запрещайте ведущий дефис (либо используйте стандартную библиотеку archive/tar вместо вызова CLI).',
      interviewChecklist: [
        'Распознать Argument Injection при отсутствии оболочки',
        'Упомянуть флаги tar вроде --checkpoint-action=exec=...',
        'Добавить -- и проверку !strings.HasPrefix(cleanName, "-") (или использовать archive/tar)',
      ],
    },
  },
  {
    id: 'php-cmdi-shell-exec-ffmpeg-04',
    title: 'PHP (shell_exec): Интерполяция параметра в строку запуска ffmpeg',
    language: 'php',
    category: 'command-injection',
    difficulty: 'junior',
    tags: ['php', 'shell_exec', 'ffmpeg'],
    isVulnerable: true,
    vulnerableLines: [10, 11],
    code: `<?php

declare(strict_types=1);

function transcodePreview(string $inputPath, string $outputPath, string $preset): string
{
    $safeIn = escapeshellarg($inputPath);
    $safeOut = escapeshellarg($outputPath);

    $cmd = "ffmpeg -y -i {$safeIn} -preset {$preset} {$safeOut} 2>&1";
    $log = shell_exec($cmd);

    if ($log === null) {
        throw new RuntimeException('Transcoding failed');
    }

    return $log;
}`,
    hints: [
      '$inputPath и $outputPath экранированы через escapeshellarg(). А третий параметр?',
      'Переменная $preset подставляется в команду shell_exec без экранирования.',
      'Через $preset = "fast; id" выполняется произвольная команда в /bin/sh.',
    ],
    explanation: {
      rootCause:
        'Пути $inputPath и $outputPath экранированы, но $preset подставляется в строку для shell_exec() напрямую без белого списка или escapeshellarg().',
      exploitation:
        'Передача $preset = "fast; cat /etc/passwd" запускает произвольную команду в системном интерпретаторе.',
      fixCode: `$allowedPresets = ['ultrafast', 'fast', 'medium', 'slow'];
if (!in_array($preset, $allowedPresets, true)) {
    throw new InvalidArgumentException('Invalid preset');
}`,
      fixNotes:
        'Сопоставляйте $preset со строгим белым списком допустимых значений (и дополнительно используйте escapeshellarg или proc_open с массивом аргументов).',
      interviewChecklist: [
        'Найти неэкранированный {$preset} в команде shell_exec',
        'Добавить whitelist для $preset (и/или escapeshellarg / proc_open с массивом)',
      ],
    },
  },
  {
    id: 'php-cmdi-escapeshellcmd-05',
    title: 'PHP (system + escapeshellcmd): Ошибочное экранирование аргумента',
    language: 'php',
    category: 'command-injection',
    difficulty: 'middle',
    tags: ['php', 'system', 'escapeshellcmd'],
    isVulnerable: true,
    vulnerableLines: [13, 14],
    code: `<?php

declare(strict_types=1);

header('Content-Type: text/plain; charset=utf-8');

$domain = (string) ($_GET['domain'] ?? '');
if ($domain === '') {
    http_response_code(400);
    exit('Domain is required');
}

$command = 'whois ' . escapeshellcmd($domain);
system($command);`,
    hints: [
      'В чём разница между escapeshellcmd() и escapeshellarg() в PHP?',
      'escapeshellcmd() нейтрализует ; & |, но оставляет пробелы!',
      'Через пробел можно передать дополнительные флаги и аргументы целевой утилите (Argument Injection).',
    ],
    explanation: {
      rootCause:
        'escapeshellcmd() предназначена для экранирования всей команды целиком и сохраняет пробелы, позволяя передать утилите произвольные дополнительные флаги и аргументы.',
      exploitation:
        'Передача ?domain=-h%20internal-host%20... подставляет дополнительные опции (например, -h для whois или опасные флаги у других утилит).',
      fixCode: `// Валидировать формат домена и использовать escapeshellarg:
$command = 'whois -- ' . escapeshellarg($domain);
system($command);`,
      fixNotes:
        'Для экранирования отдельного аргумента всегда используйте escapeshellarg(), предварительно проверяя формат домена по регулярному выражению.',
      interviewChecklist: [
        'Объяснить разницу между escapeshellcmd (не убирает пробелы) и escapeshellarg',
        'Заменить на escapeshellarg($domain) + валидацию домена',
      ],
    },
  },
  {
    id: 'php-cmdi-proc-open-06',
    title: 'PHP (proc_open): Передача командной строки вместо массива аргументов',
    language: 'php',
    category: 'command-injection',
    difficulty: 'middle',
    tags: ['php', 'proc_open'],
    isVulnerable: true,
    vulnerableLines: [13, 14],
    code: `<?php

declare(strict_types=1);

function createReportArchive(string $sourceDir, string $archiveName): int
{
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];

    $cmd = 'zip -r /var/exports/' . $archiveName . ' .';
    $process = proc_open($cmd, $descriptors, $pipes, $sourceDir);

    if (!is_resource($process)) {
        throw new RuntimeException('Failed to start process');
    }

    fclose($pipes[0]);
    fclose($pipes[1]);
    fclose($pipes[2]);

    return proc_close($process);
}`,
    hints: [
      'Как ведёт себя proc_open(), если первым аргументом передать строку?',
      'При передаче строки proc_open() запускает /bin/sh -c.',
      'Передайте в proc_open() массив [\'zip\', \'-r\', $targetPath, \'.\'], чтобы обойти оболочку.',
    ],
    explanation: {
      rootCause:
        'При передаче строки первым аргументом в proc_open() PHP запускает процесс через системную оболочку, что открывает Command Injection через $archiveName.',
      exploitation:
        'Передача $archiveName = "out.zip; id #" выполняет произвольную команду.',
      fixCode: `$targetPath = '/var/exports/' . basename($archiveName);
$process = proc_open(['zip', '-r', $targetPath, '.'], $descriptors, $pipes, $sourceDir);`,
      fixNotes:
        'Передавайте в proc_open() массив аргументов (доступно с PHP 7.4+), чтобы запускать процесс напрямую без оболочки, и валидируйте имя архива.',
      interviewChecklist: [
        'Знать разницу между строкой (через /bin/sh) и массивом в proc_open()',
        'Передать массив аргументов и очистить $archiveName',
      ],
    },
  },
  {
    id: 'ts-cmdi-exec-convert-07',
    title: 'TypeScript (Node.js child_process.exec): Сборка команды конвертации изображений',
    language: 'javascript',
    category: 'command-injection',
    difficulty: 'junior',
    tags: ['typescript', 'nodejs', 'child_process', 'exec'],
    isVulnerable: true,
    vulnerableLines: [14, 15],
    code: `import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import { Request, Response } from 'express';

const execAsync = promisify(exec);

export async function resizeAvatar(req: Request, res: Response) {
  const { fileId, dimensions } = req.body;

  if (typeof fileId !== 'string' || typeof dimensions !== 'string') {
    return res.status(400).json({ error: 'Invalid input' });
  }

  const command = \`convert /var/uploads/\${fileId}.png -resize \${dimensions} /var/thumbs/\${fileId}.png\`;
  await execAsync(command);

  return res.json({ status: 'ok' });
}`,
    hints: [
      'Как работает child_process.exec в Node.js?',
      'exec всегда запускает команду через системную оболочку (/bin/sh).',
      'Используйте execFile("convert", [...]) с массивом аргументов и валидацией fileId / dimensions.',
    ],
    explanation: {
      rootCause:
        'child_process.exec всегда выполняет строку через системную оболочку, поэтому метасимволы в fileId или dimensions приводят к RCE.',
      exploitation:
        'Передача dimensions = "100x100; id" или "$(curl ...)" выполняет произвольный код на сервере.',
      fixCode: `const execFileAsync = promisify(execFile);
// + проверка regex для fileId (UUID/alphanum) и dimensions (^\\d{1,4}x\\d{1,4}$)
await execFileAsync('convert', [
  \`/var/uploads/\${fileId}.png\`,
  '-resize',
  dimensions,
  \`/var/thumbs/\${fileId}.png\`,
]);`,
      fixNotes:
        'Замените exec на execFile с массивом аргументов и строгой валидацией формата fileId и dimensions.',
      interviewChecklist: [
        'Указать, что child_process.exec использует /bin/sh',
        'Заменить на execFile с массивом аргументов + regex-валидацию',
      ],
    },
  },
  {
    id: 'ts-cmdi-spawn-shell-true-08',
    title: 'TypeScript (Node.js child_process.spawn): Активация флага shell: true',
    language: 'javascript',
    category: 'command-injection',
    difficulty: 'middle',
    tags: ['typescript', 'nodejs', 'spawn', 'shell-true'],
    isVulnerable: true,
    vulnerableLines: [5],
    code: `import { spawn } from 'node:child_process';

export function resolveDnsRecords(domain: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn('dig', ['+short', domain], { shell: true });
    let output = '';

    child.stdout.on('data', (chunk) => {
      output += chunk.toString();
    });

    child.on('error', reject);
    child.on('close', (code) => {
      if (code !== 0) {
        reject(new Error(\`dig exited with code \${code}\`));
        return;
      }
      resolve(output.trim());
    });
  });
}`,
    hints: [
      'Хотя аргументы переданы массивом [\'+short\', domain], посмотрите на опции spawn.',
      'Опция { shell: true } заставляет Node.js склеить массив обратно в строку для /bin/sh.',
      'Уберите { shell: true } и валидируйте domain.',
    ],
    explanation: {
      rootCause:
        'Опция { shell: true } в child_process.spawn отключает безопасную передачу массива аргументов и передаёт склеенную строку в командный интерпретатор.',
      exploitation:
        'Передача domain = "example.com; id" выполняет произвольную команду в shell.',
      fixCode: `// Проверка формата домена и удаление { shell: true }:
const child = spawn('dig', ['+short', '--', domain]);`,
      fixNotes:
        'Уберите { shell: true } (по умолчанию false) и валидируйте доменное имя по строгому регулярному выражению.',
      interviewChecklist: [
        'Заметить опасную опцию { shell: true } в spawn',
        'Убрать { shell: true } и добавить валидацию domain',
      ],
    },
  },
  {
    id: 'ts-cmdi-execsync-quotes-09',
    title: 'TypeScript (Node.js execSync): Подстановка пути в двойных кавычках',
    language: 'javascript',
    category: 'command-injection',
    difficulty: 'middle',
    tags: ['typescript', 'nodejs', 'execsync'],
    isVulnerable: true,
    vulnerableLines: [6],
    code: `import { execSync } from 'node:child_process';
import path from 'node:path';

export function getTenantStorageBytes(tenantSlug: string): number {
  const safePath = path.join('/srv/tenants', path.basename(tenantSlug));
  const raw = execSync(\`du -sb "\${safePath}"\`, { encoding: 'utf8' });
  const bytes = Number.parseInt(raw.split('\\t')[0], 10);
  return Number.isNaN(bytes) ? 0 : bytes;
}`,
    hints: [
      'Защищают ли двойные кавычки "${safePath}" в execSync от выполнения команд в POSIX-оболочке?',
      'Внутри двойных кавычек в sh/bash всё равно работают $(...), `...` и $VAR (и можно выйти через саму ").',
      'Используйте execFileSync("du", ["-sb", safePath]) или подсчёт средствами node:fs.',
    ],
    explanation: {
      rootCause:
        'Заключение аргумента в двойные кавычки внутри execSync не предотвращает раскрытие $(...) и обратных кавычек в POSIX-оболочке, а также выход через символ ".',
      exploitation:
        'Передача tenantSlug = "$(id)" (или с кавычкой) в имени приводит к выполнению команды внутри du -sb "/srv/tenants/$(id)".',
      fixCode: `const raw = execFileSync('du', ['-sb', safePath], { encoding: 'utf8' });`,
      fixNotes:
        'Замените execSync на execFileSync("du", ["-sb", safePath]) или рекурсивный обход средствами node:fs.',
      interviewChecklist: [
        'Знать, что двойные кавычки в shell не блокируют $() и ``',
        'Заменить execSync на execFileSync с массивом аргументов',
      ],
    },
  },
  {
    id: 'java-cmdi-runtime-sh-10',
    title: 'Java (Runtime.getRuntime().exec): Явный запуск /bin/sh -c',
    language: 'java',
    category: 'command-injection',
    difficulty: 'junior',
    tags: ['java', 'runtime-exec', 'sh'],
    isVulnerable: true,
    vulnerableLines: [11, 12],
    code: `package com.marketplace.network;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.stream.Collectors;

public class DnsLookupService {

    public String lookupHost(String hostname) throws Exception {
        String[] cmd = {"/bin/sh", "-c", "nslookup " + hostname};
        Process process = Runtime.getRuntime().exec(cmd);

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String result = reader.lines().collect(Collectors.joining("\\n"));
            process.waitFor();
            return result;
        }
    }
}`,
    hints: [
      'Передача массива строк в Runtime.exec обычно безопасна, но что именно в первом элементе массива?',
      'Массив запускает "/bin/sh" "-c" с конкатенированной строкой "nslookup " + hostname.',
      'Запускайте ProcessBuilder("nslookup", hostname) напрямую без /bin/sh.',
    ],
    explanation: {
      rootCause:
        'Явный запуск /bin/sh -c с конкатенацией hostname позволяет метасимволам разорвать команду nslookup и выполнить произвольный код.',
      exploitation:
        'Передача hostname = "example.com; id" выполняет команду id на сервере.',
      fixCode: `// После валидации hostname:
Process process = new ProcessBuilder("nslookup", hostname).start();`,
      fixNotes:
        'Уберите /bin/sh -c и запускайте процесс напрямую через new ProcessBuilder("nslookup", hostname) после валидации формата hostname.',
      interviewChecklist: [
        'Заметить /bin/sh -c внутри массива cmd',
        'Заменить на new ProcessBuilder("nslookup", hostname) + валидация',
      ],
    },
  },
  {
    id: 'java-cmdi-processbuilder-bash-11',
    title: 'Java (ProcessBuilder): Выход за пределы одинарных кавычек в bash -c',
    language: 'java',
    category: 'command-injection',
    difficulty: 'middle',
    tags: ['java', 'processbuilder', 'bash'],
    isVulnerable: true,
    vulnerableLines: [10, 11, 12],
    code: `package com.marketplace.audit;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;

public class AuditLogSearch {

    public String searchPattern(String needle) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(
                "bash",
                "-c",
                "grep -F '" + needle + "' /var/log/marketplace/security.log"
        );
        pb.redirectErrorStream(true);
        Process process = pb.start();

        try (InputStream is = process.getInputStream()) {
            String output = new String(is.readAllBytes(), StandardCharsets.UTF_8);
            process.waitFor();
            return output;
        }
    }
}`,
    hints: [
      'Использование ProcessBuilder и одинарных кавычек внутри bash -c не спасает от символа \'.',
      'Одинарная кавычка в needle закрывает строковый литерал в bash -c.',
      'Запускайте grep напрямую через ProcessBuilder("grep", "-F", "--", needle, ...).',
    ],
    explanation: {
      rootCause:
        'Наличие одинарной кавычки (\') в параметре needle закрывает кавычки внутри аргумента bash -c и открывает выполнение произвольных инструкций оболочки.',
      exploitation:
        'Передача needle = "\'; id; #" приводит к выполнению команды id.',
      fixCode: `ProcessBuilder pb = new ProcessBuilder(
        "grep", "-F", "--", needle, "/var/log/marketplace/security.log"
);`,
      fixNotes:
        'Оформляйте вызов grep напрямую без bash -c с разделителем -- перед пользовательским паттерном needle.',
      interviewChecklist: [
        'Показать выход из одинарных кавычек в bash -c через \'',
        'Убрать bash -c и использовать ProcessBuilder("grep", "-F", "--", needle, ...)',
      ],
    },
  },
  {
    id: 'java-cmdi-runtime-exec-string-12',
    title: 'Java (Runtime.getRuntime().exec(String)): Разбиение единой строки по пробелам',
    language: 'java',
    category: 'command-injection',
    difficulty: 'middle',
    tags: ['java', 'runtime-exec', 'argument-injection'],
    isVulnerable: true,
    vulnerableLines: [8, 9],
    code: `package com.marketplace.media;

import java.io.IOException;

public class MetadataStripper {

    public int stripExif(String uploadedFileName) throws IOException, InterruptedException {
        String command = "exiftool -overwrite_original -all= /var/uploads/" + uploadedFileName;
        Process process = Runtime.getRuntime().exec(command);
        return process.waitFor();
    }
}`,
    hints: [
      'В Java перегрузка Runtime.exec(String) не запускает /bin/sh, но как она парсит переданную строку?',
      'Runtime.exec(String) делит строку через StringTokenizer по пробельным символам (игнорируя кавычки).',
      'Через пробелы в uploadedFileName можно передать дополнительные аргументы и пути к другим файлам (а также возможен Path Traversal).',
    ],
    explanation: {
      rootCause:
        'Перегрузка Runtime.exec(String) разбивает строку по пробелам без учёта кавычек, позволяя через пробелы внедрять дополнительные аргументы утилиты exiftool.',
      exploitation:
        'Передача uploadedFileName = "a.jpg /etc/secret.jpg" заставляет exiftool обработать произвольные файлы (а для других утилит — передать опасные флаги).',
      fixCode: `// Проверка имени файла (без .. и /), затем ProcessBuilder с массивом:
Process process = new ProcessBuilder(
        "exiftool", "-overwrite_original", "-all=", "--", safePath.toString()
).start();`,
      fixNotes:
        'Используйте ProcessBuilder с явным разделением аргументов и проверкой пути файла (Path.normalize + startsWith).',
      interviewChecklist: [
        'Пояснить особенность Runtime.exec(String) (StringTokenizer по пробелам)',
        'Заменить на ProcessBuilder с массивом аргументов и валидацией пути',
      ],
    },
  },
]

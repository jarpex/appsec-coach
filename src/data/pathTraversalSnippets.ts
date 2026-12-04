import type { Snippet } from '../types/domain'

export const PATH_TRAVERSAL_SNIPPETS: Snippet[] = [
  {
    id: 'go-path-filepath-join-01',
    title: 'Go (net/http): Прямая склейка пути через filepath.Join при скачивании вложений',
    language: 'go',
    category: 'path-traversal',
    difficulty: 'junior',
    tags: ['go', 'net/http', 'filepath'],
    isVulnerable: true,
    vulnerableLines: [19, 20],
    code: `package handlers

import (
	"net/http"
	"path/filepath"
)

type AttachmentHandler struct {
	storageDir string
}

func (h *AttachmentHandler) Download(w http.ResponseWriter, r *http.Request) {
	fileName := r.URL.Query().Get("name")
	if fileName == "" {
		http.Error(w, "missing file name", http.StatusBadRequest)
		return
	}

	fullPath := filepath.Join(h.storageDir, fileName)
	http.ServeFile(w, r, fullPath)
}`,
    hints: [
      'Ограничивает ли filepath.Join(base, userInput) результирующий путь границами base?',
      'filepath.Join вызывает filepath.Clean, который сворачивает ../ и позволяет выйти из h.storageDir.',
      'Передача ?name=../../etc/passwd отдаст произвольный файл через http.ServeFile.',
    ],
    explanation: {
      rootCause:
        'filepath.Join автоматически вызывает filepath.Clean, но не ограничивает итоговый путь пределами первого аргумента (h.storageDir).',
      exploitation:
        'Передача ?name=../../etc/passwd в параметре name выходит за границы storageDir, и http.ServeFile отдаёт системные или конфигурационные файлы.',
      fixCode: `// Go 1.24+:
root, err := os.OpenRoot(h.storageDir)
// или проверка через filepath.Rel:
rel, err := filepath.Rel(cleanBase, fullPath)
if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
	http.Error(w, "forbidden", http.StatusForbidden)
	return
}`,
      fixNotes:
        'Используйте os.OpenRoot (Go 1.24+, также защищает от симлинков) или проверяйте границы через filepath.Rel / strings.HasPrefix(fullPath, cleanBase + string(os.PathSeparator)).',
      interviewChecklist: [
        'Понимать, что filepath.Join не защищает от ../',
        'Предложить os.OpenRoot (Go 1.24+) или проверку через filepath.Rel / HasPrefix с разделителем',
      ],
    },
  },
  {
    id: 'go-path-prefix-separator-02',
    title: 'Go (net/http): Обход проверки префикса из-за отсутствия разделителя директории',
    language: 'go',
    category: 'path-traversal',
    difficulty: 'middle',
    tags: ['go', 'net/http', 'hasprefix'],
    isVulnerable: true,
    vulnerableLines: [15, 17],
    code: `package export

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func ServeReport(baseDir string) http.HandlerFunc {
	cleanBase := filepath.Clean(baseDir)

	return func(w http.ResponseWriter, r *http.Request) {
		relName := r.URL.Query().Get("report")
		target := filepath.Join(cleanBase, relName)

		if !strings.HasPrefix(target, cleanBase) {
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}

		data, err := os.ReadFile(target)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}

		w.Write(data)
	}
}`,
    hints: [
      'Проверка strings.HasPrefix(target, cleanBase) уже есть. В чём подвох?',
      'Что хранится в cleanBase? У filepath.Clean("/var/data/reports") нет слеша на конце.',
      'Путь ../reports_private/finance.csv превратится в /var/data/reports_private/finance.csv и пройдёт HasPrefix!',
    ],
    explanation: {
      rootCause:
        'filepath.Clean удаляет завершающий слеш, поэтому strings.HasPrefix(target, cleanBase) пропускает доступ к соседним директориям с общим префиксом (sibling directory bypass).',
      exploitation:
        'Если baseDir = "/var/data/reports", передача ?report=../reports_private/finance.csv даёт "/var/data/reports_private/finance.csv", что начинается с "/var/data/reports".',
      fixCode: `if !strings.HasPrefix(target, cleanBase+string(os.PathSeparator)) {
	http.Error(w, "access denied", http.StatusForbidden)
	return
}`,
      fixNotes:
        'Добавляйте разделитель os.PathSeparator при сравнении префикса: cleanBase + string(os.PathSeparator) (и при необходимости EvalSymlinks).',
      interviewChecklist: [
        'Найти sibling-directory bypass при отсутствии os.PathSeparator в HasPrefix',
        'Привести конкретный пример с ../reports_private/...',
        'Добавить + string(os.PathSeparator) к cleanBase',
      ],
    },
  },
  {
    id: 'go-path-zip-slip-03',
    title: 'Go (archive/zip): Классический Zip Slip при распаковке загруженного архива',
    language: 'go',
    category: 'path-traversal',
    difficulty: 'junior',
    tags: ['go', 'archive/zip', 'zip-slip'],
    isVulnerable: true,
    vulnerableLines: [18, 36],
    code: `package importer

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
)

func ExtractBundle(zipPath string, destDir string) error {
	reader, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer reader.Close()

	for _, f := range reader.File {
		targetPath := filepath.Join(destDir, f.Name)

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(targetPath, 0o750); err != nil {
				return err
			}
			continue
		}

		if err := os.MkdirAll(filepath.Dir(targetPath), 0o750); err != nil {
			return err
		}

		in, err := f.Open()
		if err != nil {
			return err
		}

		out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
		if err != nil {
			in.Close()
			return err
		}

		_, copyErr := io.Copy(out, in)
		in.Close()
		out.Close()
		if copyErr != nil {
			return copyErr
		}
	}
	return nil
}`,
    hints: [
      'Откуда берётся f.Name при чтении ZIP-архива?',
      'f.Name контролируется создателем архива и может содержать ../../.',
      'filepath.Join(destDir, f.Name) без проверки границ позволяет перезаписывать файлы вне destDir (Zip Slip).',
    ],
    explanation: {
      rootCause:
        'Имена записей f.Name внутри ZIP-архива полностью контролируются отправителем и могут содержать ../. filepath.Join сворачивает их и разрешает запись вне destDir.',
      exploitation:
        'Загрузка архива с записью ../../../etc/cron.d/pwn или ../../templates/index.html перезаписывает произвольные файлы на сервере.',
      fixCode: `cleanDest := filepath.Clean(destDir) + string(os.PathSeparator)
targetPath := filepath.Join(destDir, f.Name)
if !strings.HasPrefix(targetPath, cleanDest) {
	return fmt.Errorf("illegal file path: %s", f.Name)
}`,
      fixNotes:
        'До вызова os.MkdirAll и os.OpenFile проверяйте, что targetPath начинается с filepath.Clean(destDir) + string(os.PathSeparator).',
      interviewChecklist: [
        'Распознать Zip Slip через невалидированный f.Name',
        'Указать на произвольную перезапись файлов на сервере',
        'Добавить проверку префикса с os.PathSeparator до MkdirAll/OpenFile',
      ],
    },
  },
  {
    id: 'go-path-tar-symlink-04',
    title: 'Go (archive/tar): Выход за пределы директории через символическую ссылку в архиве',
    language: 'go',
    category: 'path-traversal',
    difficulty: 'senior',
    tags: ['go', 'archive/tar', 'symlink'],
    isVulnerable: true,
    vulnerableLines: [35, 36],
    code: `package unpacker

import (
	"archive/tar"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func ExtractTar(r io.Reader, destDir string) error {
	cleanDest := filepath.Clean(destDir) + string(os.PathSeparator)
	tr := tar.NewReader(r)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}

		target := filepath.Join(destDir, hdr.Name)
		if !strings.HasPrefix(target, cleanDest) {
			return errors.New("illegal file path in archive")
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return err
			}
		case tar.TypeReg:
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(f, tr)
			f.Close()
			if copyErr != nil {
				return copyErr
			}
		}
	}
	return nil
}`,
    hints: [
      'Строковая проверка strings.HasPrefix(target, cleanDest) здесь с разделителем и сделана правильно. Где слабое место?',
      'Посмотрите на типы записей (hdr.Typeflag), которые разрешает распаковщик.',
      'Сначала архив создаёт tar.TypeSymlink sub -> /etc, а затем обычный файл sub/cron.d/backdoor — лексически путь внутри destDir, но запись идёт в /etc!',
    ],
    explanation: {
      rootCause:
        'Лексическая проверка target не учитывает символические ссылки, создаваемые внутри самого архива через tar.TypeSymlink с произвольным hdr.Linkname.',
      exploitation:
        '1) Первая запись архива: symlink sub -> /etc (hdr.Name = "sub", внутри destDir). 2) Вторая запись: обычный файл "sub/cron.d/backdoor" проходит HasPrefix, но os.OpenFile пишет в /etc/cron.d/backdoor.',
      fixCode: `case tar.TypeSymlink, tar.TypeLink:
	return errors.New("symlinks and hardlinks are not allowed in archive")`,
      fixNotes:
        'При распаковке недоверенных tar-архивов запрещайте tar.TypeSymlink и tar.TypeLink (или используйте os.OpenRoot в Go 1.24+ / проверяйте реальный путь родителя через filepath.EvalSymlinks).',
      interviewChecklist: [
        'Показать двухшаговую symlink-атаку внутри tar-архива',
        'Объяснить, почему лексический filepath.Clean + HasPrefix не спасает от симлинков',
        'Запретить tar.TypeSymlink/TypeLink или использовать os.OpenRoot',
      ],
    },
  },
  {
    id: 'php-path-str-replace-05',
    title: 'PHP: Однократное удаление ../ через str_replace',
    language: 'php',
    category: 'path-traversal',
    difficulty: 'junior',
    tags: ['php', 'str_replace'],
    isVulnerable: true,
    vulnerableLines: [8, 9],
    code: `<?php

declare(strict_types=1);

$baseDir = '/var/www/storage/invoices';
$requested = (string) ($_GET['file'] ?? '');

$sanitized = str_replace(['../', '..\\\\'], '', $requested);
$fullPath = $baseDir . '/' . $sanitized;

if (!is_file($fullPath)) {
    http_response_code(404);
    exit('Invoice not found');
}

header('Content-Type: application/pdf');
readfile($fullPath);`,
    hints: [
      'Как работает str_replace в PHP — рекурсивно или за один проход?',
      'Что останется от строки ....//....//etc/passwd после однократного удаления ../ ?',
      'Используйте realpath() и проверяйте префикс вместо строковой санитизации.',
    ],
    explanation: {
      rootCause:
        'str_replace выполняет однократный проход по строке и не перепроверяет результат после удаления найденных подстрок.',
      exploitation:
        'Передача ?file=....//....//etc/passwd после удаления внутренних ../ схлопывается в ../../etc/passwd.',
      fixCode: `$realBase = realpath($baseDir);
$realTarget = realpath($baseDir . DIRECTORY_SEPARATOR . $requested);
if ($realBase === false || $realTarget === false || !str_starts_with($realTarget, $realBase . DIRECTORY_SEPARATOR)) {
    http_response_code(403);
    exit('Forbidden');
}`,
      fixNotes:
        'Вместо blacklist-санитизации строк резолвите канонический путь через realpath() и проверяйте префикс с DIRECTORY_SEPARATOR.',
      interviewChecklist: [
        'Показать обход ....// -> ../ при однократном str_replace',
        'Заменить санитизацию на realpath() + str_starts_with с DIRECTORY_SEPARATOR',
      ],
    },
  },
  {
    id: 'php-path-realpath-prefix-06',
    title: 'PHP: Обход проверки realpath() для соседней директории с общим префиксом',
    language: 'php',
    category: 'path-traversal',
    difficulty: 'middle',
    tags: ['php', 'realpath', 'prefix-bypass'],
    isVulnerable: true,
    vulnerableLines: [11],
    code: `<?php

declare(strict_types=1);

function downloadDocument(string $relativePath): void
{
    $baseDir = '/srv/app/public_docs';
    $realBase = realpath($baseDir);
    $realTarget = realpath($baseDir . '/' . $relativePath);

    if ($realBase === false || $realTarget === false || !str_starts_with($realTarget, $realBase)) {
        http_response_code(403);
        exit('Forbidden');
    }

    header('Content-Type: application/octet-stream');
    readfile($realTarget);
}`,
    hints: [
      'realpath() честно возвращает канонический путь. Но что именно возвращает realpath("/srv/app/public_docs")?',
      'В конце $realBase нет DIRECTORY_SEPARATOR.',
      'Путь ../public_docs_internal/keys.json проходит str_starts_with($realTarget, $realBase).',
    ],
    explanation: {
      rootCause:
        'realpath($baseDir) возвращает путь без завершающего слеша, поэтому str_starts_with($realTarget, $realBase) возвращает true для любого соседнего каталога с префиксом public_docs.',
      exploitation:
        'Передача ../public_docs_internal/keys.json даёт /srv/app/public_docs_internal/keys.json, что начинается с /srv/app/public_docs.',
      fixCode: `if ($realBase === false || $realTarget === false || !str_starts_with($realTarget, $realBase . DIRECTORY_SEPARATOR)) {
    http_response_code(403);
    exit('Forbidden');
}`,
      fixNotes:
        'Всегда добавляйте DIRECTORY_SEPARATOR к базовому каноническому пути: $realBase . DIRECTORY_SEPARATOR.',
      interviewChecklist: [
        'Найти sibling-directory bypass в str_starts_with($realTarget, $realBase)',
        'Добавить . DIRECTORY_SEPARATOR к $realBase',
      ],
    },
  },
  {
    id: 'php-path-ziparchive-07',
    title: 'PHP (ZipArchive): Ручная распаковка элементов архива без валидации имени файла',
    language: 'php',
    category: 'path-traversal',
    difficulty: 'middle',
    tags: ['php', 'ziparchive', 'zip-slip'],
    isVulnerable: true,
    vulnerableLines: [24, 30],
    code: `<?php

declare(strict_types=1);

function unpackTemplateArchive(string $archiveFile, string $targetDir): void
{
    $zip = new ZipArchive();
    if ($zip->open($archiveFile) !== true) {
        throw new RuntimeException('Cannot open archive');
    }

    $realTargetDir = realpath($targetDir);
    if ($realTargetDir === false) {
        $zip->close();
        throw new RuntimeException('Target directory does not exist');
    }

    for ($i = 0; $i < $zip->numFiles; $i++) {
        $entryName = $zip->getNameIndex($i);
        if (str_ends_with($entryName, '/')) {
            continue;
        }

        $destination = $realTargetDir . DIRECTORY_SEPARATOR . $entryName;
        $dir = dirname($destination);
        if (!is_dir($dir)) {
            mkdir($dir, 0750, true);
        }

        file_put_contents($destination, $zip->getFromIndex($i));
    }

    $zip->close();
}`,
    hints: [
      'Что может содержаться в $entryName = $zip->getNameIndex($i)?',
      'При ручной записи через file_put_contents PHP не проверяет ../ в имени файла архива.',
      'Запись ../../public/shell.php выйдет за пределы $realTargetDir.',
    ],
    explanation: {
      rootCause:
        'При ручном обходе ZipArchive через getNameIndex($i) и записи через file_put_contents имя записи не валидируется на выход за пределы $realTargetDir.',
      exploitation:
        'Архив с записью ../../public/shell.php записывает веб-шелл непосредственно в корень веб-сервера (RCE).',
      fixCode: `// Проверяйте имя до создания директорий и записи:
// Запретите '..' сегменты или проверьте realpath(dirname($destination)) после создания/нормализации
if (str_contains($entryName, '..') || str_starts_with($entryName, '/')) {
    throw new RuntimeException('Illegal entry name');
}
// + после создания директории: str_starts_with(realpath(dirname($destination)) . DIRECTORY_SEPARATOR, $realTargetDir . DIRECTORY_SEPARATOR)`,
      fixNotes:
        'Проверяйте канонический путь родительской директории через realpath(dirname($destination)) на строгое вхождение в $realTargetDir . DIRECTORY_SEPARATOR до записи файла.',
      interviewChecklist: [
        'Распознать Zip Slip при ручной распаковке через getNameIndex + file_put_contents',
        'Показать запись PHP-шелла в веб-рут',
        'Проверять границы пути относительно $realTargetDir . DIRECTORY_SEPARATOR',
      ],
    },
  },
  {
    id: 'ts-path-join-startswith-08',
    title: 'TypeScript (Express): Склейка через path.join и проверка startsWith без разделителя',
    language: 'javascript',
    category: 'path-traversal',
    difficulty: 'middle',
    tags: ['typescript', 'nodejs', 'express', 'path.join'],
    isVulnerable: true,
    vulnerableLines: [9, 11],
    code: `import path from 'node:path';
import fs from 'node:fs';
import { Request, Response } from 'express';

const TEMPLATES_DIR = path.resolve('/opt/service/templates');

export function getTemplate(req: Request, res: Response) {
  const name = String(req.query.name || '');
  const resolvedPath = path.join(TEMPLATES_DIR, name);

  if (!resolvedPath.startsWith(TEMPLATES_DIR)) {
    return res.status(403).json({ error: 'Invalid template path' });
  }

  if (!fs.existsSync(resolvedPath)) {
    return res.status(404).json({ error: 'Template not found' });
  }

  return res.sendFile(resolvedPath);
}`,
    hints: [
      'TEMPLATES_DIR равен /opt/service/templates (без слеша на конце).',
      'Что вернёт resolvedPath.startsWith(TEMPLATES_DIR) для ?name=../templates_secret/config.yaml?',
      'Используйте TEMPLATES_DIR + path.sep или path.relative().',
    ],
    explanation: {
      rootCause:
        'path.resolve("/opt/service/templates") не имеет завершающего разделителя, поэтому startsWith(TEMPLATES_DIR) пропускает соседние директории с общим префиксом.',
      exploitation:
        'Запрос ?name=../templates_secret/config.yaml даёт /opt/service/templates_secret/config.yaml и проходит проверку startsWith.',
      fixCode: `if (!resolvedPath.startsWith(TEMPLATES_DIR + path.sep)) {
  return res.status(403).json({ error: 'Invalid template path' });
}`,
      fixNotes:
        'Сравнивайте префикс с TEMPLATES_DIR + path.sep (либо проверяйте path.relative(TEMPLATES_DIR, resolvedPath) на отсутствие ".." и !path.isAbsolute).',
      interviewChecklist: [
        'Найти sibling-directory bypass в startsWith(TEMPLATES_DIR)',
        'Добавить + path.sep (или использовать path.relative)',
      ],
    },
  },
  {
    id: 'ts-path-resolve-leading-slash-09',
    title: 'TypeScript (Node.js): Подмена корневого пути при передаче ведущего слеша в path.resolve',
    language: 'javascript',
    category: 'path-traversal',
    difficulty: 'middle',
    tags: ['typescript', 'nodejs', 'path.resolve'],
    isVulnerable: true,
    vulnerableLines: [9, 13],
    code: `import path from 'node:path';
import fs from 'node:fs/promises';
import { Request, Response } from 'express';

const UPLOADS_ROOT = '/var/app/user_uploads';

export async function deleteUploadedFile(req: Request, res: Response) {
  const filename = req.body?.filename;
  if (typeof filename !== 'string' || filename.includes('..')) {
    return res.status(400).json({ error: 'Invalid filename' });
  }

  const targetFile = path.resolve(UPLOADS_ROOT, filename);
  await fs.unlink(targetFile);

  return res.status(204).send();
}`,
    hints: [
      'Проверка filename.includes("..") блокирует .., но как работает path.resolve(base, arg)?',
      'Если второй аргумент начинается с /, path.resolve отбрасывает первый аргумент!',
      'Передача filename = "/var/app/config/prod.env" приведёт к удалению конфигурационного файла.',
    ],
    explanation: {
      rootCause:
        'Фильтрация ".." не учитывает поведение path.resolve(): при передаче абсолютного пути (начинающегося с /) в качестве второго аргумента первый аргумент UPLOADS_ROOT полностью игнорируется.',
      exploitation:
        'Атакующий передаёт {"filename": "/var/app/config/prod.env"} и удаляет произвольный файл на сервере через fs.unlink.',
      fixCode: `const targetFile = path.resolve(UPLOADS_ROOT, filename);
if (!targetFile.startsWith(UPLOADS_ROOT + path.sep)) {
  return res.status(403).json({ error: 'Forbidden path' });
}`,
      fixNotes:
        'После path.resolve всегда проверяйте принадлежность результата к UPLOADS_ROOT + path.sep (не полагайтесь на проверку подстроки "..").',
      interviewChecklist: [
        'Знать особенность path.resolve() при аргументе с ведущим /',
        'Показать, что проверка includes("..") не спасает',
        'Проверять результат path.resolve на startsWith(UPLOADS_ROOT + path.sep)',
      ],
    },
  },
  {
    id: 'ts-path-yauzl-zipslip-10',
    title: 'TypeScript (Node.js + yauzl): Zip Slip при потоковой распаковке архива',
    language: 'javascript',
    category: 'path-traversal',
    difficulty: 'middle',
    tags: ['typescript', 'nodejs', 'yauzl', 'zip-slip'],
    isVulnerable: true,
    vulnerableLines: [12, 24],
    code: `import fs from 'node:fs';
import path from 'node:path';
import yauzl from 'yauzl';

export function extractZipArchive(zipFilePath: string, outputDir: string): Promise<void> {
  return new Promise((resolve, reject) => {
    yauzl.open(zipFilePath, { lazyEntries: true }, (err, zipfile) => {
      if (err || !zipfile) return reject(err);

      zipfile.readEntry();
      zipfile.on('entry', (entry) => {
        const destPath = path.join(outputDir, entry.fileName);

        if (/\\/$/.test(entry.fileName)) {
          fs.mkdirSync(destPath, { recursive: true });
          zipfile.readEntry();
          return;
        }

        fs.mkdirSync(path.dirname(destPath), { recursive: true });
        zipfile.openReadStream(entry, (streamErr, readStream) => {
          if (streamErr || !readStream) return reject(streamErr);

          const writeStream = fs.createWriteStream(destPath);
          readStream.pipe(writeStream);
          writeStream.on('close', () => zipfile.readEntry());
        });
      });

      zipfile.on('end', () => resolve());
      zipfile.on('error', reject);
    });
  });
}`,
    hints: [
      'Проверяет ли потоковая библиотека yauzl имена файлов entry.fileName на ../ ?',
      'path.join(outputDir, entry.fileName) сворачивает ../ и может выйти за пределы outputDir.',
      'До создания директорий и writeStream нужна проверка resolve(destPath).startsWith(resolve(outputDir) + path.sep).',
    ],
    explanation: {
      rootCause:
        'yauzl отдаёт entry.fileName без очистки, а path.join(outputDir, entry.fileName) позволяет через ../ перезаписать файлы за пределами outputDir.',
      exploitation:
        'Архив с записью ../../../app/package.json или .env перезаписывает файлы приложения при распаковке.',
      fixCode: `const root = path.resolve(outputDir) + path.sep;
const resolvedDest = path.resolve(outputDir, entry.fileName);
if (!resolvedDest.startsWith(root)) {
  return reject(new Error(\`Zip Slip detected: \${entry.fileName}\`));
}`,
      fixNotes:
        'Вычисляйте root = path.resolve(outputDir) + path.sep и проверяйте path.resolve(outputDir, entry.fileName).startsWith(root) до любых операций с ФС.',
      interviewChecklist: [
        'Распознать Zip Slip в потоковой распаковке yauzl',
        'Добавить проверку path.resolve(...).startsWith(root + path.sep) до mkdirSync/createWriteStream',
      ],
    },
  },
  {
    id: 'java-path-nio-normalize-11',
    title: 'Java (java.nio.file.Path): Вызов resolve().normalize() без проверки префикса',
    language: 'java',
    category: 'path-traversal',
    difficulty: 'junior',
    tags: ['java', 'spring-boot', 'nio'],
    isVulnerable: true,
    vulnerableLines: [19, 25],
    code: `package com.marketplace.files;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class StaticManualController {

    private final Path manualsRoot = Paths.get("/opt/marketplace/manuals").toAbsolutePath().normalize();

    @GetMapping("/api/v1/manuals")
    public ResponseEntity<byte[]> readManual(@RequestParam String doc) throws IOException {
        Path targetPath = manualsRoot.resolve(doc).normalize();

        if (!Files.exists(targetPath) || Files.isDirectory(targetPath)) {
            return ResponseEntity.notFound().build();
        }

        return ResponseEntity.ok(Files.readAllBytes(targetPath));
    }
}`,
    hints: [
      'Запрещает ли .normalize() выход пути за пределы manualsRoot?',
      'normalize() только убирает лишние . и .., но не проверяет границы (а при doc = "/etc/passwd" resolve вообще возвращает /etc/passwd).',
      'После normalize() нужна проверка targetPath.startsWith(manualsRoot).',
    ],
    explanation: {
      rootCause:
        'Вызов manualsRoot.resolve(doc).normalize() сворачивает .. и принимает абсолютный путь в doc, но не проверяет, остался ли targetPath внутри manualsRoot.',
      exploitation:
        'Передача ?doc=../../../etc/passwd или ?doc=/etc/passwd читает произвольные файлы с сервера.',
      fixCode: `Path targetPath = manualsRoot.resolve(doc).normalize();
if (!targetPath.startsWith(manualsRoot)) {
    return ResponseEntity.status(403).build();
}`,
      fixNotes:
        'Добавьте проверку !targetPath.startsWith(manualsRoot) после normalize(). В Java NIO Path.startsWith(Path) сравнивает сегменты целиком и устойчив к sibling-directory обходу.',
      interviewChecklist: [
        'Понимать, что normalize() не проверяет выход за пределы корня',
        'Упомянуть, что Path.startsWith(Path) в Java NIO безопаснее String.startsWith',
      ],
    },
  },
  {
    id: 'java-path-zip-canonical-12',
    title: 'Java (ZipInputStream): Zip Slip с неполной проверкой getCanonicalPath()',
    language: 'java',
    category: 'path-traversal',
    difficulty: 'middle',
    tags: ['java', 'zipinputstream', 'zip-slip'],
    isVulnerable: true,
    vulnerableLines: [21],
    code: `package com.marketplace.archive;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class ArchiveImporter {

    public void unzip(InputStream rawStream, File targetDirectory) throws IOException {
        String canonicalDestDir = targetDirectory.getCanonicalPath();

        try (ZipInputStream zis = new ZipInputStream(rawStream)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                File outFile = new File(targetDirectory, entry.getName());
                String canonicalOutFile = outFile.getCanonicalPath();

                if (!canonicalOutFile.startsWith(canonicalDestDir)) {
                    throw new SecurityException("Entry is outside of the target dir: " + entry.getName());
                }

                if (entry.isDirectory()) {
                    outFile.mkdirs();
                } else {
                    outFile.getParentFile().mkdirs();
                    try (FileOutputStream fos = new FileOutputStream(outFile)) {
                        zis.transferTo(fos);
                    }
                }
            }
        }
    }
}`,
    hints: [
      'Проверка getCanonicalPath() + startsWith здесь уже есть. В чём тонкая ошибка?',
      'String canonicalDestDir не содержит File.separator на конце.',
      'Запись ../extract_evil/file.txt при targetDirectory = /tmp/extract пройдёт startsWith(canonicalDestDir).',
    ],
    explanation: {
      rootCause:
        'File.getCanonicalPath() возвращает строку без завершающего разделителя, поэтому String.startsWith(canonicalDestDir) допускает распаковку в соседнюю директорию с тем же префиксом.',
      exploitation:
        'При targetDirectory = /tmp/extract запись ../extract_evil/file.txt даёт /tmp/extract_evil/file.txt и обходит проверку startsWith.',
      fixCode: `if (!canonicalOutFile.startsWith(canonicalDestDir + File.separator)) {
    throw new SecurityException("Entry is outside of the target dir: " + entry.getName());
}`,
      fixNotes:
        'Добавляйте File.separator при строковом сравнении: canonicalOutFile.startsWith(canonicalDestDir + File.separator) (либо используйте java.nio.file.Path.startsWith(Path)).',
      interviewChecklist: [
        'Заметить отсутствие File.separator в canonicalOutFile.startsWith(canonicalDestDir)',
        'Привести пример sibling-directory bypass',
        'Добавить + File.separator или перейти на NIO Path.startsWith(Path)',
      ],
    },
  },
]

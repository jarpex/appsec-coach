import type { Snippet } from '../types/domain'

export const DESERIALIZATION_SNIPPETS: Snippet[] = [
  {
    id: 'php-deser-cookie-unserialize-01',
    title: 'PHP: Десериализация состояния корзины из cookie через unserialize()',
    language: 'php',
    category: 'deserialization',
    difficulty: 'junior',
    tags: ['php', 'unserialize', 'pop-chain'],
    isVulnerable: true,
    vulnerableLines: [16],
    code: `<?php

declare(strict_types=1);

function loadUserCart(): array
{
    if (empty($_COOKIE['cart_state'])) {
        return [];
    }

    $decoded = base64_decode((string) $_COOKIE['cart_state'], true);
    if ($decoded === false) {
        return [];
    }

    $cart = unserialize($decoded);
    return is_array($cart) ? $cart : [];
}`,
    hints: [
      'Защищает ли проверка is_array($cart) после unserialize($decoded)?',
      'Магические методы (__destruct, __wakeup) срабатывают внутри unserialize() ещё до возврата значения.',
      'Используйте json_decode($decoded, true) и HMAC-подпись для клиентских cookie.',
    ],
    explanation: {
      rootCause:
        'Передача данных из $_COOKIE в unserialize() без ограничений позволяет инстанцировать произвольные классы и запускать POP-цепочки (__destruct, __wakeup) ещё до проверки is_array($cart).',
      exploitation:
        'Атакующий подбирает POP-цепочку из классов приложения или Composer-зависимостей, кодирует её в base64 и передаёт в cookie cart_state для RCE или удаления файлов.',
      fixCode: `$cart = json_decode($decoded, true, 512, JSON_THROW_ON_ERROR);
return is_array($cart) ? $cart : [];
// + проверка HMAC-подписи cookie (hash_hmac + hash_equals)`,
      fixNotes:
        'Используйте json_decode() вместо unserialize() и подписывайте клиентское состояние с помощью HMAC.',
      interviewChecklist: [
        'Объяснить, что проверка is_array() после unserialize() не спасает (__destruct/__wakeup срабатывают раньше)',
        'Упомянуть POP-цепочки (Property-Oriented Programming)',
        'Заменить на json_decode() + HMAC-подпись',
      ],
    },
  },
  {
    id: 'php-deser-laravel-preset-02',
    title: 'PHP (Laravel): Восстановление сохраненных фильтров поиска из запроса',
    language: 'php',
    category: 'deserialization',
    difficulty: 'junior',
    tags: ['php', 'laravel', 'unserialize'],
    isVulnerable: true,
    vulnerableLines: [20],
    code: `<?php

namespace App\\Http\\Controllers\\Api;

use App\\Http\\Controllers\\Controller;
use Illuminate\\Http\\JsonResponse;
use Illuminate\\Http\\Request;

class SearchPresetController extends Controller
{
    public function apply(Request $request): JsonResponse
    {
        $encoded = (string) $request->input('preset', '');
        $binary = base64_decode($encoded, true);

        if ($binary === false) {
            return response()->json(['error' => 'Invalid preset encoding'], 400);
        }

        $filters = unserialize($binary);
        if (!is_array($filters)) {
            return response()->json(['error' => 'Corrupted preset'], 400);
        }

        return response()->json(['applied' => $filters]);
    }
}`,
    hints: [
      'В Laravel / Symfony в vendor/ уже есть десятки готовых гаджет-классов.',
      'Вызов unserialize($binary) на данных из запроса $request->input("preset") ведёт к RCE.',
      'Замените unserialize на json_decode($binary, true) + валидацию через Laravel Validator.',
    ],
    explanation: {
      rootCause:
        'Вызов нативного unserialize() на пользовательском вводе в фреймворках с большим количеством зависимостей (Laravel/Symfony) открывает прямой путь к готовым POP-цепочкам.',
      exploitation:
        'Генерация пейлоада (например, через phpggc для Laravel) и передача его в base64-параметре preset приводит к RCE.',
      fixCode: `$filters = json_decode($binary, true);
if (!is_array($filters)) {
    return response()->json(['error' => 'Corrupted preset'], 400);
}
// + валидация структуры $filters через Validator::make(...)`,
      fixNotes:
        'Используйте json_decode($binary, true) с последующей валидацией полей через Laravel Validator.',
      interviewChecklist: [
        'Отметить наличие готовых гаджет-цепочек в зависимостях Laravel/Symfony',
        'Заменить unserialize() на json_decode() + Validator',
      ],
    },
  },
  {
    id: 'php-deser-phar-wrapper-03',
    title: 'PHP: Десериализация через обертку phar:// при проверке существования файла',
    language: 'php',
    category: 'deserialization',
    difficulty: 'senior',
    tags: ['php', 'phar', 'unserialize'],
    isVulnerable: true,
    vulnerableLines: [11],
    code: `<?php

declare(strict_types=1);

function checkAttachmentExists(string $userSuppliedPath): bool
{
    if (str_contains($userSuppliedPath, '..')) {
        return false;
    }

    return file_exists($userSuppliedPath);
}`,
    hints: [
      'Здесь нет вызова unserialize(). Почему эта функция относится к Insecure Deserialization?',
      'Проверка str_contains(..., "..") не блокирует префиксы потоковых обёрток PHP.',
      'При передаче phar://uploads/avatar.jpg функция file_exists() автоматически десериализует метаданные PHAR-архива!',
    ],
    explanation: {
      rootCause:
        'Фильтрация ".." не блокирует потоковую обёртку phar://. Файловые функции PHP (file_exists, is_file, filesize, getimagesize) при обращении к phar:// автоматически вызывают unserialize() на метаданных архива.',
      exploitation:
        'Атакующий загружает PHAR-архив под видом картинки (polyglot JPEG+PHAR) и передаёт путь phar://uploads/avatar.jpg, запуская POP-цепочку (в старых версиях PHP < 8.0 автоматически, в 8.0+ требует явной работы с phar, но обёртки всё равно опасны).',
      fixCode: `// Запрет схем потоков и работа строго от базового каталога через realpath():
if (preg_match('/^[a-zA-Z0-9+.-]+:\\/\\//', $userSuppliedPath)) {
    return false;
}`,
      fixNotes:
        'Запрещайте любые схемы потоков (phar://, php://, file://) в пользовательских путях и формируйте путь строго от базовой директории хранилища с проверкой realpath().',
      interviewChecklist: [
        'Знать вектор PHAR deserialization через file_exists()/is_file()/getimagesize()',
        'Запретить stream wrappers (://) и строить путь строго от baseDir',
      ],
    },
  },
  {
    id: 'php-deser-allowed-classes-true-04',
    title: 'PHP: Импорт файла настроек профиля через unserialize()',
    language: 'php',
    category: 'deserialization',
    difficulty: 'junior',
    tags: ['php', 'unserialize', 'allowed_classes'],
    isVulnerable: true,
    vulnerableLines: [16],
    code: `<?php

declare(strict_types=1);

function importProfileSettings(array $uploadedFile): array
{
    if (($uploadedFile['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        throw new RuntimeException('Upload failed');
    }

    $rawContent = file_get_contents($uploadedFile['tmp_name']);
    if ($rawContent === false) {
        throw new RuntimeException('Cannot read uploaded file');
    }

    $settings = unserialize($rawContent, ['allowed_classes' => true]);
    if (!is_array($settings)) {
        throw new InvalidArgumentException('Invalid settings format');
    }

    return $settings;
}`,
    hints: [
      'Обратите внимание на второй аргумент функции unserialize().',
      'allowed_classes => true явно разрешает десериализацию любых классов из загруженного файла.',
      'Для unserialize() нужно ставить allowed_classes => false, а лучше вообще перейти на json_decode().',
    ],
    explanation: {
      rootCause:
        'Флаг "allowed_classes" => true явно разрешает инстанцирование любых классов из загруженного пользователем файла.',
      exploitation:
        'Загрузка файла с сериализованной POP-цепочкой приводит к выполнению произвольного кода при импорте настроек.',
      fixCode: `$settings = json_decode($rawContent, true, 512, JSON_THROW_ON_ERROR);
// либо, если формат строго legacy:
// $settings = unserialize($rawContent, ['allowed_classes' => false]);`,
      fixNotes:
        'Используйте json_decode() со строгой проверкой схемы, а при вынужденном legacy unserialize() передавайте ["allowed_classes" => false].',
      interviewChecklist: [
        'Заметить ["allowed_classes" => true] в unserialize',
        'Предложить переход на json_decode() (или allowed_classes => false)',
      ],
    },
  },
  {
    id: 'java-deser-objectinputstream-05',
    title: 'Java (Spring Boot): Прямое чтение тела HTTP-запроса через ObjectInputStream',
    language: 'java',
    category: 'deserialization',
    difficulty: 'junior',
    tags: ['java', 'spring-boot', 'objectinputstream'],
    isVulnerable: true,
    vulnerableLines: [16, 17],
    code: `package com.marketplace.search;

import java.io.InputStream;
import java.io.ObjectInputStream;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/search")
public class LegacySearchController {

    @PostMapping("/query")
    public ResponseEntity<List<String>> executeSearch(InputStream requestBody) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(requestBody)) {
            Object rawObject = ois.readObject();
            if (!(rawObject instanceof SearchCriteria criteria)) {
                return ResponseEntity.badRequest().build();
            }
            return ResponseEntity.ok(List.of("result-for-" + criteria.getKeyword()));
        }
    }
}`,
    hints: [
      'Защищает ли проверка instanceof SearchCriteria на следующей строке?',
      'Гаджет-цепочки выполняются внутри ois.readObject() ещё до возврата rawObject.',
      'Перейдите на JSON (Jackson) или настройте строгий ObjectInputFilter.',
    ],
    explanation: {
      rootCause:
        'Проверка instanceof SearchCriteria выполняется уже после ois.readObject(), тогда как выполнение гаджет-цепочек из classpath (Spring, Apache Commons) происходит внутри readObject().',
      exploitation:
        'Отправка бинарного сериализованного пейлоада (например, сгенерированного через ysoserial) в POST /api/v1/search/query приводит к RCE.',
      fixCode: `// Перейти на JSON DTO (@RequestBody SearchCriteria criteria) через Jackson.
// Если ObjectInputStream неизбежен — настроить ObjectInputFilter (JEP 290):
ois.setObjectInputFilter(info ->
    info.serialClass() != null && info.serialClass() != SearchCriteria.class
        ? ObjectInputFilter.Status.REJECTED
        : ObjectInputFilter.Status.ALLOWED);`,
      fixNotes:
        'Используйте JSON-сериализацию (Jackson) вместо нативной Java-сериализации, либо настраивайте строгий ObjectInputFilter с белым списком классов.',
      interviewChecklist: [
        'Пояснить, что instanceof после readObject() не защищает от RCE',
        'Предложить переход на JSON (Jackson) или ObjectInputFilter (JEP 290)',
      ],
    },
  },
  {
    id: 'java-deser-header-base64-06',
    title: 'Java (Servlet): Десериализация состояния из Base64-заголовка запроса',
    language: 'java',
    category: 'deserialization',
    difficulty: 'junior',
    tags: ['java', 'servlet', 'objectinputstream'],
    isVulnerable: true,
    vulnerableLines: [20, 21],
    code: `package com.marketplace.session;

import jakarta.servlet.http.HttpServletRequest;
import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;
import java.util.Base64;
import java.util.Collections;
import java.util.Map;

public class FilterStateParser {

    @SuppressWarnings("unchecked")
    public Map<String, String> extractState(HttpServletRequest request) {
        String header = request.getHeader("X-Filter-State");
        if (header == null || header.isBlank()) {
            return Collections.emptyMap();
        }

        try {
            byte[] data = Base64.getDecoder().decode(header);
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
                return (Map<String, String>) ois.readObject();
            }
        } catch (Exception e) {
            return Collections.emptyMap();
        }
    }
}`,
    hints: [
      'Откуда берутся байты для ObjectInputStream?',
      'Заголовок X-Filter-State полностью контролируется клиентом, а приведение (Map<String, String>) происходит уже после readObject().',
      'Храните простые пары ключ-значение в JSON (или в подписанном JWT).',
    ],
    explanation: {
      rootCause:
        'ObjectInputStream десериализует данные из недоверенного HTTP-заголовка X-Filter-State до приведения к Map<String, String>.',
      exploitation:
        'Подмена заголовка X-Filter-State на base64-кодированный gadget-поток приводит к выполнению произвольного кода.',
      fixCode: `// Десериализовать через Jackson ObjectMapper:
// objectMapper.readValue(data, new TypeReference<Map<String, String>>() {})`,
      fixNotes:
        'Передавайте структуры ключ-значение в формате JSON (Jackson) или JWT с проверкой криптографической подписи.',
      interviewChecklist: [
        'Указать на ObjectInputStream на недоверенном HTTP-заголовке',
        'Предложить JSON (Jackson) или подписанный JWT',
      ],
    },
  },
  {
    id: 'java-deser-jackson-defaulttyping-07',
    title: 'Java (Jackson): Полиморфная десериализация с LaissezFaireSubTypeValidator',
    language: 'java',
    category: 'deserialization',
    difficulty: 'senior',
    tags: ['java', 'jackson', 'default-typing'],
    isVulnerable: true,
    vulnerableLines: [15, 16, 23],
    code: `package com.marketplace.events;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class WebhookEventController {

    private final ObjectMapper mapper;

    public WebhookEventController() {
        this.mapper = new ObjectMapper();
        this.mapper.activateDefaultTyping(
                LaissezFaireSubTypeValidator.instance,
                ObjectMapper.DefaultTyping.NON_FINAL
        );
    }

    public static class EventEnvelope {
        public String eventType;
        public Object payload;
    }

    @PostMapping("/api/v1/events/ingest")
    public String ingest(@RequestBody String jsonBody) throws Exception {
        EventEnvelope envelope = mapper.readValue(jsonBody, EventEnvelope.class);
        return "Accepted: " + envelope.eventType;
    }
}`,
    hints: [
      'Jackson обычно безопасен для обычных POJO, но посмотрите на настройку ObjectMapper в конструкторе.',
      'Включён activateDefaultTyping с LaissezFaireSubTypeValidator, а поле payload имеет тип Object.',
      'Атакующий может передать массив ["@class", "com.sun.rowset.JdbcRowSetImpl", ...] для gadget-based RCE/JNDI.',
    ],
    explanation: {
      rootCause:
        'Глобальное включение activateDefaultTyping с LaissezFaireSubTypeValidator.instance в сочетании с полем типа Object позволяет клиенту инстанцировать любой класс из classpath.',
      exploitation:
        'Передача в JSON имени гаджет-класса (например, JdbcRowSetImpl с dataSourceName на злонамеренный LDAP/RMI) вызывает удалённое выполнение кода или SSRF.',
      fixCode: `// Убрать activateDefaultTyping и описывать полиморфные типы явно:
@JsonTypeInfo(use = JsonTypeInfo.Id.NAME, property = "type")
@JsonSubTypes({
    @JsonSubTypes.Type(value = OrderCreatedPayload.class, name = "order_created")
})
public EventPayload payload;`,
      fixNotes:
        'Отключите activateDefaultTyping и описывайте полиморфные типы явно через @JsonTypeInfo + закрытый белый список @JsonSubTypes.',
      interviewChecklist: [
        'Увидеть опасную связку activateDefaultTyping + LaissezFaireSubTypeValidator + Object payload',
        'Заменить на @JsonTypeInfo и закрытый @JsonSubTypes',
      ],
    },
  },
  {
    id: 'java-deser-amqp-wildcard-08',
    title: 'Java (Spring AMQP): Настройка SimpleMessageConverter без белого списка пакетов',
    language: 'java',
    category: 'deserialization',
    difficulty: 'middle',
    tags: ['java', 'spring-amqp', 'rabbitmq'],
    isVulnerable: true,
    vulnerableLines: [13],
    code: `package com.marketplace.messaging;

import org.springframework.amqp.support.converter.SimpleMessageConverter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class RabbitConfig {

    @Bean
    public SimpleMessageConverter messageConverter() {
        SimpleMessageConverter converter = new SimpleMessageConverter();
        converter.setAllowedListPatterns(java.util.List.of("*"));
        return converter;
    }
}`,
    hints: [
      'Что делает SimpleMessageConverter, если сообщение приходит с content_type application/x-java-serialized-object?',
      'Он вызывает ObjectInputStream.',
      'Паттерн "*" в setAllowedListPatterns отключает встроенную защиту от десериализации произвольных классов!',
    ],
    explanation: {
      rootCause:
        'SimpleMessageConverter использует ObjectInputStream для application/x-java-serialized-object, а вызов setAllowedListPatterns(List.of("*")) отключает белый список классов.',
      exploitation:
        'Отправка сообщения в очередь RabbitMQ с content_type application/x-java-serialized-object и сериализованным гаджетом приводит к RCE на консьюмере.',
      fixCode: `@Bean
public MessageConverter messageConverter() {
    return new Jackson2JsonMessageConverter();
}`,
      fixNotes:
        'Используйте Jackson2JsonMessageConverter вместо SimpleMessageConverter либо строго ограничивайте setAllowedListPatterns конкретными DTO-пакетами/классами.',
      interviewChecklist: [
        'Понимать, что setAllowedListPatterns("*") отключает защиту SimpleMessageConverter',
        'Заменить на Jackson2JsonMessageConverter или строгий whitelist пакетов',
      ],
    },
  },
  {
    id: 'python-deser-flask-pickle-09',
    title: 'Python (Flask): Десериализация куки пользовательских настроек через pickle.loads()',
    language: 'python',
    category: 'deserialization',
    difficulty: 'junior',
    tags: ['python', 'flask', 'pickle'],
    isVulnerable: true,
    vulnerableLines: [16],
    code: `import base64
import pickle
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.get("/api/v1/preferences")
def get_preferences():
    raw_cookie = request.cookies.get("ui_prefs")
    if not raw_cookie:
        return jsonify({"theme": "light"})

    try:
        payload = base64.b64decode(raw_cookie)
        prefs = pickle.loads(payload)
        if not isinstance(prefs, dict):
            return jsonify({"error": "invalid format"}), 400
        return jsonify(prefs)
    except Exception:
        return jsonify({"error": "decode failed"}), 400`,
    hints: [
      'Безопасен ли модуль pickle для данных, приходящих от клиента?',
      'Опкод REDUCE в pickle позволяет вызвать произвольную функцию Python при десериализации.',
      'Используйте json.loads() и подписывайте cookie криптографически (например, itsdangerous / Flask session).',
    ],
    explanation: {
      rootCause:
        'pickle.loads() на данных из клиентской cookie ui_prefs позволяет через опкод REDUCE вызвать любую функцию (os.system, subprocess.Popen) с произвольными аргументами ещё до isinstance(prefs, dict).',
      exploitation:
        'Формирование вредоносного pickle-потока с __reduce__ -> os.system(...) и передача его в base64-куке ui_prefs даёт мгновенный RCE.',
      fixCode: `import json
prefs = json.loads(payload.decode("utf-8"))`,
      fixNotes:
        'Замените pickle на json.loads() и защищайте клиентские куки подписью (HMAC / itsdangerous).',
      interviewChecklist: [
        'Объяснить опасность pickle.loads() и опкода REDUCE',
        'Заменить на json.loads() + криптографическую подпись cookie',
      ],
    },
  },
  {
    id: 'python-deser-pyyaml-loader-10',
    title: 'Python (PyYAML): Парсинг пользовательской конфигурации через yaml.load()',
    language: 'python',
    category: 'deserialization',
    difficulty: 'junior',
    tags: ['python', 'pyyaml', 'fastapi'],
    isVulnerable: true,
    vulnerableLines: [11],
    code: `from fastapi import FastAPI, HTTPException, UploadFile
import yaml

app = FastAPI()


@app.post("/api/v1/pipelines/validate")
async def validate_pipeline_config(file: UploadFile):
    raw_bytes = await file.read()
    try:
        config = yaml.load(raw_bytes.decode("utf-8"), Loader=yaml.Loader)
    except yaml.YAMLError as exc:
        raise HTTPException(status_code=400, detail="Invalid YAML syntax") from exc

    if not isinstance(config, dict) or "steps" not in config:
        raise HTTPException(status_code=422, detail="Missing steps section")

    return {"valid": True, "step_count": len(config["steps"])}`,
    hints: [
      'Какой Loader передан в yaml.load()?',
      'yaml.Loader (и UnsafeLoader) поддерживает тег !!python/object/apply.',
      'Для недоверенного YAML всегда используйте yaml.safe_load() или Loader=yaml.SafeLoader.',
    ],
    explanation: {
      rootCause:
        'Загрузчик yaml.Loader поддерживает теги конструирования произвольных Python-объектов (!!python/object/apply), что приводит к RCE при парсинге загруженного файла.',
      exploitation:
        'Загрузка YAML с содержимым "!!python/object/apply:os.system [\'id\']" вызывает системную команду прямо внутри yaml.load().',
      fixCode: `config = yaml.safe_load(raw_bytes.decode("utf-8"))`,
      fixNotes:
        'Для разбора недоверенного YAML всегда используйте yaml.safe_load() или Loader=yaml.SafeLoader.',
      interviewChecklist: [
        'Указать на Loader=yaml.Loader и теги !!python/object/apply',
        'Заменить на yaml.safe_load()',
      ],
    },
  },
  {
    id: 'python-deser-fastapi-cursor-11',
    title: 'Python (FastAPI): Восстановление курсора пагинации через pickle',
    language: 'python',
    category: 'deserialization',
    difficulty: 'junior',
    tags: ['python', 'fastapi', 'pickle', 'cursor'],
    isVulnerable: true,
    vulnerableLines: [13],
    code: `import base64
import pickle
from fastapi import FastAPI, HTTPException, Query

app = FastAPI()


@app.get("/api/v1/catalog/items")
def list_items(cursor: str | None = Query(default=None)):
    offset = 0
    if cursor is not None:
        try:
            state = pickle.loads(base64.urlsafe_b64decode(cursor))
            offset = int(state.get("offset", 0))
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Malformed cursor") from exc

    return {"offset": offset, "items": []}`,
    hints: [
      'Курсор пагинации приходит из query-параметра ?cursor=...',
      'Для декодирования используется pickle.loads().',
      'Подмена ?cursor= на base64(pickle_exploit) даёт RCE.',
    ],
    explanation: {
      rootCause:
        'Состояние курсора пагинации передаётся клиенту в виде pickle-дампа и десериализуется через pickle.loads().',
      exploitation:
        'Любой пользователь подставляет в ?cursor= вредоносный base64-кодированный pickle-пейлоад и выполняет код на сервере.',
      fixCode: `state = json.loads(base64.urlsafe_b64decode(cursor).decode("utf-8"))
offset = int(state.get("offset", 0))`,
      fixNotes:
        'Кодируйте курсор пагинации в JSON (json.loads / json.dumps) и валидируйте схему через Pydantic.',
      interviewChecklist: [
        'Найти pickle.loads на query-параметре cursor',
        'Заменить на JSON + Pydantic (и при необходимости HMAC)',
      ],
    },
  },
  {
    id: 'python-deser-jsonpickle-12',
    title: 'Python (jsonpickle): Десериализация JSON-пейлоада через jsonpickle.decode()',
    language: 'python',
    category: 'deserialization',
    difficulty: 'middle',
    tags: ['python', 'jsonpickle', 'flask'],
    isVulnerable: true,
    vulnerableLines: [14],
    code: `from flask import Flask, request, jsonify
import jsonpickle

app = Flask(__name__)


@app.post("/api/v1/rules/preview")
def preview_rule():
    raw_body = request.get_data(as_text=True)
    if not raw_body:
        return jsonify({"error": "empty body"}), 400

    rule_obj = jsonpickle.decode(raw_body)
    return jsonify({"loaded_type": type(rule_obj).__name__})`,
    hints: [
      'Безопасна ли библиотека jsonpickle для разбора недоверенного JSON?',
      'Несмотря на слово json в названии, jsonpickle воссоздаёт Python-объекты по ключам "py/object" и "py/reduce".',
      'Для разбора недоверенного JSON используйте только стандартный json.loads().',
    ],
    explanation: {
      rootCause:
        'jsonpickle.decode() распознаёт служебные ключи "py/object" и "py/reduce" внутри JSON и инстанцирует произвольные классы / вызывает функции Python.',
      exploitation:
        'Отправка {"py/reduce": [{"py/type": "os.system"}, {"py/tuple": ["id"]}]} приводит к RCE.',
      fixCode: `import json
rule_obj = json.loads(raw_body)`,
      fixNotes:
        'Используйте только стандартный модуль json.loads() и валидацию структуры (Pydantic / marshmallow).',
      interviewChecklist: [
        'Знать, что jsonpickle не является безопасным JSON-парсером (py/object, py/reduce)',
        'Заменить jsonpickle.decode() на json.loads()',
      ],
    },
  },
]

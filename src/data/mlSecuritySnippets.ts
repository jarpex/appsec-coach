import type { Snippet } from '../types/domain'

export const ML_SECURITY_SNIPPETS: Snippet[] = [
  {
    id: 'python-ml-torch-load-upload-01',
    title: 'Python (PyTorch / FastAPI): Загрузка пользовательского чекпоинта через torch.load без weights_only=True',
    language: 'python',
    category: 'ml-security',
    difficulty: 'junior',
    tags: ['python', 'pytorch', 'pickle', 'deserialization', 'rce'],
    isVulnerable: true,
    vulnerableLines: [11],
    code: `import io
import torch
from fastapi import FastAPI, UploadFile

app = FastAPI()

@app.post("/v1/models/validate")
async def validate_checkpoint(file: UploadFile):
    raw_bytes = await file.read()
    buffer = io.BytesIO(raw_bytes)
    state_dict = torch.load(buffer, map_location="cpu")
    return {"keys": list(state_dict.keys())}`,
    hints: [
      'Какой формат сериализации по умолчанию использует torch.load()?',
      'При отсутствии weights_only=True PyTorch вызывает стандартный модуль pickle.',
      'Загрузка вредоносного .pt файла через UploadFile даёт RCE через __reduce__.',
    ],
    explanation: {
      rootCause:
        'torch.load(buffer, map_location="cpu") без параметра weights_only=True использует ненадёжный pickle-десериализатор для байтов, загруженных пользователем через API.',
      exploitation:
        'Атакующий загружает файл чекпоинта со встроенным объектом с методом __reduce__, вызывающим os.system или subprocess.Popen, и получает мгновенное RCE на сервере валидации.',
      fixCode: `state_dict = torch.load(buffer, map_location="cpu", weights_only=True)
# Лучше всего переходить на формат safetensors (safetensors.torch.load),
# который принципиально не хранит исполняемый код.`,
      fixNotes:
        'Передавайте weights_only=True (в PyTorch >= 2.6 это значение по умолчанию, но для совместимости и явности его важно указывать), а для пользовательских артефактов отдавайте предпочтение формату safetensors.',
      interviewChecklist: [
        'Объяснить, что torch.load без weights_only=True под капотом использует pickle',
        'Показать сценарий RCE через UploadFile -> __reduce__',
        'Предложить weights_only=True или переход на safetensors',
      ],
    },
  },
  {
    id: 'python-ml-torch-load-resume-02',
    title: 'Python (PyTorch): Возобновление дообучения из сетевого хранилища через torch.load',
    language: 'python',
    category: 'ml-security',
    difficulty: 'junior',
    tags: ['python', 'pytorch', 'deserialization', 'supply-chain'],
    isVulnerable: true,
    vulnerableLines: [6],
    code: `import os
import torch

def resume_training(model, optimizer, checkpoint_dir: str):
    ckpt_path = os.path.join(checkpoint_dir, "latest.pt")
    checkpoint = torch.load(ckpt_path, map_location="cuda:0")
    model.load_state_dict(checkpoint["model_state"])
    optimizer.load_state_dict(checkpoint["optimizer_state"])
    return checkpoint.get("epoch", 0)`,
    hints: [
      'Безопасно ли вызывать torch.load для чекпоинта из общего сетевого хранилища без weights_only=True?',
      'При компрометации или подмене latest.pt в shared storage выполняется произвольный код на GPU-узле.',
      'Используйте weights_only=True и проверяйте целостность/подпись чекпоинта.',
    ],
    explanation: {
      rootCause:
        'Чекпоинт из общего сетевого хранилища (NFS/S3) загружается через torch.load без weights_only=True и без проверки криптографической подписи/хеша.',
      exploitation:
        'Злоумышленник или скомпрометированный воркер подменяет latest.pt в общей папке, что приводит к RCE на GPU-кластере при следующем запуске обучения.',
      fixCode: `checkpoint = torch.load(ckpt_path, map_location="cuda:0", weights_only=True)`,
      fixNotes:
        'Сохраняйте веса моделей в safetensors, а метаданные обучения (epoch, lr) — в JSON; если нужен torch.load, обязательно задавайте weights_only=True и проверяйте SHA-256/подпись артефакта.',
      interviewChecklist: [
        'Отметить отсутствие weights_only=True при загрузке с общего хранилища',
        'Упомянуть риски подмены артефактов на GPU-кластере (lateral movement)',
        'Рекомендовать safetensors + JSON для метаданных или weights_only=True',
      ],
    },
  },
  {
    id: 'python-ml-torch-load-url-03',
    title: 'Python (PyTorch): Загрузка весов по URL (SSRF + небезопасная десериализация)',
    language: 'python',
    category: 'ml-security',
    difficulty: 'middle',
    tags: ['python', 'pytorch', 'ssrf', 'deserialization', 'rce'],
    isVulnerable: true,
    vulnerableLines: [7, 8],
    code: `import tempfile
import urllib.request
import torch

def load_weights_from_url(artifact_url: str, model: torch.nn.Module):
    with tempfile.NamedTemporaryFile(suffix=".bin") as tmp:
        urllib.request.urlretrieve(artifact_url, tmp.name)
        weights = torch.load(tmp.name)
        model.load_state_dict(weights)
    return model`,
    hints: [
      'Здесь сразу две уязвимости: одна связана с загрузкой по artifact_url, вторая — с torch.load.',
      'urllib.request.urlretrieve поддерживает file:// и внутренние IP (SSRF).',
      'Скачанный извне файл передаётся в torch.load(tmp.name) без weights_only=True (RCE).',
    ],
    explanation: {
      rootCause:
        'Функция скачивает файл по произвольному artifact_url через urllib.request.urlretrieve (без проверки схемы https и защиты от SSRF) и сразу десериализует его через небезопасный torch.load(tmp.name).',
      exploitation:
        'Атакующий передаёт URL со своим вредоносным pickle-файлом и получает RCE на сервере, либо использует схемы file:// / http://169.254.169.254/ для SSRF.',
      fixCode: `# 1. Валидировать URL (только https, whitelist доверенных доменов, анти-SSRF проверка IP).
# 2. Проверять SHA-256 хеш скачанного файла.
# 3. Загружать через safetensors или torch.load(tmp.name, weights_only=True, map_location="cpu").`,
      fixNotes:
        'Сочетание внешнего URL и pickle-десериализации — прямой путь к RCE. Требуется строгий whitelist доменов, проверка хеша и weights_only=True / safetensors.',
      interviewChecklist: [
        'Выявить SSRF в urllib.request.urlretrieve(artifact_url)',
        'Выявить RCE в torch.load(tmp.name) без weights_only=True',
        'Предложить whitelist доменов, проверку SHA-256 и safetensors',
      ],
    },
  },
  {
    id: 'python-ml-torch-hub-trust-repo-04',
    title: 'Python (PyTorch): torch.hub.load с trust_repo=True для произвольного репозитория',
    language: 'python',
    category: 'ml-security',
    difficulty: 'junior',
    tags: ['python', 'pytorch', 'torch-hub', 'rce', 'supply-chain'],
    isVulnerable: true,
    vulnerableLines: [4, 8],
    code: `import torch

def build_backbone(repo_owner_and_name: str, entrypoint: str):
    model = torch.hub.load(
        repo_owner_and_name,
        entrypoint,
        pretrained=True,
        trust_repo=True,
    )
    model.eval()
    return model`,
    hints: [
      'Что делает torch.hub.load под капотом при загрузке репозитория?',
      'Он клонирует GitHub-репозиторий и импортирует/исполняет файл hubconf.py.',
      'Флаг trust_repo=True отключает подтверждение, позволяя выполнить произвольный Python-код из любого внешнего repo_owner_and_name.',
    ],
    explanation: {
      rootCause:
        'torch.hub.load скачивает внешний репозиторий и исполняет его Python-файл hubconf.py. При передаче недоверенного repo_owner_and_name и флага trust_repo=True выполняется произвольный код автора репозитория.',
      exploitation:
        'Атакующий указывает собственный GitHub-репозиторий evil/backbone (или компрометирует незафиксированную ветку) с вредоносным hubconf.py и получает RCE.',
      fixCode: `ALLOWED_REPOS = {
    "pytorch/vision:v0.20.1": {"resnet50"},
}
# Проверять repo_owner_and_name и entrypoint по строгому белому списку с зафиксированным тегом/коммитом!`,
      fixNotes:
        'Никогда не передавайте пользовательский repo_owner_and_name в torch.hub.load. Фиксируйте доверенные репозитории, конкретный commit SHA/tag и разрешённые entrypoint-ы в белом списке.',
      interviewChecklist: [
        'Понимать, что torch.hub.load исполняет Python-код из hubconf.py',
        'Указать на опасность trust_repo=True с динамическим repo_owner_and_name',
        'Требовать pin по commit SHA / tag и whitelist репозиториев',
      ],
    },
  },
  {
    id: 'python-ml-joblib-load-05',
    title: 'Python (scikit-learn): Десериализация пайплайна через joblib.load',
    language: 'python',
    category: 'ml-security',
    difficulty: 'junior',
    tags: ['python', 'joblib', 'pickle', 'deserialization', 'rce'],
    isVulnerable: true,
    vulnerableLines: [7],
    code: `import joblib
from pathlib import Path

class ScoringService:
    def __init__(self, artifact_dir: str):
        pipeline_path = Path(artifact_dir) / "preprocessor.joblib"
        self.pipeline = joblib.load(pipeline_path)

    def transform(self, features: list[dict]):
        return self.pipeline.transform(features)`,
    hints: [
      'Какой формат использует joblib.load() для сохранения моделей scikit-learn?',
      'joblib использует pickle для сериализации Python-объектов.',
      'Если artifact_dir или preprocessor.joblib контролируются недоверенным источником, joblib.load ведёт к RCE.',
    ],
    explanation: {
      rootCause:
        'joblib.load использует формат pickle, который позволяет выполнять произвольный код при десериализации. Безопасного режима weights_only у joblib нет.',
      exploitation:
        'Подмена файла preprocessor.joblib (например, через загруженный пользователем артефакт или скомпрометированный bucket/artifact_dir) приводит к RCE в момент инициализации ScoringService.',
      fixCode: `# Используйте безопасные переносимые форматы для инференса: ONNX (onnxruntime) или skops (skops.io.load с проверкой get_untrusted_types).
# Если joblib неизбежен — проверяйте криптографическую подпись/SHA-256 файла перед загрузкой из доверенного хранилища.`,
      fixNotes:
        'Заменяйте pickle/joblib на ONNX (onnxruntime) или skops (с явным одобрением доверенных типов), либо проверяйте целостность артефакта по подписи перед загрузкой.',
      interviewChecklist: [
        'Знать, что joblib.load под капотом использует pickle',
        'Указать на отсутствие безопасного флага (как weights_only) в joblib',
        'Предложить ONNX, skops или проверку криптографической подписи',
      ],
    },
  },
  {
    id: 'python-ml-redis-pickle-embeddings-06',
    title: 'Python (Redis): Десериализация эмбеддингов из кэша через pickle.loads',
    language: 'python',
    category: 'ml-security',
    difficulty: 'junior',
    tags: ['python', 'redis', 'pickle', 'deserialization', 'rce'],
    isVulnerable: true,
    vulnerableLines: [10],
    code: `import pickle
import redis

cache = redis.Redis(host="redis.internal", port=6379)

def get_cached_embeddings(cache_key: str):
    blob = cache.get(cache_key)
    if blob is None:
        return None
    return pickle.loads(blob)`,
    hints: [
      'Что произойдёт, если злоумышленник или другой сервис запишет в Redis вредоносное значение по cache_key?',
      'pickle.loads(blob) без каких-либо ограничений исполняет __reduce__.',
      'Эмбеддинги (числовые массивы) не требуют pickle — для них достаточно JSON, MessagePack или сырых байтов NumPy/safetensors.',
    ],
    explanation: {
      rootCause:
        'Функция десериализует данные из общего Redis-кэша с помощью pickle.loads(blob). Любой клиент, имеющий доступ на запись в Redis (или через SSRF/инъекцию ключей), может отравить кэш и получить RCE на всех воркерах инференса.',
      exploitation:
        'Атакующий записывает в Redis сериализованный pickle-пейлоад под ожидаемым cache_key (например, через другой менее защищённый микросервис или открытый Redis). При чтении эмбеддингов сервис выполняет произвольный код.',
      fixCode: `import json
import numpy as np

def get_cached_embeddings(cache_key: str):
    blob = cache.get(cache_key)
    if blob is None:
        return None
    return np.array(json.loads(blob), dtype=np.float32)`,
      fixNotes:
        'Для хранения числовых векторов и эмбеддингов используйте JSON, MessagePack или np.frombuffer(..., dtype=np.float32) вместо pickle.',
      interviewChecklist: [
        'Понимать угрозу отравления общего кэша (Redis -> RCE через pickle.loads)',
        'Указать, что внутренний Redis не является границей доверия для RCE',
        'Заменить pickle на JSON / MessagePack / np.frombuffer',
      ],
    },
  },
  {
    id: 'python-ml-cloudpickle-load-07',
    title: 'Python (ML): Загрузка кастомного постпроцессора через cloudpickle.load',
    language: 'python',
    category: 'ml-security',
    difficulty: 'middle',
    tags: ['python', 'cloudpickle', 'pickle', 'deserialization', 'rce'],
    isVulnerable: true,
    vulnerableLines: [5],
    code: `import cloudpickle

def load_custom_postprocessor(file_path: str):
    with open(file_path, "rb") as handle:
        postprocessor = cloudpickle.load(handle)
    return postprocessor`,
    hints: [
      'Чем cloudpickle отличается от стандартного pickle?',
      'cloudpickle специально создан для сериализации произвольных Python-функций и байткода замыканий.',
      'Вызов cloudpickle.load(handle) на файле от пользователя или из внешнего реестра моделей эквивалентен RCE.',
    ],
    explanation: {
      rootCause:
        'cloudpickle расширяет pickle, позволяя сериализовать и исполнять произвольные функции и байткод Python. Десериализация недоверенного файла через cloudpickle.load напрямую запускает произвольный код.',
      exploitation:
        'Если ML-платформа позволяет дата-сайентистам или пользователям загружать артефакты постпроцессинга в формате cloudpickle, злоумышленник может загрузить функцию с os.system и получить RCE в сервисе инференса.',
      fixCode: `# Не загружайте исполняемый Python-код через cloudpickle из недоверенных источников.
# Используйте декларативные конфигурации постпроцессинга (JSON/YAML + фиксированный код в образе)
# или изолируйте пользовательский код в отдельном sandbox-контейнере без доступа к сети и секретам.`,
      fixNotes:
        'Замените загрузку сериализованных функций на конфигурационные параметры (JSON) и предзаданные классы постпроцессоров, либо запускайте пользовательские трансформеры в изолированных контейнерах.',
      interviewChecklist: [
        'Знать, что cloudpickle сериализует произвольный Python-код и байткод',
        'Приравнять cloudpickle.load на недоверенном файле к RCE',
        'Предложить декларативный конфиг или жёсткую изоляцию контейнера',
      ],
    },
  },
  {
    id: 'python-ml-numpy-allow-pickle-08',
    title: 'Python (NumPy): np.load с allow_pickle=True при чтении .npz архива',
    language: 'python',
    category: 'ml-security',
    difficulty: 'junior',
    tags: ['python', 'numpy', 'allow_pickle', 'deserialization', 'rce'],
    isVulnerable: true,
    vulnerableLines: [4],
    code: `import numpy as np

def load_layer_weights(npz_path: str) -> dict:
    archive = np.load(npz_path, allow_pickle=True)
    return {name: archive[name] for name in archive.files}`,
    hints: [
      'Почему в NumPy по умолчанию установлено allow_pickle=False?',
      'Если внутри .npy/.npz есть массив с dtype=object, NumPy десериализует его через pickle.',
      'Явное включение allow_pickle=True открывает RCE при загрузке вредоносного .npz файла.',
    ],
    explanation: {
      rootCause:
        'Флаг allow_pickle=True разрешает NumPy десериализовать объектные массивы (dtype=object) внутри .npy/.npz с помощью модуля pickle.',
      exploitation:
        'Злоумышленник создаёт .npz-архив, содержащий object-массив с вредоносным pickle-пейлоадом (__reduce__). При обращении archive[name] происходит RCE.',
      fixCode: `def load_layer_weights(npz_path: str) -> dict:
    with np.load(npz_path, allow_pickle=False) as archive:
        return {name: archive[name] for name in archive.files}`,
    fixNotes:
        'Для числовых тензоров и весов нейросетей pickle не нужен — всегда оставляйте allow_pickle=False (и закрывайте NpzFile через менеджер контекста with).',
      interviewChecklist: [
        'Объяснить, зачем в NumPy есть allow_pickle и почему по умолчанию он False',
        'Показать, что dtype=object в .npz + allow_pickle=True ведёт к RCE',
        'Заменить на allow_pickle=False и контекстный менеджер with',
      ],
    },
  },
  {
    id: 'python-ml-hf-trust-remote-code-model-09',
    title: 'Python (Hugging Face): AutoModelForCausalLM с trust_remote_code=True',
    language: 'python',
    category: 'ml-security',
    difficulty: 'junior',
    tags: ['python', 'huggingface', 'transformers', 'trust_remote_code', 'rce'],
    isVulnerable: true,
    vulnerableLines: [4, 8],
    code: `from transformers import AutoModelForCausalLM

def load_generator(model_id: str, revision: str = "main"):
    model = AutoModelForCausalLM.from_pretrained(
        model_id,
        revision=revision,
        device_map="auto",
        trust_remote_code=True,
    )
    return model`,
    hints: [
      'Что разрешает параметр trust_remote_code=True в библиотеке transformers?',
      'Он скачивает и исполняет произвольные .py файлы из репозитория Hugging Face.',
      'Если model_id приходит от пользователя или revision="main" не зафиксирован по commit SHA, это прямой вектор RCE.',
    ],
    explanation: {
      rootCause:
        'Параметр trust_remote_code=True разрешает transformers скачивать и исполнять произвольные Python-модули (modeling_*.py и др.) из указанного репозитория model_id, а revision="main" дополнительно не фиксирует конкретный проверенный коммит.',
      exploitation:
        'Атакующий передаёт свой репозиторий на Hugging Face с вредоносным кодом в modeling_custom.py (или компрометирует ветку main стороннего репо), получая немедленное RCE при вызове from_pretrained.',
      fixCode: `# 1. Убрать trust_remote_code=True (по умолчанию False) и использовать встроенные архитектуры transformers.
# 2. Если кастомный код действительно необходим: разрешать только whitelist model_id
#    и жёстко фиксировать revision конкретным 40-символьным commit SHA после аудита кода.`,
      fixNotes:
        'Для недоверенных или пользовательских model_id флаг trust_remote_code=True категорически запрещён. Для доверенных моделей фиксируйте revision по commit hash.',
      interviewChecklist: [
        'Понимать, что trust_remote_code=True исполняет Python-файлы из HF-репозитория',
        'Отметить опасность незафиксированной ветки revision="main" (supply-chain риск)',
        'Предложить отключение trust_remote_code или whitelist + pin по commit SHA',
      ],
    },
  },
  {
    id: 'python-ml-hf-trust-remote-code-tokenizer-10',
    title: 'Python (Hugging Face): AutoTokenizer.from_pretrained с trust_remote_code=True',
    language: 'python',
    category: 'ml-security',
    difficulty: 'junior',
    tags: ['python', 'huggingface', 'tokenizer', 'trust_remote_code', 'rce'],
    isVulnerable: true,
    vulnerableLines: [4, 6],
    code: `from transformers import AutoTokenizer

def tokenize_batch(texts: list[str], tokenizer_repo: str):
    tokenizer = AutoTokenizer.from_pretrained(
        tokenizer_repo,
        trust_remote_code=True,
    )
    return tokenizer(texts, padding=True, truncation=True, return_tensors="pt")`,
    hints: [
      'Опасен ли trust_remote_code=True только для весов модели, или и для токенизатора тоже?',
      'AutoTokenizer с trust_remote_code=True скачивает и исполняет кастомный tokenization_*.py.',
      'Сервис препроцессинга получает RCE при передаче вредоносного tokenizer_repo.',
    ],
    explanation: {
      rootCause:
        'AutoTokenizer.from_pretrained с trust_remote_code=True точно так же, как и AutoModel, загружает и исполняет произвольные Python-скрипты (auto_map -> tokenization_*.py) из удалённого репозитория.',
      exploitation:
        'Передача контролируемого пользователем имени репозитория tokenizer_repo приведёт к загрузке и выполнению вредоносного Python-кода в сервисе токенизации.',
      fixCode: `def tokenize_batch(texts: list[str], tokenizer_repo: str):
    # Разрешать только проверенные локальные пути или whitelist моделей без trust_remote_code
    tokenizer = AutoTokenizer.from_pretrained(
        tokenizer_repo,
        trust_remote_code=False,
    )
    return tokenizer(texts, padding=True, truncation=True, return_tensors="pt")`,
      fixNotes:
        'Даже для «простого» препроцессинга и токенизации запрещайте trust_remote_code=True и ограничивайте список допустимых репозиториев.',
      interviewChecklist: [
        'Знать, что AutoTokenizer также исполняет удалённый Python-код при trust_remote_code=True',
        'Установить trust_remote_code=False и проверять tokenizer_repo по whitelist',
      ],
    },
  },
  {
    id: 'python-ml-hf-pipeline-trust-remote-code-11',
    title: 'Python (Hugging Face): Высокоуровневый pipeline(..., trust_remote_code=True)',
    language: 'python',
    category: 'ml-security',
    difficulty: 'junior',
    tags: ['python', 'huggingface', 'pipeline', 'trust_remote_code', 'rce'],
    isVulnerable: true,
    vulnerableLines: [4, 7],
    code: `from transformers import pipeline

def run_benchmark_task(hf_model_name: str, prompts: list[str]):
    generator = pipeline(
        task="text-generation",
        model=hf_model_name,
        trust_remote_code=True,
    )
    return generator(prompts, max_new_tokens=64)`,
    hints: [
      'Куда пробрасывается trust_remote_code=True внутри transformers.pipeline?',
      'Он передаётся в загрузчик конфигурации, токенизатора и самой модели.',
      'Запуск бенчмарка на непроверенной модели hf_model_name даёт RCE на бенчмарк-раннере.',
    ],
    explanation: {
      rootCause:
        'transformers.pipeline пробрасывает trust_remote_code=True во внутренние вызовы AutoConfig, AutoTokenizer и AutoModel, разрешая исполнение произвольного кода из hf_model_name.',
      exploitation:
        'Если платформа бенчмарков позволяет пользователям отправлять свои модели на оценку (hf_model_name), злоумышленник получает RCE на сервере с GPU и доступом к закрытым тестовым датасетам.',
      fixCode: `# Для оценки сторонних моделей используйте только стандартные архитектуры (trust_remote_code=False)
# и формат safetensors, либо запускайте каждый бенчмарк в эфемерном sandbox без сети и секретов.`,
      fixNotes:
        'Бенчмаркинг сторонних моделей с произвольным кодом должен выполняться без trust_remote_code=True или в полностью изолированной среде (без доступа к внутренней сети, секретам и другим заданиям).',
      interviewChecklist: [
        'Отметить проброс trust_remote_code=True через pipeline()',
        'Описать риск компрометации бенчмарк-инфраструктуры и утечки закрытых eval-датасетов',
        'Предложить trust_remote_code=False + safetensors или жёсткий sandbox',
      ],
    },
  },
  {
    id: 'python-ml-hf-autoconfig-trust-remote-code-12',
    title: 'Python (Hugging Face): AutoConfig.from_pretrained с trust_remote_code=True',
    language: 'python',
    category: 'ml-security',
    difficulty: 'middle',
    tags: ['python', 'huggingface', 'autoconfig', 'trust_remote_code', 'rce'],
    isVulnerable: true,
    vulnerableLines: [4],
    code: `from transformers import AutoConfig

def inspect_model_architecture(repo_id: str) -> dict:
    cfg = AutoConfig.from_pretrained(repo_id, trust_remote_code=True)
    return {
        "model_type": cfg.model_type,
        "hidden_size": getattr(cfg, "hidden_size", None),
    }`,
    hints: [
      'Кажется, что AutoConfig только читает config.json, но так ли это при trust_remote_code=True?',
      'Если в config.json указано поле auto_map.AutoConfig, transformers загрузит и исполнит кастомный Python-класс конфигурации!',
      'Даже «безопасная» инспекция метаданных модели превращается в RCE.',
    ],
    explanation: {
      rootCause:
        'При передаче trust_remote_code=True даже AutoConfig.from_pretrained не ограничивается парсингом JSON: если в config.json присутствует секция auto_map, библиотека скачивает и импортирует указанный Python-файл (configuration_*.py).',
      exploitation:
        'Злоумышленник создаёт репозиторий только с config.json и вредоносным configuration_evil.py (даже без весов модели!). Вызов inspect_model_architecture(repo_id) приводит к немедленному RCE.',
      fixCode: `from transformers import AutoConfig

def inspect_model_architecture(repo_id: str) -> dict:
    # Не передавайте trust_remote_code=True для чтения метаданных;
    # для инспекции лучше вообще напрямую парсить config.json как обычный JSON без AutoConfig.
    cfg = AutoConfig.from_pretrained(repo_id, trust_remote_code=False)
    return {
        "model_type": cfg.model_type,
        "hidden_size": getattr(cfg, "hidden_size", None),
    }`,
      fixNotes:
        'Для чтения архитектуры модели достаточно распарсить config.json как обычный JSON или использовать AutoConfig с trust_remote_code=False.',
      interviewChecklist: [
        'Развенчать миф, что AutoConfig только читает JSON при trust_remote_code=True',
        'Упомянуть механизм auto_map в config.json -> исполнение configuration_*.py',
        'Предложить парсинг config.json или trust_remote_code=False',
      ],
    },
  },
  {
    id: 'python-ml-vllm-unauth-ssrf-13',
    title: 'Python (vLLM): Вызов внутреннего vLLM без аутентификации и с подменяемым endpoint',
    language: 'python',
    category: 'ml-security',
    difficulty: 'middle',
    tags: ['python', 'vllm', 'ssrf', 'missing-auth', 'httpx'],
    isVulnerable: true,
    vulnerableLines: [3, 10],
    code: `import httpx

async def query_vllm(prompt: str, endpoint: str = "http://vllm.internal:8000"):
    payload = {
        "model": "internal-llm-70b",
        "prompt": prompt,
        "max_tokens": 256,
    }
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.post(f"{endpoint}/v1/completions", json=payload)
        return response.json()`,
    hints: [
      'Проверьте два аспекта: откуда берётся endpoint и как аутентифицируется запрос к vLLM.',
      'Передача пользовательского endpoint в client.post(...) без валидации создаёт SSRF.',
      'Отсутствие Bearer-токена и HTTPS означает, что любой воркер/сервис в сети может обращаться к vLLM без авторизации.',
    ],
    explanation: {
      rootCause:
        'Функция принимает произвольный параметр endpoint (риск SSRF при передаче от пользователя) и отправляет запрос к внутреннему серверу vLLM по незашифрованному HTTP без заголовка Authorization (API key / mTLS).',
      exploitation:
        'При контроле параметра endpoint атакующий перенаправляет POST-запрос на внутренние сервисы (SSRF). Кроме того, если сам vLLM развёрнут без --api-key и аутентификации, любой скомпрометированный под или песочница может бесплатно использовать проприетарную модель 70B и вызывать DoS.',
      fixCode: `VLLM_ENDPOINT = "https://vllm.internal:8000"

async def query_vllm(prompt: str, api_key: str):
    payload = {
        "model": "internal-llm-70b",
        "prompt": prompt,
        "max_tokens": 256,
    }
    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.post(
            f"{VLLM_ENDPOINT}/v1/completions",
            json=payload,
            headers={"Authorization": f"Bearer {api_key}"},
        )
        response.raise_for_status()
        return response.json()`,
      fixNotes:
        'Зафиксируйте URL инференс-сервера в конфигурации (не принимайте его как аргумент извне), включите TLS и передавайте сервисный API-ключ (--api-key в vLLM) или mTLS.',
      interviewChecklist: [
        'Выявить SSRF через подменяемый параметр endpoint',
        'Указать на отсутствие аутентификации (Authorization: Bearer) и TLS к vLLM',
        'Рекомендовать NetworkPolicy / изоляцию сегмента инференса',
      ],
    },
  },
  {
    id: 'python-ml-triton-http-no-auth-14',
    title: 'Python (Triton): Вызов Triton Inference Server без TLS и токенов доступа',
    language: 'python',
    category: 'ml-security',
    difficulty: 'middle',
    tags: ['python', 'triton', 'missing-auth', 'cleartext', 'ssrf'],
    isVulnerable: true,
    vulnerableLines: [5, 8],
    code: `import numpy as np
import tritonclient.http as httpclient

def infer_triton(input_tensor: np.ndarray, server_url: str = "triton.internal:8000"):
    client = httpclient.InferenceServerClient(url=server_url, ssl=False)
    inp = httpclient.InferInput("INPUT0", input_tensor.shape, "FP32")
    inp.set_data_from_numpy(input_tensor)
    result = client.infer(model_name="fraud_detector", inputs=[inp])
    return result.as_numpy("OUTPUT0")`,
    hints: [
      'Посмотрите на параметры подключения InferenceServerClient и вызова infer().',
      'ssl=False передаёт тензоры (данные антифрода) в открытом виде, а headers аутентификации отсутствуют.',
      'Также server_url можно подменить для SSRF, а открытый Triton без auth позволяет злоупотреблять инференсом.',
    ],
    explanation: {
      rootCause:
        'Клиент Triton подключается с ssl=False, без заголовков аутентификации (headers) и с параметризуемым server_url. Сервер fraud_detector оказывается открыт для любого сетевого соседа без проверки токена и шифрования.',
      exploitation:
        'Злоумышленник в той же кластерной сети (или из уязвимой песочницы) может напрямую вызывать модель fraud_detector для подбора признаков обхода антифрода (model extraction / evasion) или перехватывать трафик в открытом виде.',
      fixCode: `TRITON_URL = "triton.internal:8443"

def infer_triton(input_tensor: np.ndarray, auth_token: str):
    client = httpclient.InferenceServerClient(url=TRITON_URL, ssl=True)
    inp = httpclient.InferInput("INPUT0", input_tensor.shape, "FP32")
    inp.set_data_from_numpy(input_tensor)
    result = client.infer(
        model_name="fraud_detector",
        inputs=[inp],
        headers={"Authorization": f"Bearer {auth_token}"},
    )
    return result.as_numpy("OUTPUT0")`,
      fixNotes:
        'Закрывайте Triton API обратным прокси (Envoy/Nginx) с проверкой JWT/mTLS, включайте ssl=True и ограничивайте сетевой доступ через Kubernetes NetworkPolicy.',
      interviewChecklist: [
        'Отметить ssl=False (передача данных в открытом виде)',
        'Указать на отсутствие аутентификации в Triton (риск model extraction и неавторизованного инференса)',
        'Упомянуть риск подмены server_url и необходимость NetworkPolicy',
      ],
    },
  },
  {
    id: 'python-ml-triton-admin-model-control-15',
    title: 'Python (Triton gRPC): Неаутентифицированное управление моделями (unload/load)',
    language: 'python',
    category: 'ml-security',
    difficulty: 'middle',
    tags: ['python', 'triton', 'grpc', 'bfla', 'dos'],
    isVulnerable: true,
    vulnerableLines: [4, 6, 7],
    code: `import tritonclient.grpc as grpcclient

def reload_triton_model(model_name: str, triton_host: str = "triton-admin.internal:8001"):
    client = grpcclient.InferenceServerClient(url=triton_host, ssl=False)
    if client.is_model_ready(model_name):
        client.unload_model(model_name)
    client.load_model(model_name)`,
    hints: [
      'Какие операции выполняет эта функция над Triton Server?',
      'unload_model / load_model относятся к Model Control API — привилегированному управлению жизненным циклом моделей.',
      'Отсутствие TLS/mTLS и авторизации позволяет любому в сети выгрузить продакшн-модели (DoS) или подгрузить чужую модель.',
    ],
    explanation: {
      rootCause:
        'Административный интерфейс Triton Model Control API доступен по gRPC без TLS/mTLS и без проверки прав доступа, а model_name и triton_host не ограничены белым списком.',
      exploitation:
        'Любой скомпрометированный сервис или песочница с доступом во внутреннюю сеть может вызвать unload_model("fraud_detector") и полностью остановить инференс (DoS), либо загрузить неутверждённую/вредоносную модель из хранилища.',
      fixCode: `# 1. Отключайте Model Control API в продакшне (--model-control-mode=none), если динамическая перезагрузка не нужна.
# 2. Если нужна — изолируйте gRPC admin port на уровне сети и требуйте mTLS + RBAC-авторизацию.
# 3. Валидируйте model_name по whitelist допустимых моделей.`,
      fixNotes:
        'В Triton Inference Server по возможности используйте --model-control-mode=none (или explicit только за авторизованным прокси с mTLS) и никогда не открывайте admin-порт песочницам.',
      interviewChecklist: [
        'Понимать критичность Triton Model Control API (unload_model / load_model)',
        'Указать на отсутствие mTLS/авторизации и риск DoS / подмены модели',
        'Предложить --model-control-mode=none или строгую изоляцию с mTLS',
      ],
    },
  },
  {
    id: 'python-ml-sandbox-no-egress-isolation-16',
    title: 'Python (Sandbox): Исполнение кода агента через subprocess без изоляции сети и ФС',
    language: 'python',
    category: 'ml-security',
    difficulty: 'middle',
    tags: ['python', 'sandbox', 'subprocess', 'egress', 'rce'],
    isVulnerable: true,
    vulnerableLines: [8],
    code: `import subprocess
import tempfile

def execute_agent_snippet(code: str) -> str:
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py") as script:
        script.write(code)
        script.flush()
        proc = subprocess.run(
            ["python3", script.name],
            capture_output=True,
            text=True,
            timeout=10,
        )
    return proc.stdout + proc.stderr`,
    hints: [
      'Является ли запуск python3 через subprocess.run настоящей «песочницей»?',
      'Дочерний процесс наследует всю сеть (доступ к vLLM, Triton, Redis, IMDS 169.254.169.254), файловую систему и переменные окружения!',
      'Сгенерированный агентом код может украсть токены из env или атаковать внутренние сервисы.',
    ],
    explanation: {
      rootCause:
        'Запуск произвольного Python-кода (сгенерированного LLM-агентом) через обычный subprocess.run не обеспечивает никакой изоляции: дочерний процесс имеет доступ к переменным окружения (секретам), файловой системе хоста и исходящей сети (egress) во внутреннюю инфраструктуру.',
      exploitation:
        'Код внутри code читает os.environ (API-ключи), обращается к http://169.254.169.254/latest/meta-data/ или атакует неаутентифицированные внутренние серверы vLLM/Triton/Redis.',
      fixCode: `# Запускайте недоверенный код только в изолированном микро-ВМ / контейнере (Firecracker, gVisor, Kata):
# - --network=none (полный запрет исходящего трафика / жёсткий egress firewall)
# - --read-only rootfs, отдельный tmpfs, без монтирования хостовых томов
# - очищенный env (без секретов приложения) и строгие cgroups-лимиты (CPU/RAM/PIDs).`,
      fixNotes:
        'Обычный subprocess.run — не песочница. Для Code Interpreter / агентских сниппетов необходимы микро-ВМ (Firecracker/gVisor) с отключённым egress-трафиком (--network=none), пустым окружением и лимитами ресурсов.',
      interviewChecklist: [
        'Объяснить, почему subprocess.run не изолирует сеть, ФС и env',
        'Указать на угрозу атак на внутренние сервисы (vLLM/Triton/IMDS) из-за открытого egress',
        'Описать требования к настоящему sandbox (gVisor/Firecracker, network=none, clean env, cgroups)',
      ],
    },
  },
]

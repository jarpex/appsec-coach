import type { Snippet } from '../types/domain'

export const UNSAFE_FFI_SNIPPETS: Snippet[] = [
  {
    id: 'rust-unsafe-ffi-parse-packet-01',
    title: 'Rust (FFI): Парсер бинарного фрейма без проверки data и инвариантов slice::from_raw_parts',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'middle',
    tags: ['rust', 'unsafe', 'ffi', 'slice', 'null-pointer'],
    isVulnerable: true,
    vulnerableLines: [13, 14],
    code: `use std::slice;

#[repr(C)]
pub struct RawPacket {
    pub data: *const u8,
    pub len: usize,
}

#[no_mangle]
pub unsafe extern "C" fn parse_packet(pkt: *const RawPacket) -> u32 {
    if pkt.is_null() {
        return 0;
    }
    let packet = &*pkt;
    let bytes = slice::from_raw_parts(packet.data, packet.len);
    bytes.iter().map(|&b| b as u32).sum()
}`,
    hints: [
      'Проверьте, все ли указатели валидируются перед разыменованием и созданием среза.',
      'Внутри RawPacket тоже есть сырой указатель data и длина len.',
      'slice::from_raw_parts требует non-null и валидный указатель даже при len == 0, а также len <= isize::MAX.',
    ],
    explanation: {
      rootCause:
        'Функция проверяет только pkt.is_null(), но не проверяет packet.data на null и packet.len на допустимый размер (len <= isize::MAX), а также не гарантирует выравнивание и валидность памяти за pkt и packet.data.',
      exploitation:
        'Если C-код передаст RawPacket { data: NULL, len: 0 } или произвольный len > isize::MAX, вызов slice::from_raw_parts немедленно породит Undefined Behavior (UB) или чтение за пределами буфера и падение процесса.',
      fixCode: `use std::slice;

#[repr(C)]
pub struct RawPacket {
    pub data: *const u8,
    pub len: usize,
}

#[no_mangle]
pub unsafe extern "C" fn parse_packet(pkt: *const RawPacket) -> u32 {
    if pkt.is_null() || !(pkt as usize).is_multiple_of(std::mem::align_of::<RawPacket>()) {
        return 0;
    }
    let packet = &*pkt;
    if packet.len == 0 {
        return 0;
    }
    if packet.data.is_null() || packet.len > isize::MAX as usize {
        return 0;
    }
    let bytes = slice::from_raw_parts(packet.data, packet.len);
    bytes.iter().map(|&b| b as u32).sum()
}`,
      fixNotes:
        'Для slice::from_raw_parts(data, len) указатель data обязан быть non-null и выровненным даже при len == 0, поэтому случай len == 0 нужно обрабатывать отдельно до вызова from_raw_parts, а для ненулевой длины проверять !packet.data.is_null() и packet.len <= isize::MAX as usize.',
      interviewChecklist: [
        'Проверить вложенный указатель packet.data, а не только внешний pkt',
        'Указать, что slice::from_raw_parts запрещает NULL даже при len == 0',
        'Упомянуть ограничение len * size_of::<T>() <= isize::MAX и контракт безопасности FFI-функции',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-cstring-uaf-02',
    title: 'Rust (FFI): Висячий указатель (Use-After-Free) из временного CString::as_ptr()',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'junior',
    tags: ['rust', 'unsafe', 'ffi', 'uaf', 'cstring'],
    isVulnerable: true,
    vulnerableLines: [10, 12],
    code: `use std::ffi::CString;
use std::os::raw::{c_char, c_int};

extern "C" {
    fn c_load_config(path: *const c_char) -> c_int;
}

pub fn load_service_config(dir: &str, filename: &str) -> Result<(), i32> {
    let full_path = format!("{}/{}", dir, filename);
    let c_path = CString::new(full_path).map_err(|_| -1)?.as_ptr();

    let rc = unsafe { c_load_config(c_path) };
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}`,
    hints: [
      'Посмотрите на время жизни объекта CString в строке с .as_ptr().',
      'CString::new(...) возвращает временное значение, которое не привязано к переменной.',
      'Временный CString уничтожается в конце строки 10, оставляя c_path висячим указателем для c_load_config.',
    ],
    explanation: {
      rootCause:
        'CString::new(full_path)...as_ptr() берёт сырой указатель из временного CString, который сразу освобождается (drop) в конце инструкции let c_path = ...;',
      exploitation:
        'c_load_config получает указатель на уже освобождённую память кучи (Use-After-Free). В лучшем случае конфигурация не загрузится, в худшем — другой поток переиспользует кучу и C-функция прочитает посторонние данные или упадёт.',
      fixCode: `pub fn load_service_config(dir: &str, filename: &str) -> Result<(), i32> {
    let full_path = format!("{}/{}", dir, filename);
    let c_path = CString::new(full_path).map_err(|_| -1)?;

    let rc = unsafe { c_load_config(c_path.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}`,
      fixNotes:
        'Свяжите CString с локальной переменной (let c_path = CString::new(...)?;), чтобы он жил до завершения вызова c_load_config(c_path.as_ptr()).',
      interviewChecklist: [
        'Распознать классический паттерн CString::new(...).as_ptr() -> dangling pointer',
        'Объяснить, что сырой указатель *const c_char не продлевает время жизни владельца',
        'Показать исправление через сохранение CString в локальной переменной',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-vec-from-raw-parts-03',
    title: 'Rust (FFI): Vec::from_raw_parts для памяти, выделенной в C-аллокаторе',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'middle',
    tags: ['rust', 'unsafe', 'ffi', 'allocator', 'vec'],
    isVulnerable: true,
    vulnerableLines: [14],
    code: `use std::os::raw::c_void;

extern "C" {
    fn c_get_active_sessions(out_ptr: *mut *mut u64, out_len: *mut usize) -> i32;
}

pub fn fetch_session_ids() -> Option<Vec<u64>> {
    let mut ptr: *mut u64 = std::ptr::null_mut();
    let mut len: usize = 0;

    unsafe {
        if c_get_active_sessions(&mut ptr, &mut len) != 0 || ptr.is_null() {
            return None;
        }
        Some(Vec::from_raw_parts(ptr, len, len))
    }
}`,
    hints: [
      'Кто выделил память под ptr и кто будет её освобождать при Drop у Vec?',
      'Vec::from_raw_parts передаёт владение памятью глобальному аллокатору Rust.',
      'Освобождение C-буфера (malloc) через Rust GlobalAlloc (jemalloc/mimalloc/system) вызывает повреждение кучи.',
    ],
    explanation: {
      rootCause:
        'Vec::from_raw_parts требует, чтобы буфер был выделен глобальным аллокатором Rust с точным Layout для capacity элементов u64. Память из C-функции обычно выделена через malloc или внутренний пул и несовместима с Rust-аллокатором.',
      exploitation:
        'При уничтожении возвращённого Vec<u64> (или при его реаллокации) Rust попытается освободить C-указатель своим аллокатором, что приведёт к повреждению метаданных кучи (heap corruption) и аварийному завершению или RCE.',
      fixCode: `extern "C" {
    fn c_get_active_sessions(out_ptr: *mut *mut u64, out_len: *mut usize) -> i32;
    fn c_free_sessions(ptr: *mut u64);
}

pub fn fetch_session_ids() -> Option<Vec<u64>> {
    let mut ptr: *mut u64 = std::ptr::null_mut();
    let mut len: usize = 0;

    unsafe {
        if c_get_active_sessions(&mut ptr, &mut len) != 0 || ptr.is_null() {
            return None;
        }
        if len > isize::MAX as usize / std::mem::size_of::<u64>() {
            c_free_sessions(ptr);
            return None;
        }
        let copied = std::slice::from_raw_parts(ptr, len).to_vec();
        c_free_sessions(ptr);
        Some(copied)
    }
}`,
      fixNotes:
        'Скопируйте данные через slice::from_raw_parts(...).to_vec() в собственный Vec Rust и освободите исходный буфер через соответствующую C-функцию (c_free_sessions), либо оберните его в RAII-структуру с кастомным Drop.',
      interviewChecklist: [
        'Отметить несовместимость аллокаторов (C malloc vs Rust GlobalAlloc) в Vec::from_raw_parts',
        'Указать необходимость освобождать C-память на стороне C или через FFI-деструктор',
        'Проверить len на переполнение isize::MAX / size_of::<u64>() перед slice::from_raw_parts',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-copy-nonoverlapping-oob-04',
    title: 'Rust (unsafe): Переполнение фиксированного буфера при ptr::copy_nonoverlapping',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'junior',
    tags: ['rust', 'unsafe', 'buffer-overflow', 'copy_nonoverlapping'],
    isVulnerable: true,
    vulnerableLines: [17, 18],
    code: `use std::ptr;

pub struct FixedFrame {
    storage: [u8; 256],
    used: usize,
}

impl FixedFrame {
    pub fn new() -> Self {
        Self {
            storage: [0u8; 256],
            used: 0,
        }
    }

    pub fn write_payload(&mut self, src: &[u8]) {
        unsafe {
            let dst = self.storage.as_mut_ptr().add(self.used);
            ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
        }
        self.used += src.len();
    }
}`,
    hints: [
      'Проверяется ли оставшееся место в storage перед копированием?',
      'Что произойдёт, если self.used + src.len() > 256?',
      'Отсутствие проверки границ приводит к записи за пределы массива storage и порче поля used или стека.',
    ],
    explanation: {
      rootCause:
        'Метод write_payload выполняет unsafe ptr::copy_nonoverlapping без проверки того, что self.used + src.len() <= self.storage.len().',
      exploitation:
        'Передача среза, превышающего свободный остаток буфера (256 - used), приводит к Out-of-Bounds Write: перезаписывается поле used (находящееся в структуре сразу после storage) или соседняя память на стеке/в куче.',
      fixCode: `    pub fn write_payload(&mut self, src: &[u8]) -> Result<(), &'static str> {
        let end = self.used.checked_add(src.len()).ok_or("length overflow")?;
        if end > self.storage.len() {
            return Err("frame capacity exceeded");
        }
        self.storage[self.used..end].copy_from_slice(src);
        self.used = end;
        Ok(())
    }`,
      fixNotes:
        'Используйте checked_add для защиты от переполнения usize и безопасный метод copy_from_slice по срезу self.storage[self.used..end] — блок unsafe здесь вообще не нужен.',
      interviewChecklist: [
        'Указать на отсутствие проверки границ перед pointer::add и ptr::copy_nonoverlapping',
        'Упомянуть риск integer overflow при сложении self.used + src.len()',
        'Предложить безопасную замену через срез и copy_from_slice без unsafe',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-data-race-sync-05',
    title: 'Rust (unsafe): Гонка данных из-за некорректного unsafe impl Sync',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'middle',
    tags: ['rust', 'unsafe', 'data-race', 'send-sync', 'concurrency'],
    isVulnerable: true,
    vulnerableLines: [9, 15, 23],
    code: `use std::thread;

pub struct TelemetryRing {
    ptr: *mut u64,
    cap: usize,
}

unsafe impl Send for TelemetryRing {}
unsafe impl Sync for TelemetryRing {}

impl TelemetryRing {
    pub fn record(&self, index: usize, value: u64) {
        if index < self.cap {
            unsafe {
                *self.ptr.add(index) = value;
            }
        }
    }
}

pub fn spawn_workers(ring: &'static TelemetryRing) {
    for id in 0..4 {
        thread::spawn(move || {
            ring.record(0, id);
        });
    }
}`,
    hints: [
      'Обратите внимание на сигнатуру record(&self, ...) и маркер Sync.',
      'Четыре потока одновременно вызывают ring.record(0, id) по разделяемой ссылке &TelemetryRing.',
      'Неатомарная запись в одну и ту же ячейку памяти из нескольких потоков — это Data Race (UB в Rust).',
    ],
    explanation: {
      rootCause:
        'TelemetryRing реализует unsafe impl Sync, разрешая одновременный доступ через &TelemetryRing из разных потоков, но метод record(&self, ...) выполняет обычную (неатомарную) запись по сырому указателю без синхронизации.',
      exploitation:
        'Четыре потока в spawn_workers одновременно пишут в индекс 0 (ring.record(0, id)). В Rust любая гонка данных (Data Race) является Undefined Behavior и может приводить к повреждению значений и некорректным оптимизациям компилятора.',
      fixCode: `use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

pub struct TelemetryRing {
    slots: Box<[AtomicU64]>,
}

impl TelemetryRing {
    pub fn record(&self, index: usize, value: u64) {
        if let Some(slot) = self.slots.get(index) {
            slot.store(value, Ordering::Relaxed);
        }
    }
}`,
      fixNotes:
        'Замените сырой *mut u64 на срез/вектор AtomicU64 (или оберните мутацию в Mutex). Тогда Sync выводится автоматически и безопасно без ручного unsafe impl Sync.',
      interviewChecklist: [
        'Объяснить, что Sync обязывает все &self-методы быть потокобезопасными',
        'Указать на Data Race при одновременной неатомарной записи в index 0',
        'Предложить AtomicU64 или Mutex вместо ручных unsafe impl Send/Sync',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-maybeuninit-assume-init-06',
    title: 'Rust (FFI): Вызов assume_init() для частично инициализированного буфера',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'middle',
    tags: ['rust', 'unsafe', 'ffi', 'maybeuninit', 'uninitialized-memory'],
    isVulnerable: true,
    vulnerableLines: [13],
    code: `use std::mem::MaybeUninit;
use std::os::raw::c_int;

extern "C" {
    fn native_recv(fd: c_int, buf: *mut u8, max_len: usize) -> isize;
}

pub fn read_datagram(fd: c_int) -> Result<[u8; 512], ()> {
    let mut buf = MaybeUninit::<[u8; 512]>::uninit();
    let n = unsafe { native_recv(fd, buf.as_mut_ptr() as *mut u8, 512) };
    if n <= 0 {
        return Err(());
    }
    Ok(unsafe { buf.assume_init() })
}`,
    hints: [
      'Сколько байт фактически записывает native_recv, если возвращает n < 512?',
      'Что происходит с байтами в диапазоне [n..512] при вызове buf.assume_init()?',
      'Чтение или материализация неинициализированных u8 через assume_init() — это UB и утечка памяти стека.',
    ],
    explanation: {
      rootCause:
        'native_recv заполняет только первые n байт буфера (где 0 < n <= 512), но buf.assume_init() объявляет инициализированным весь массив [u8; 512].',
      exploitation:
        'Хвост [n..512] содержит неинициализированный мусор со стека. Возврат [u8; 512] как инициализированного типа нарушает инварианты Rust (UB) и может привести к утечке чувствительных данных стека (Heartbleed-подобный сценарий).',
      fixCode: `pub fn read_datagram(fd: c_int) -> Result<Vec<u8>, ()> {
    let mut buf = [0u8; 512];
    let n = unsafe { native_recv(fd, buf.as_mut_ptr(), buf.len()) };
    if n <= 0 || (n as usize) > buf.len() {
        return Err(());
    }
    Ok(buf[..n as usize].to_vec())
}`,
      fixNotes:
        'Либо предварительно обнулите буфер ([0u8; 512]) и возвращайте только срез длины n (с проверкой n <= 512), либо используйте ReadBuf / Vec::set_len(n) после проверки 0 < n <= capacity.',
      interviewChecklist: [
        'Объяснить, почему assume_init() требует полной инициализации всех 512 байт',
        'Отметить риск утечки неинициализированной памяти стека и UB',
        'Также упомянуть необходимость проверки верхней границы n <= 512',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-from-utf8-unchecked-07',
    title: 'Rust (FFI): String::from_utf8_unchecked на недоверенных байтах из C',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'junior',
    tags: ['rust', 'unsafe', 'ffi', 'utf8', 'string'],
    isVulnerable: true,
    vulnerableLines: [10, 11],
    code: `use std::os::raw::c_char;
use std::slice;

#[no_mangle]
pub unsafe extern "C" fn extract_header_value(raw: *const c_char, len: usize) -> *mut String {
    if raw.is_null() {
        return std::ptr::null_mut();
    }
    let bytes = slice::from_raw_parts(raw as *const u8, len).to_vec();
    let s = String::from_utf8_unchecked(bytes);
    Box::into_raw(Box::new(s))
}`,
    hints: [
      'Какой инвариант гарантирует тип String в Rust?',
      'Что будет, если C-код передаст байты, не являющиеся валидным UTF-8?',
      'Также обратите внимание на slice::from_raw_parts при len == 0 или len > isize::MAX.',
    ],
    explanation: {
      rootCause:
        'String::from_utf8_unchecked пропускает проверку валидности UTF-8, хотя тип String/str в Rust строго требует валидного UTF-8 на уровне инварианта языка. Кроме того, len не проверяется на isize::MAX.',
      exploitation:
        'Передача произвольных бинарных данных (например, невалидных UTF-8 последовательностей из сетевого заголовка) через FFI приводит к созданию некорректной строки String, что вызывает UB при парсинге, индексации или итерации символов.',
      fixCode: `#[no_mangle]
pub unsafe extern "C" fn extract_header_value(raw: *const c_char, len: usize) -> *mut String {
    if len == 0 {
        return Box::into_raw(Box::new(String::new()));
    }
    if raw.is_null() || len > isize::MAX as usize {
        return std::ptr::null_mut();
    }
    let bytes = slice::from_raw_parts(raw as *const u8, len).to_vec();
    match String::from_utf8(bytes) {
        Ok(s) => Box::into_raw(Box::new(s)),
        Err(_) => std::ptr::null_mut(),
    }
}`,
      fixNotes:
        'Используйте безопасный String::from_utf8(bytes) и возвращайте ошибку/null при невалидном UTF-8, а также проверяйте len <= isize::MAX и случай len == 0.',
      interviewChecklist: [
        'Назвать нарушение инварианта UTF-8 в String::from_utf8_unchecked как UB',
        'Заменить на String::from_utf8 с обработкой ошибки',
        'Отметить проверку границ len для slice::from_raw_parts',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-aliasing-mut-refs-08',
    title: 'Rust (unsafe): Нарушение правил алиасинга при создании двух &mut из сырых указателей',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'middle',
    tags: ['rust', 'unsafe', 'aliasing', 'raw-pointer', 'ub'],
    isVulnerable: true,
    vulnerableLines: [10, 11],
    code: `pub struct Node {
    pub id: u32,
    pub weight: i64,
}

pub unsafe fn rebalance_pair(first: *mut Node, second: *mut Node) {
    if first.is_null() || second.is_null() {
        return;
    }
    let a = &mut *first;
    let b = &mut *second;
    let avg = (a.weight + b.weight) / 2;
    a.weight = avg;
    b.weight = avg;
}`,
    hints: [
      'Что произойдёт, если вызывающий код передаст first == second?',
      'Могут ли в Rust одновременно существовать две мутабельные ссылки &mut на один и тот же объект?',
      'Даже до записи создание &mut *first и &mut *second при совпадении адресов нарушает правило уникальности &mut.',
    ],
    explanation: {
      rootCause:
        'Функция преобразует first и second в две одновременно живущие эксклюзивные ссылки (&mut Node) без проверки first != second (и без проверки выравнивания).',
      exploitation:
        'При вызове rebalance_pair(p, p) создаются два алиасных &mut Node на одну область памяти. Компилятор с флагом noalias вправе оптимизировать чтения и записи исходя из того, что a и b не пересекаются, что вызывает UB и искажение данных.',
      fixCode: `pub unsafe fn rebalance_pair(first: *mut Node, second: *mut Node) {
    if first.is_null() || second.is_null() || first == second {
        return;
    }
    let a = &mut *first;
    let b = &mut *second;
    let avg = a.weight.saturating_add(b.weight) / 2;
    a.weight = avg;
    b.weight = avg;
}`,
      fixNotes:
        'Проверьте first == second (если указатели совпадают, балансировка пары не нужна или выполняется через одну ссылку) и зафиксируйте требования к валидности/выравниванию в секции # Safety.',
      interviewChecklist: [
        'Распознать создание двух &mut на один объект (Stacked Borrows / noalias UB)',
        'Добавить проверку first == second до создания &mut',
        'Упомянуть возможное переполнение i64 при сложении a.weight + b.weight',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-unaligned-read-09',
    title: 'Rust (unsafe): Невыровненное чтение структуры и переполнение offset при десериализации',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'senior',
    tags: ['rust', 'unsafe', 'alignment', 'integer-overflow', 'deserialization'],
    isVulnerable: true,
    vulnerableLines: [9, 13, 14],
    code: `#[repr(C)]
#[derive(Clone, Copy)]
pub struct FrameMeta {
    pub timestamp: u64,
    pub sequence: u64,
    pub flags: u32,
}

pub fn read_frame_meta(buffer: &[u8], offset: usize) -> Option<FrameMeta> {
    if offset + std::mem::size_of::<FrameMeta>() > buffer.len() {
        return None;
    }
    unsafe {
        let ptr = buffer.as_ptr().add(offset) as *const FrameMeta;
        Some(*ptr)
    }
}`,
    hints: [
      'Какое выравнивание требуется для FrameMeta (из-за u64) и какое выравнивание у &[u8]?',
      'Разыменование *ptr требует, чтобы адрес был кратен align_of::<FrameMeta>() (8 байт).',
      'Также проверьте выражение offset + size_of::<FrameMeta>() при больших значениях offset.',
    ],
    explanation: {
      rootCause:
        'В коде две проблемы: 1) приведение *const u8 к *const FrameMeta и разыменование *ptr нарушает требование выравнивания (FrameMeta требует align 8, а buffer может начинаться с нечётного адреса или offset); 2) offset + size_of::<FrameMeta>() может переполниться в release-сборке и обойти проверку длины.',
      exploitation:
        'Передача смещения, не кратного 8, вызывает UB (и SIGBUS на строгих архитектурах вроде ARM/SPARC), а передача offset = usize::MAX - 4 позволяет обойти проверку границ и прочитать память за пределами буфера.',
      fixCode: `pub fn read_frame_meta(buffer: &[u8], offset: usize) -> Option<FrameMeta> {
    let end = offset.checked_add(std::mem::size_of::<FrameMeta>())?;
    if end > buffer.len() {
        return None;
    }
    unsafe {
        let ptr = buffer.as_ptr().add(offset) as *const FrameMeta;
        Some(std::ptr::read_unaligned(ptr))
    }
}`,
      fixNotes:
        'Используйте checked_add для проверки границ без переполнения и ptr::read_unaligned (либо парсите поля явно через from_le_bytes/from_ne_bytes без unsafe вообще).',
      interviewChecklist: [
        'Отметить Unaligned Pointer Dereference (*ptr на *const FrameMeta из &[u8])',
        'Найти Integer Overflow в offset + size_of::<FrameMeta>()',
        'Предложить ptr::read_unaligned или безопасный разбор байтов через try_into + from_le_bytes',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-panic-double-free-10',
    title: 'Rust (unsafe): Double-Free при панике между ptr::read и ptr::write',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'senior',
    tags: ['rust', 'unsafe', 'panic-safety', 'double-free', 'ptr'],
    isVulnerable: true,
    vulnerableLines: [8, 9, 10],
    code: `use std::ptr;

pub fn map_in_place<T, F>(slot: &mut T, f: F)
where
    F: FnOnce(T) -> T,
{
    unsafe {
        let val = ptr::read(slot);
        let updated = f(val);
        ptr::write(slot, updated);
    }
}`,
    hints: [
      'Что произойдёт, если пользовательское замыкание f(val) запаникует?',
      'В момент паники val уже перемещён (и будет дропнут), а в slot осталась его побитовая копия.',
      'При раскрутке стека (unwinding) владелец slot повторно вызовет Drop для уже освобождённого значения.',
    ],
    explanation: {
      rootCause:
        'Функция не является panic-safe (exception-safe): между ptr::read(slot) и ptr::write(slot, updated) вызывается произвольный колбэк f(val).',
      exploitation:
        'Если f(val) паникует, ptr::write не выполняется, и при раскрутке стека (stack unwinding) деструктор T::drop сработает дважды: один раз для val внутри f, второй — для исходного значения в slot. Для типов вроде String или Vec это приводит к Double-Free.',
      fixCode: `use std::mem::ManuallyDrop;
use std::ptr;

pub fn map_in_place<T, F>(slot: &mut T, f: F)
where
    F: FnOnce(T) -> T,
{
    struct AbortOnDrop;
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            std::process::abort();
        }
    }

    unsafe {
        let guard = AbortOnDrop;
        let val = ptr::read(slot);
        let updated = f(val);
        ptr::write(slot, updated);
        let _ = ManuallyDrop::new(guard);
    }
}`,
      fixNotes:
        'Для корректной panic-safety либо используйте крейт take_mut / replace_with (который при панике перехватывает unwind или вызывает abort, не допуская double-free), либо сначала подмените slot безопасным значением по умолчанию через mem::take / mem::replace.',
      interviewChecklist: [
        'Объяснить концепцию Panic Safety (unwind safety) в unsafe-коде',
        'Показать сценарий Double-Free при панике внутри FnOnce(T) -> T',
        'Предложить drop-guard с abort при раскрутке или mem::replace с Default',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-cstr-no-nul-11',
    title: 'Rust (FFI): CStr::from_ptr для фиксированного массива без гарантии NUL-терминатора',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'middle',
    tags: ['rust', 'unsafe', 'ffi', 'cstr', 'oob-read'],
    isVulnerable: true,
    vulnerableLines: [15],
    code: `use std::ffi::CStr;
use std::os::raw::c_char;

#[repr(C)]
pub struct HardwareDeviceInfo {
    pub vendor_id: u16,
    pub product_id: u16,
    pub serial: [c_char; 16],
}

#[no_mangle]
pub unsafe extern "C" fn log_device_serial(info: *const HardwareDeviceInfo) -> usize {
    if info.is_null() {
        return 0;
    }
    let c_str = CStr::from_ptr((*info).serial.as_ptr());
    c_str.to_bytes().len()
}`,
    hints: [
      'Поле serial имеет фиксированную длину 16 байт.',
      'Что сделает CStr::from_ptr, если в массиве serial все 16 символов ненулевые?',
      'Отсутствие NUL-байта заставит CStr::from_ptr читать память за пределами структуры HardwareDeviceInfo.',
    ],
    explanation: {
      rootCause:
        'CStr::from_ptr сканирует память до первого нулевого байта (\\0), предполагая, что строка гарантированно NUL-терминирована и не выходит за пределы выделенного объекта.',
      exploitation:
        'Если C-код или устройство заполнит все 16 байт поля serial без завершающего \\0, CStr::from_ptr выйдет за границы массива serial и структуры HardwareDeviceInfo (Out-of-Bounds Read / UB).',
      fixCode: `#[no_mangle]
pub unsafe extern "C" fn log_device_serial(info: *const HardwareDeviceInfo) -> usize {
    if info.is_null() {
        return 0;
    }
    let raw_bytes: &[u8; 16] = &*((*info).serial.as_ptr() as *const [u8; 16]);
    raw_bytes.iter().position(|&b| b == 0).unwrap_or(raw_bytes.len())
}`,
      fixNotes:
        'Для фиксированных буферов [c_char; N] ищите первый нулевой байт вручную в пределах N байт (через position(|&b| b == 0) или CStr::from_bytes_until_nul), не полагаясь на неограниченный поиск CStr::from_ptr.',
      interviewChecklist: [
        'Указать на риск отсутствия \\0 в фиксированном C-массиве [c_char; 16]',
        'Объяснить, что CStr::from_ptr приведёт к чтению за пределами структуры',
        'Предложить ограниченный поиск NUL-байта в пределах 16 байт',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-transmute-static-lifetime-12',
    title: 'Rust (unsafe): Продление времени жизни до static через mem::transmute',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'junior',
    tags: ['rust', 'unsafe', 'lifetime', 'transmute', 'uaf'],
    isVulnerable: true,
    vulnerableLines: [5, 7],
    code: `use std::mem;
use std::thread;

pub fn process_async(payload: &[u8]) {
    let static_slice: &'static [u8] = unsafe { mem::transmute(payload) };
    thread::spawn(move || {
        let checksum: u8 = static_slice.iter().fold(0, |acc, &x| acc ^ x);
        println!("checksum: {}", checksum);
    });
}`,
    hints: [
      'Зачем в этом коде используется mem::transmute(payload)?',
      'Функция process_async завершается сразу после thread::spawn, не дожидаясь окончания потока.',
      'Когда вызывающий код освободит payload, фоновый поток продолжит читать освобождённую память.',
    ],
    explanation: {
      rootCause:
        'mem::transmute обходит borrow checker, искусственно превращая заимствованный срез &[u8] с локальным временем жизни в &\'static [u8] для передачи в thread::spawn.',
      exploitation:
        'Как только process_async вернёт управление, вызывающий поток может освободить или перезаписать буфер payload. Фоновый поток прочитает уже освобождённую память (Use-After-Free / Data Race).',
      fixCode: `use std::thread;

pub fn process_async(payload: &[u8]) {
    let owned = payload.to_vec();
    thread::spawn(move || {
        let checksum: u8 = owned.iter().fold(0, |acc, &x| acc ^ x);
        println!("checksum: {}", checksum);
    });
}`,
      fixNotes:
        'Передавайте в фоновый поток владеющие данные (payload.to_vec() или Arc<[u8]>), либо используйте std::thread::scope, если нужно дождаться завершения потоков до выхода из функции.',
      interviewChecklist: [
        'Объяснить, почему transmute для времени жизни не продлевает жизнь реальных данных',
        'Показать сценарий Use-After-Free в фоновом потоке',
        'Предложить .to_vec() / Arc<[u8]> или thread::scope вместо unsafe',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-box-from-raw-uaf-13',
    title: 'Rust (FFI): Преждевременное освобождение указателя через Box::from_raw в геттере',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'junior',
    tags: ['rust', 'unsafe', 'ffi', 'box-from-raw', 'uaf', 'double-free'],
    isVulnerable: true,
    vulnerableLines: [16],
    code: `pub struct CryptoContext {
    pub key_id: u32,
    pub counter: u64,
}

#[no_mangle]
pub extern "C" fn ctx_create(key_id: u32) -> *mut CryptoContext {
    Box::into_raw(Box::new(CryptoContext { key_id, counter: 0 }))
}

#[no_mangle]
pub unsafe extern "C" fn ctx_get_key_id(ctx: *mut CryptoContext) -> u32 {
    if ctx.is_null() {
        return 0;
    }
    let boxed = Box::from_raw(ctx);
    boxed.key_id
}

#[no_mangle]
pub unsafe extern "C" fn ctx_destroy(ctx: *mut CryptoContext) {
    if !ctx.is_null() {
        drop(Box::from_raw(ctx));
    }
}`,
    hints: [
      'Что происходит с переменной boxed в конце функции ctx_get_key_id?',
      'Box::from_raw забирает владение указателем и автоматически освобождает память при выходе из области видимости.',
      'После вызова ctx_get_key_id указатель ctx становится невалидным, а ctx_destroy вызовет Double-Free.',
    ],
    explanation: {
      rootCause:
        'В ctx_get_key_id используется Box::from_raw(ctx) для чтения поля key_id. По завершении функции boxed уничтожается, освобождая память CryptoContext, хотя вызывающий C-код всё ещё считает указатель живым.',
      exploitation:
        'Повторный вызов ctx_get_key_id или последующий вызов ctx_destroy(ctx) приведёт к Use-After-Free и Double-Free с повреждением кучи.',
      fixCode: `#[no_mangle]
pub unsafe extern "C" fn ctx_get_key_id(ctx: *const CryptoContext) -> u32 {
    if ctx.is_null() {
        return 0;
    }
    (*ctx).key_id
}`,
      fixNotes:
        'Для чтения или заимствования непрозрачного FFI-указателя используйте обычную ссылку &*ctx (или (*ctx).field), а Box::from_raw применяйте исключительно в функции-деструкторе ctx_destroy.',
      interviewChecklist: [
        'Понимать разницу между заимствованием (&*ctx) и передачей владения (Box::from_raw)',
        'Описать цепочку Use-After-Free -> Double-Free при последующем ctx_destroy',
        'Упомянуть проверку выравнивания указателя при FFI-вызовах',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-null-deref-bool-14',
    title: 'Rust (FFI): Разыменование непроверенного указателя opts и валидность bool из C',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'junior',
    tags: ['rust', 'unsafe', 'ffi', 'null-pointer', 'bool'],
    isVulnerable: true,
    vulnerableLines: [10],
    code: `#[repr(C)]
pub struct ConnOptions {
    pub timeout_ms: u32,
    pub retries: u8,
    pub tls_enabled: bool,
}

#[no_mangle]
pub unsafe extern "C" fn open_connection(opts: *const ConnOptions) -> u32 {
    let cfg = &*opts;
    if cfg.tls_enabled {
        cfg.timeout_ms * (cfg.retries as u32 + 1)
    } else {
        cfg.timeout_ms
    }
}`,
    hints: [
      'Что произойдёт, если C-код вызовет open_connection(NULL)?',
      'Также обратите внимание на тип bool в #[repr(C)] структуре на границе FFI.',
      'Разыменование NULL — немедленное UB, а значение tls_enabled вне {0, 1} тоже нарушает инвариант bool в Rust.',
    ],
    explanation: {
      rootCause:
        'Указатель opts разыменовывается (&*opts) без проверки opts.is_null(). Дополнительно поле tls_enabled имеет тип bool: если неинициализированная или некорректная C-структура передаст байт отличный от 0 и 1, создание ссылки &ConnOptions вызовет UB, а умножение timeout_ms * (retries + 1) может переполниться.',
      exploitation:
        'Передача NULL приведёт к аварийному завершению (или UB при оптимизации компилятором проверок после разыменования), а мусор в поле bool сломает ветвление компилятора.',
      fixCode: `#[repr(C)]
pub struct ConnOptions {
    pub timeout_ms: u32,
    pub retries: u8,
    pub tls_enabled: u8,
}

#[no_mangle]
pub unsafe extern "C" fn open_connection(opts: *const ConnOptions) -> u32 {
    if opts.is_null() {
        return 0;
    }
    let cfg = &*opts;
    if cfg.tls_enabled != 0 {
        cfg.timeout_ms.saturating_mul(cfg.retries as u32 + 1)
    } else {
        cfg.timeout_ms
    }
}`,
      fixNotes:
        'Всегда проверяйте входящие FFI-указатели на is_null() (и при необходимости выравнивание), используйте u8 вместо bool в #[repr(C)] структурах для недоверенного C-кода и saturating_mul для расчётов.',
      interviewChecklist: [
        'Отметить отсутствие проверки opts.is_null() перед &*opts',
        'Упомянуть инвариант Rust bool (допустимы только 0 и 1) на границе FFI',
        'Заметить потенциальное переполнение u32 при умножении timeout_ms',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-off-by-one-unchecked-15',
    title: 'Rust (unsafe): Ошибка на единицу (off-by-one) перед get_unchecked_mut',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'junior',
    tags: ['rust', 'unsafe', 'off-by-one', 'oob-write', 'get_unchecked_mut'],
    isVulnerable: true,
    vulnerableLines: [13, 15],
    code: `pub struct RoutingTable {
    entries: Vec<u32>,
}

impl RoutingTable {
    pub fn with_capacity(size: usize) -> Self {
        Self {
            entries: vec![0; size],
        }
    }

    pub fn set_route(&mut self, index: usize, next_hop: u32) {
        if index <= self.entries.len() {
            unsafe {
                *self.entries.get_unchecked_mut(index) = next_hop;
            }
        }
    }
}`,
    hints: [
      'Проверьте условие в if перед вызовом get_unchecked_mut.',
      'Какой максимальный допустимый индекс для вектора длиной len?',
      'При index == self.entries.len() происходит запись на 4 байта за пределы буфера.',
    ],
    explanation: {
      rootCause:
        'В проверке границ допущена ошибка off-by-one: написано index <= self.entries.len() вместо index < self.entries.len().',
      exploitation:
        'При передаче index == self.entries.len() get_unchecked_mut пропускает проверку границ и записывает next_hop за пределы выделенной памяти Vec (Heap Out-of-Bounds Write).',
      fixCode: `    pub fn set_route(&mut self, index: usize, next_hop: u32) {
        if let Some(slot) = self.entries.get_mut(index) {
            *slot = next_hop;
        }
    }`,
      fixNotes:
        'Вместо ручной проверки + get_unchecked_mut используйте безопасный self.entries.get_mut(index) — компилятор сам устранит лишние проверки, исключив риск off-by-one.',
      interviewChecklist: [
        'Найти off-by-one (<= вместо <) перед get_unchecked_mut',
        'Пояснить последствия записи за границу Vec в куче',
        'Заменить на безопасный .get_mut(index) без unsafe',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-transmute-enum-16',
    title: 'Rust (FFI): Невалидный дискриминант enum через mem::transmute(u8)',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'middle',
    tags: ['rust', 'unsafe', 'ffi', 'enum', 'transmute'],
    isVulnerable: true,
    vulnerableLines: [12],
    code: `use std::mem;

#[repr(u8)]
#[derive(Debug, PartialEq, Eq)]
pub enum AuthStatus {
    Denied = 0,
    Granted = 1,
    MfaRequired = 2,
}

#[no_mangle]
pub unsafe extern "C" fn handle_auth_code(raw_code: u8) -> bool {
    let status: AuthStatus = mem::transmute(raw_code);
    matches!(status, AuthStatus::Granted)
}`,
    hints: [
      'Какие числовые значения допустимы для перечисления AuthStatus?',
      'Что произойдёт, если C-код передаст raw_code = 3 или 255?',
      'Создание enum с недопустимым дискриминантом через mem::transmute — немедленное UB в Rust.',
    ],
    explanation: {
      rootCause:
        'AuthStatus имеет только три валидных значения дискриминанта (0, 1, 2). Преобразование произвольного u8 через mem::transmute создаёт значение enum с недопустимым тегом при любом raw_code >= 3.',
      exploitation:
        'Невалидный дискриминант enum нарушает инварианты типа в Rust (UB): компилятор вправе предполагать, что значение всегда в диапазоне 0..=2, и генерировать некорректную таблицу переходов или ветвление, вплоть до ошибочного возврата true (обход авторизации).',
      fixCode: `impl TryFrom<u8> for AuthStatus {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Denied),
            1 => Ok(Self::Granted),
            2 => Ok(Self::MfaRequired),
            _ => Err(()),
        }
    }
}

#[no_mangle]
pub extern "C" fn handle_auth_code(raw_code: u8) -> bool {
    matches!(AuthStatus::try_from(raw_code), Ok(AuthStatus::Granted))
}`,
      fixNotes:
        'Никогда не трансмутируйте примитивы из FFI в enum напрямую. Реализуйте TryFrom<u8> с явным match и безопасной обработкой неизвестных кодов (fail-closed).',
      interviewChecklist: [
        'Объяснить, почему невалидный дискриминант enum через transmute — это UB',
        'Указать на риск некорректной оптимизации match/matches! и обхода логики',
        'Заменить mem::transmute на TryFrom<u8> с безопасным match',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-cstring-from-raw-c-alloc-17',
    title: 'Rust (FFI): CString::from_raw для указателя, выделенного C-функцией strdup',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'middle',
    tags: ['rust', 'unsafe', 'ffi', 'cstring', 'allocator'],
    isVulnerable: true,
    vulnerableLines: [13],
    code: `use std::ffi::CString;
use std::os::raw::c_char;

extern "C" {
    fn c_strdup_username(uid: u32) -> *mut c_char;
}

pub fn get_username_owned(uid: u32) -> Option<String> {
    unsafe {
        let raw = c_strdup_username(uid);
        if raw.is_null() {
            return None;
        }
        let c_str = CString::from_raw(raw);
        c_str.into_string().ok()
    }
}`,
    hints: [
      'Прочитайте контракт безопасности для CString::from_raw.',
      'Для каких указателей разрешено вызывать CString::from_raw?',
      'raw был выделен в C через strdup/malloc, а CString::from_raw освободит его аллокатором Rust.',
    ],
    explanation: {
      rootCause:
        'Согласно документации Rust, в CString::from_raw можно передавать только указатели, ранее полученные из CString::into_raw. Указатель от C-функции c_strdup_username выделен C-аллокатором (malloc), а не аллокатором Rust.',
      exploitation:
        'При вызове c_str.into_string() или при drop(c_str) Rust попытается освободить C-строку через собственный GlobalAlloc, что приведёт к несоответствию аллокаторов, повреждению кучи и падению.',
      fixCode: `use std::ffi::CStr;
use std::os::raw::c_char;

extern "C" {
    fn c_strdup_username(uid: u32) -> *mut c_char;
    fn free(ptr: *mut std::os::raw::c_void);
}

pub fn get_username_owned(uid: u32) -> Option<String> {
    unsafe {
        let raw = c_strdup_username(uid);
        if raw.is_null() {
            return None;
        }
        let result = CStr::from_ptr(raw).to_str().ok().map(|s| s.to_owned());
        free(raw as *mut std::os::raw::c_void);
        result
    }
}`,
      fixNotes:
        'Заимствуйте строку через CStr::from_ptr(raw), скопируйте её в Rust String (.to_str().ok().map(str::to_owned)) и освободите исходный указатель на стороне C (через libc::free или специальный FFI-деструктор).',
      interviewChecklist: [
        'Знать контракт CString::from_raw (только парный указатель из CString::into_raw)',
        'Понимать последствия allocator mismatch при освобождении памяти из C',
        'Показать безопасный паттерн через CStr::from_ptr + копирование + C free',
      ],
    },
  },
  {
    id: 'rust-unsafe-ffi-alloc-layout-overflow-18',
    title: 'Rust (FFI): Переполнение при расчёте размера и Layout::from_size_align_unchecked',
    language: 'rust',
    category: 'unsafe-ffi',
    difficulty: 'senior',
    tags: ['rust', 'unsafe', 'ffi', 'alloc', 'integer-overflow', 'layout'],
    isVulnerable: true,
    vulnerableLines: [8, 9, 10],
    code: `use std::alloc::{alloc, Layout};

#[no_mangle]
pub unsafe extern "C" fn alloc_u64_buffer(count: usize) -> *mut u64 {
    if count == 0 {
        return std::ptr::null_mut();
    }
    let total_bytes = count * std::mem::size_of::<u64>();
    let layout = Layout::from_size_align_unchecked(total_bytes, std::mem::align_of::<u64>());
    alloc(layout) as *mut u64
}`,
    hints: [
      'Что произойдёт в release-сборке при count = usize::MAX / 8 + 1?',
      'Какие инварианты требует Layout::from_size_align_unchecked и std::alloc::alloc?',
      'При переполнении total_bytes может стать 0 или маленьким числом, а size > isize::MAX нарушает контракт Layout.',
    ],
    explanation: {
      rootCause:
        'Умножение count * size_of::<u64>() не защищено от переполнения, а Layout::from_size_align_unchecked отключает проверку size <= isize::MAX. Кроме того, при переполнении total_bytes в 0 вызов std::alloc::alloc с нулевым размером является UB.',
      exploitation:
        'Атакующий, контролирующий count (например, count = (usize::MAX / 8) + 2), вызовет переполнение total_bytes до 8 байт. Будет выделен буфер под 1 элемент вместо огромного массива, что приведёт к массовому Heap Buffer Overflow при записи.',
      fixCode: `use std::alloc::{alloc, Layout};

#[no_mangle]
pub unsafe extern "C" fn alloc_u64_buffer(count: usize) -> *mut u64 {
    if count == 0 {
        return std::ptr::null_mut();
    }
    let Ok(layout) = Layout::array::<u64>(count) else {
        return std::ptr::null_mut();
    };
    alloc(layout) as *mut u64
}`,
      fixNotes:
        'Используйте безопасный конструктор Layout::array::<u64>(count), который сам проверяет переполнение умножения и ограничение isize::MAX. Также не забывайте, что alloc(layout) может вернуть null при OOM (это корректно для FFI, но должно быть отражено в контракте).',
      interviewChecklist: [
        'Найти integer overflow в count * size_of::<u64>() (under-allocation -> heap overflow)',
        'Указать на UB при total_bytes == 0 в std::alloc::alloc и при size > isize::MAX в Layout',
        'Предложить Layout::array::<u64>(count) вместо from_size_align_unchecked',
      ],
    },
  },
]

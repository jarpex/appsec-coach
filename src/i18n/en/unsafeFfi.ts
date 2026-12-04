import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'rust-unsafe-ffi-parse-packet-01': {
    title: 'Rust (FFI): Binary frame parser without validating data and the invariants of slice::from_raw_parts',
    hints: [
      'Check whether all pointers are validated before being dereferenced and turned into a slice.',
      'Inside RawPacket there is also a raw pointer data and a length len.',
      'slice::from_raw_parts requires non-null and a valid pointer even when len == 0, as well as len <= isize::MAX.',
    ],
    explanation: {
      rootCause:
        'The function checks only pkt.is_null(), but does not check packet.data for null or packet.len for a valid size (len <= isize::MAX), and does not guarantee the alignment and validity of the memory behind pkt and packet.data.',
      exploitation:
        'If C code passes RawPacket { data: NULL, len: 0 } or an arbitrary len > isize::MAX, the call to slice::from_raw_parts immediately produces Undefined Behavior (UB) or an out-of-bounds read and crashes the process.',
      fixNotes:
        'For slice::from_raw_parts(data, len) the data pointer must be non-null and aligned even when len == 0, so the len == 0 case must be handled separately before calling from_raw_parts, and for a non-zero length you must check !packet.data.is_null() and packet.len <= isize::MAX as usize.',
      interviewChecklist: [
        'Check the nested pointer packet.data, not only the outer pkt',
        'Point out that slice::from_raw_parts forbids NULL even when len == 0',
        'Mention the limit len * size_of::<T>() <= isize::MAX and the safety contract of the FFI function',
      ],
    },
  },
  'rust-unsafe-ffi-cstring-uaf-02': {
    title: 'Rust (FFI): Dangling pointer (Use-After-Free) from a temporary CString::as_ptr()',
    hints: [
      'Look at the lifetime of the CString object on the line with .as_ptr().',
      'CString::new(...) returns a temporary value that is not bound to a variable.',
      'The temporary CString is destroyed at the end of line 10, leaving c_path a dangling pointer for c_load_config.',
    ],
    explanation: {
      rootCause:
        'CString::new(full_path)...as_ptr() takes a raw pointer from a temporary CString, which is immediately freed (drop) at the end of the statement let c_path = ...;',
      exploitation:
        'c_load_config receives a pointer to already-freed heap memory (Use-After-Free). At best the configuration will not load; at worst another thread reuses the heap and the C function reads unrelated data or crashes.',
      fixNotes:
        'Bind the CString to a local variable (let c_path = CString::new(...)?;) so that it lives until c_load_config(c_path.as_ptr()) completes.',
      interviewChecklist: [
        'Recognize the classic CString::new(...).as_ptr() -> dangling pointer pattern',
        'Explain that a raw pointer *const c_char does not extend the owner’s lifetime',
        'Show the fix by storing the CString in a local variable',
      ],
    },
  },
  'rust-unsafe-ffi-vec-from-raw-parts-03': {
    title: 'Rust (FFI): Vec::from_raw_parts for memory allocated in a C allocator',
    hints: [
      'Who allocated the memory for ptr, and who will free it when the Vec is dropped?',
      'Vec::from_raw_parts transfers ownership of the memory to Rust’s global allocator.',
      'Freeing a C buffer (malloc) through Rust’s GlobalAlloc (jemalloc/mimalloc/system) causes heap corruption.',
    ],
    explanation: {
      rootCause:
        'Vec::from_raw_parts requires that the buffer be allocated by Rust’s global allocator with the exact Layout for capacity elements of u64. Memory from a C function is usually allocated via malloc or an internal pool and is incompatible with the Rust allocator.',
      exploitation:
        'When the returned Vec<u64> is destroyed (or reallocated), Rust tries to free the C pointer with its own allocator, which leads to heap metadata corruption (heap corruption) and a crash or RCE.',
      fixNotes:
        'Copy the data via slice::from_raw_parts(...).to_vec() into a Rust-owned Vec and free the original buffer with the corresponding C function (c_free_sessions), or wrap it in an RAII structure with a custom Drop.',
      interviewChecklist: [
        'Note the allocator incompatibility (C malloc vs Rust GlobalAlloc) in Vec::from_raw_parts',
        'Point out the need to free C memory on the C side or via an FFI destructor',
        'Check len for overflow of isize::MAX / size_of::<u64>() before slice::from_raw_parts',
      ],
    },
  },
  'rust-unsafe-ffi-copy-nonoverlapping-oob-04': {
    title: 'Rust (unsafe): Overflow of a fixed buffer in ptr::copy_nonoverlapping',
    hints: [
      'Is the remaining space in storage checked before copying?',
      'What happens if self.used + src.len() > 256?',
      'The absence of a bounds check leads to writing past the storage array and corrupting the used field or the stack.',
    ],
    explanation: {
      rootCause:
        'The write_payload method performs an unsafe ptr::copy_nonoverlapping without checking that self.used + src.len() <= self.storage.len().',
      exploitation:
        'Passing a slice larger than the buffer’s free remainder (256 - used) causes an Out-of-Bounds Write: the used field (located in the structure right after storage) or neighboring memory on the stack/heap is overwritten.',
      fixNotes:
        'Use checked_add to guard against usize overflow and the safe copy_from_slice method on the slice self.storage[self.used..end] — the unsafe block here is not needed at all.',
      interviewChecklist: [
        'Point out the absence of a bounds check before pointer::add and ptr::copy_nonoverlapping',
        'Mention the risk of integer overflow when adding self.used + src.len()',
        'Suggest a safe replacement via a slice and copy_from_slice without unsafe',
      ],
    },
  },
  'rust-unsafe-ffi-data-race-sync-05': {
    title: 'Rust (unsafe): Data race from an incorrect unsafe impl Sync',
    hints: [
      'Note the signature record(&self, ...) and the Sync marker.',
      'Four threads simultaneously call ring.record(0, id) through a shared reference &TelemetryRing.',
      'A non-atomic write to the same memory cell from multiple threads is a Data Race (UB in Rust).',
    ],
    explanation: {
      rootCause:
        'TelemetryRing implements unsafe impl Sync, allowing simultaneous access through &TelemetryRing from different threads, but the record(&self, ...) method performs an ordinary (non-atomic) write through a raw pointer without synchronization.',
      exploitation:
        'Four threads in spawn_workers simultaneously write to index 0 (ring.record(0, id)). In Rust any data race is Undefined Behavior and can lead to corrupted values and incorrect compiler optimizations.',
      fixNotes:
        'Replace the raw *mut u64 with a slice/vector of AtomicU64 (or wrap the mutation in a Mutex). Then Sync is derived automatically and safely without a manual unsafe impl Sync.',
      interviewChecklist: [
        'Explain that Sync requires all &self methods to be thread-safe',
        'Point out the Data Race when writing non-atomically to index 0 simultaneously',
        'Suggest AtomicU64 or Mutex instead of manual unsafe impl Send/Sync',
      ],
    },
  },
  'rust-unsafe-ffi-maybeuninit-assume-init-06': {
    title: 'Rust (FFI): Calling assume_init() on a partially initialized buffer',
    hints: [
      'How many bytes does native_recv actually write if it returns n < 512?',
      'What happens to the bytes in the range [n..512] when buf.assume_init() is called?',
      'Reading or materializing uninitialized u8 via assume_init() is UB and a stack memory leak.',
    ],
    explanation: {
      rootCause:
        'native_recv fills only the first n bytes of the buffer (where 0 < n <= 512), but buf.assume_init() declares the entire array [u8; 512] initialized.',
      exploitation:
        'The tail [n..512] contains uninitialized garbage from the stack. Returning [u8; 512] as an initialized type violates Rust’s invariants (UB) and can lead to a leak of sensitive stack data (a Heartbleed-like scenario).',
      fixNotes:
        'Either zero the buffer beforehand ([0u8; 512]) and return only a slice of length n (with an n <= 512 check), or use ReadBuf / Vec::set_len(n) after checking 0 < n <= capacity.',
      interviewChecklist: [
        'Explain why assume_init() requires all 512 bytes to be fully initialized',
        'Note the risk of leaking uninitialized stack memory and UB',
        'Also mention the need to check the upper bound n <= 512',
      ],
    },
  },
  'rust-unsafe-ffi-from-utf8-unchecked-07': {
    title: 'Rust (FFI): String::from_utf8_unchecked on untrusted bytes from C',
    hints: [
      'What invariant does the String type guarantee in Rust?',
      'What happens if C code passes bytes that are not valid UTF-8?',
      'Also note slice::from_raw_parts when len == 0 or len > isize::MAX.',
    ],
    explanation: {
      rootCause:
        'String::from_utf8_unchecked skips the UTF-8 validity check, although the String/str type in Rust strictly requires valid UTF-8 as a language-level invariant. In addition, len is not checked against isize::MAX.',
      exploitation:
        'Passing arbitrary binary data (for example, invalid UTF-8 sequences from a network header) through FFI creates an invalid String, which causes UB during parsing, indexing, or character iteration.',
      fixNotes:
        'Use the safe String::from_utf8(bytes) and return an error/null on invalid UTF-8, and also check len <= isize::MAX and the len == 0 case.',
      interviewChecklist: [
        'Name the UTF-8 invariant violation in String::from_utf8_unchecked as UB',
        'Replace with String::from_utf8 with error handling',
        'Note the bounds check of len for slice::from_raw_parts',
      ],
    },
  },
  'rust-unsafe-ffi-aliasing-mut-refs-08': {
    title: 'Rust (unsafe): Violating aliasing rules by creating two &mut from raw pointers',
    hints: [
      'What happens if the caller passes first == second?',
      'Can two mutable references &mut to the same object exist simultaneously in Rust?',
      'Even before any write, creating &mut *first and &mut *second when the addresses match violates the uniqueness rule of &mut.',
    ],
    explanation: {
      rootCause:
        'The function converts first and second into two simultaneously live exclusive references (&mut Node) without checking first != second (and without checking alignment).',
      exploitation:
        'When calling rebalance_pair(p, p), two aliasing &mut Node to the same memory region are created. The compiler with the noalias flag is entitled to optimize reads and writes assuming that a and b do not overlap, which causes UB and data corruption.',
      fixNotes:
        'Check first == second (if the pointers match, pair balancing is unnecessary or should be done through a single reference) and document the validity/alignment requirements in the # Safety section.',
      interviewChecklist: [
        'Recognize the creation of two &mut to one object (Stacked Borrows / noalias UB)',
        'Add a first == second check before creating &mut',
        'Mention the possible i64 overflow when adding a.weight + b.weight',
      ],
    },
  },
  'rust-unsafe-ffi-unaligned-read-09': {
    title: 'Rust (unsafe): Unaligned struct read and offset overflow during deserialization',
    hints: [
      'What alignment does FrameMeta require (because of u64), and what alignment does &[u8] have?',
      'Dereferencing *ptr requires the address to be a multiple of align_of::<FrameMeta>() (8 bytes).',
      'Also check the expression offset + size_of::<FrameMeta>() for large values of offset.',
    ],
    explanation: {
      rootCause:
        'The code has two problems: 1) casting *const u8 to *const FrameMeta and dereferencing *ptr violates the alignment requirement (FrameMeta requires align 8, but buffer may start at an odd address or offset); 2) offset + size_of::<FrameMeta>() can overflow in a release build and bypass the length check.',
      exploitation:
        'Passing an offset that is not a multiple of 8 causes UB (and SIGBUS on strict architectures like ARM/SPARC), while passing offset = usize::MAX - 4 allows bypassing the bounds check and reading memory past the buffer.',
      fixNotes:
        'Use checked_add for overflow-free bounds checking and ptr::read_unaligned (or parse the fields explicitly via from_le_bytes/from_ne_bytes without unsafe at all).',
      interviewChecklist: [
        'Note the Unaligned Pointer Dereference (*ptr on *const FrameMeta from &[u8])',
        'Find the Integer Overflow in offset + size_of::<FrameMeta>()',
        'Suggest ptr::read_unaligned or safe byte parsing via try_into + from_le_bytes',
      ],
    },
  },
  'rust-unsafe-ffi-panic-double-free-10': {
    title: 'Rust (unsafe): Double-Free on panic between ptr::read and ptr::write',
    hints: [
      'What happens if the user closure f(val) panics?',
      'At the moment of panic, val has already been moved (and will be dropped), while a bitwise copy remains in slot.',
      'During stack unwinding, the owner of slot will call Drop again for the already-freed value.',
    ],
    explanation: {
      rootCause:
        'The function is not panic-safe (exception-safe): an arbitrary callback f(val) is called between ptr::read(slot) and ptr::write(slot, updated).',
      exploitation:
        'If f(val) panics, ptr::write is not executed, and during stack unwinding the destructor T::drop fires twice: once for val inside f, and a second time for the original value in slot. For types like String or Vec this leads to a Double-Free.',
      fixNotes:
        'For correct panic-safety, either use the take_mut / replace_with crate (which catches the unwind on panic or calls abort, preventing a double-free), or first swap slot with a safe default value via mem::take / mem::replace.',
      interviewChecklist: [
        'Explain the concept of Panic Safety (unwind safety) in unsafe code',
        'Show the Double-Free scenario when panicking inside FnOnce(T) -> T',
        'Suggest a drop-guard with abort on unwinding or mem::replace with Default',
      ],
    },
  },
  'rust-unsafe-ffi-cstr-no-nul-11': {
    title: 'Rust (FFI): CStr::from_ptr for a fixed array without a NUL terminator guarantee',
    hints: [
      'The serial field has a fixed length of 16 bytes.',
      'What does CStr::from_ptr do if all 16 characters in the serial array are non-zero?',
      'The absence of a NUL byte will force CStr::from_ptr to read memory past the HardwareDeviceInfo structure.',
    ],
    explanation: {
      rootCause:
        'CStr::from_ptr scans memory up to the first zero byte (\\0), assuming that the string is guaranteed to be NUL-terminated and does not go beyond the allocated object.',
      exploitation:
        'If C code or the device fills all 16 bytes of the serial field without a terminating \\0, CStr::from_ptr will read past the serial array and the HardwareDeviceInfo structure (Out-of-Bounds Read / UB).',
      fixNotes:
        'For fixed buffers [c_char; N], search for the first zero byte manually within N bytes (via position(|&b| b == 0) or CStr::from_bytes_until_nul), rather than relying on the unbounded search of CStr::from_ptr.',
      interviewChecklist: [
        'Point out the risk of a missing \\0 in a fixed C array [c_char; 16]',
        'Explain that CStr::from_ptr will read past the structure',
        'Suggest a bounded search for the NUL byte within 16 bytes',
      ],
    },
  },
  'rust-unsafe-ffi-transmute-static-lifetime-12': {
    title: 'Rust (unsafe): Extending a lifetime to static via mem::transmute',
    hints: [
      'Why is mem::transmute(payload) used in this code?',
      'The process_async function returns right after thread::spawn, without waiting for the thread to finish.',
      'When the caller frees payload, the background thread will continue reading freed memory.',
    ],
    explanation: {
      rootCause:
        'mem::transmute bypasses the borrow checker, artificially turning a borrowed slice &[u8] with a local lifetime into &\'static [u8] to pass to thread::spawn.',
      exploitation:
        'As soon as process_async returns, the calling thread may free or overwrite the payload buffer. The background thread will read already-freed memory (Use-After-Free / Data Race).',
      fixNotes:
        'Pass owning data to the background thread (payload.to_vec() or Arc<[u8]>), or use std::thread::scope if you need to wait for the threads to finish before leaving the function.',
      interviewChecklist: [
        'Explain why transmute for a lifetime does not extend the life of the real data',
        'Show the Use-After-Free scenario in the background thread',
        'Suggest .to_vec() / Arc<[u8]> or thread::scope instead of unsafe',
      ],
    },
  },
  'rust-unsafe-ffi-box-from-raw-uaf-13': {
    title: 'Rust (FFI): Premature freeing of a pointer via Box::from_raw in a getter',
    hints: [
      'What happens to the boxed variable at the end of the ctx_get_key_id function?',
      'Box::from_raw takes ownership of the pointer and automatically frees the memory when leaving scope.',
      'After calling ctx_get_key_id the ctx pointer becomes invalid, and ctx_destroy will cause a Double-Free.',
    ],
    explanation: {
      rootCause:
        'ctx_get_key_id uses Box::from_raw(ctx) to read the key_id field. When the function completes, boxed is destroyed, freeing the CryptoContext memory, although the calling C code still considers the pointer alive.',
      exploitation:
        'Calling ctx_get_key_id again, or a subsequent call to ctx_destroy(ctx), leads to Use-After-Free and Double-Free with heap corruption.',
      fixNotes:
        'For reading or borrowing an opaque FFI pointer, use an ordinary reference &*ctx (or (*ctx).field), and use Box::from_raw exclusively in the destructor function ctx_destroy.',
      interviewChecklist: [
        'Understand the difference between borrowing (&*ctx) and transferring ownership (Box::from_raw)',
        'Describe the Use-After-Free -> Double-Free chain on a subsequent ctx_destroy',
        'Mention checking pointer alignment on FFI calls',
      ],
    },
  },
  'rust-unsafe-ffi-null-deref-bool-14': {
    title: 'Rust (FFI): Dereferencing an unchecked opts pointer and the validity of bool from C',
    hints: [
      'What happens if C code calls open_connection(NULL)?',
      'Also note the bool type in a #[repr(C)] structure at the FFI boundary.',
      'Dereferencing NULL is immediate UB, and a tls_enabled value outside {0, 1} also violates the bool invariant in Rust.',
    ],
    explanation: {
      rootCause:
        'The opts pointer is dereferenced (&*opts) without checking opts.is_null(). Additionally, the tls_enabled field has type bool: if an uninitialized or malformed C structure passes a byte other than 0 and 1, creating the reference &ConnOptions causes UB, and the multiplication timeout_ms * (retries + 1) can overflow.',
      exploitation:
        'Passing NULL causes a crash (or UB when the compiler optimizes away checks after the dereference), while garbage in the bool field breaks the compiler’s branching.',
      fixNotes:
        'Always check incoming FFI pointers for is_null() (and alignment where needed), use u8 instead of bool in #[repr(C)] structures for untrusted C code, and saturating_mul for calculations.',
      interviewChecklist: [
        'Note the absence of an opts.is_null() check before &*opts',
        'Mention the Rust bool invariant (only 0 and 1 are valid) at the FFI boundary',
        'Notice the potential u32 overflow when multiplying timeout_ms',
      ],
    },
  },
  'rust-unsafe-ffi-off-by-one-unchecked-15': {
    title: 'Rust (unsafe): An off-by-one error before get_unchecked_mut',
    hints: [
      'Check the condition in the if before calling get_unchecked_mut.',
      'What is the maximum valid index for a vector of length len?',
      'When index == self.entries.len() a write occurs 4 bytes past the buffer.',
    ],
    explanation: {
      rootCause:
        'The bounds check has an off-by-one error: it is written index <= self.entries.len() instead of index < self.entries.len().',
      exploitation:
        'When index == self.entries.len() is passed, get_unchecked_mut skips the bounds check and writes next_hop past the allocated Vec memory (Heap Out-of-Bounds Write).',
      fixNotes:
        'Instead of a manual check + get_unchecked_mut, use the safe self.entries.get_mut(index) — the compiler will eliminate the redundant checks itself, excluding the off-by-one risk.',
      interviewChecklist: [
        'Find the off-by-one (<= instead of <) before get_unchecked_mut',
        'Explain the consequences of writing past the Vec boundary on the heap',
        'Replace with the safe .get_mut(index) without unsafe',
      ],
    },
  },
  'rust-unsafe-ffi-transmute-enum-16': {
    title: 'Rust (FFI): Invalid enum discriminant via mem::transmute(u8)',
    hints: [
      'Which numeric values are valid for the AuthStatus enum?',
      'What happens if C code passes raw_code = 3 or 255?',
      'Creating an enum with an invalid discriminant via mem::transmute is immediate UB in Rust.',
    ],
    explanation: {
      rootCause:
        'AuthStatus has only three valid discriminant values (0, 1, 2). Converting an arbitrary u8 via mem::transmute creates an enum value with an invalid tag for any raw_code >= 3.',
      exploitation:
        'An invalid enum discriminant violates the type invariants in Rust (UB): the compiler is entitled to assume the value is always in the range 0..=2 and generate an incorrect jump table or branching, up to erroneously returning true (authorization bypass).',
      fixNotes:
        'Never transmute FFI primitives into an enum directly. Implement TryFrom<u8> with an explicit match and safe handling of unknown codes (fail-closed).',
      interviewChecklist: [
        'Explain why an invalid enum discriminant via transmute is UB',
        'Point out the risk of incorrect optimization of match/matches! and logic bypass',
        'Replace mem::transmute with TryFrom<u8> with a safe match',
      ],
    },
  },
  'rust-unsafe-ffi-cstring-from-raw-c-alloc-17': {
    title: 'Rust (FFI): CString::from_raw for a pointer allocated by the C function strdup',
    hints: [
      'Read the safety contract for CString::from_raw.',
      'For which pointers is calling CString::from_raw allowed?',
      'raw was allocated in C via strdup/malloc, and CString::from_raw will free it with the Rust allocator.',
    ],
    explanation: {
      rootCause:
        'According to the Rust documentation, only pointers previously obtained from CString::into_raw may be passed to CString::from_raw. The pointer from the C function c_strdup_username was allocated by the C allocator (malloc), not the Rust allocator.',
      exploitation:
        'When calling c_str.into_string() or dropping c_str, Rust will try to free the C string through its own GlobalAlloc, which leads to an allocator mismatch, heap corruption, and a crash.',
      fixNotes:
        'Borrow the string via CStr::from_ptr(raw), copy it into a Rust String (.to_str().ok().map(str::to_owned)), and free the original pointer on the C side (via libc::free or a dedicated FFI destructor).',
      interviewChecklist: [
        'Know the CString::from_raw contract (only a paired pointer from CString::into_raw)',
        'Understand the consequences of an allocator mismatch when freeing memory from C',
        'Show the safe pattern via CStr::from_ptr + copy + C free',
      ],
    },
  },
  'rust-unsafe-ffi-alloc-layout-overflow-18': {
    title: 'Rust (FFI): Overflow when computing a size and Layout::from_size_align_unchecked',
    hints: [
      'What happens in a release build when count = usize::MAX / 8 + 1?',
      'Which invariants do Layout::from_size_align_unchecked and std::alloc::alloc require?',
      'On overflow total_bytes can become 0 or a small number, and size > isize::MAX violates the Layout contract.',
    ],
    explanation: {
      rootCause:
        'The multiplication count * size_of::<u64>() is not protected against overflow, and Layout::from_size_align_unchecked disables the size <= isize::MAX check. In addition, when total_bytes overflows to 0, calling std::alloc::alloc with a zero size is UB.',
      exploitation:
        'An attacker who controls count (for example, count = (usize::MAX / 8) + 2) causes total_bytes to overflow to 8 bytes. A buffer for 1 element is allocated instead of a huge array, leading to a massive Heap Buffer Overflow on write.',
      fixNotes:
        "Use the safe constructor Layout::array::<u64>(count), which itself checks for multiplication overflow and the isize::MAX limit. Also keep in mind that alloc(layout) may return null on OOM (this is correct for FFI but should be reflected in the contract).",
      interviewChecklist: [
        'Find the integer overflow in count * size_of::<u64>() (under-allocation -> heap overflow)',
        'Point out the UB when total_bytes == 0 in std::alloc::alloc and when size > isize::MAX in Layout',
        'Suggest Layout::array::<u64>(count) instead of from_size_align_unchecked',
      ],
    },
  },
}
export default map
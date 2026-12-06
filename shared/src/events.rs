//! Versioned event ABI shared by the eBPF program and userspace.

use core::mem::{align_of, offset_of, size_of};

/// Linux `TASK_COMM_LEN`, including the trailing NUL when the name fits.
pub const TASK_COMM_LEN: usize = 16;

/// Number of bytes required to read the version and declared event size.
pub const EXECVE_EVENT_PREFIX_SIZE: usize = 4;

/// ABI version emitted by the current eBPF program.
pub const EXECVE_EVENT_ABI_VERSION: u16 = 2;
pub const EXECVE_EVENT_V1_ABI_VERSION: u16 = 1;

/// Fixed capture limits for ABI version 2.
pub const EXECVE_FILENAME_LEN: usize = 256;
pub const EXECVE_MAX_ARGS: usize = 16;
pub const EXECVE_ARG_LEN: usize = 96;

/// `syscall_ret` value used before `sys_exit_execve` provides the real result.
pub const EXECVE_RESULT_UNKNOWN: i64 = i64::MIN;

/// ABI version 2 flags.
pub const EXECVE_FLAG_FILENAME_TRUNCATED: u32 = 1 << 0;
pub const EXECVE_FLAG_ARGS_TRUNCATED: u32 = 1 << 1;
pub const EXECVE_FLAG_READ_ERROR: u32 = 1 << 2;
pub const EXECVE_EVENT_SUPPORTED_FLAGS: u32 =
    EXECVE_FLAG_FILENAME_TRUNCATED | EXECVE_FLAG_ARGS_TRUNCATED | EXECVE_FLAG_READ_ERROR;

/// Legacy ABI version 1 payload retained for rolling-upgrade decoding.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecveEventV1 {
    pub abi_version: u16,
    pub event_size: u16,
    pub flags: u32,
    pub timestamp_ns: u64,
    pub pid: u32,
    pub uid: u32,
    pub comm: [u8; TASK_COMM_LEN],
}

pub const EXECVE_EVENT_V1_SIZE: usize = size_of::<ExecveEventV1>();
pub const EXECVE_EVENT_V1_ALIGN: usize = align_of::<ExecveEventV1>();

/// Current ABI version 2 payload emitted after `sys_exit_execve`.
///
/// Strings are byte arrays because kernel data is not guaranteed to be UTF-8.
/// Lengths exclude the NUL terminator written by the BPF string helper. Fixed
/// limits let the BPF verifier prove every memory access is bounded.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecveEvent {
    pub abi_version: u16,
    pub event_size: u16,
    pub flags: u32,
    pub timestamp_ns: u64,
    pub pid: u32,
    pub uid: u32,
    /// Zero on success, or the negative errno from `sys_exit_execve`.
    pub syscall_ret: i64,
    /// Task name observed before the exec transition.
    pub comm: [u8; TASK_COMM_LEN],
    pub filename_len: u16,
    pub args_count: u8,
    pub reserved_u8: u8,
    pub args_total_len: u16,
    pub reserved_u16: u16,
    pub filename: [u8; EXECVE_FILENAME_LEN],
    pub argument_lengths: [u8; EXECVE_MAX_ARGS],
    pub arguments: [[u8; EXECVE_ARG_LEN]; EXECVE_MAX_ARGS],
}

pub const EXECVE_EVENT_SIZE: usize = size_of::<ExecveEvent>();
pub const EXECVE_EVENT_ALIGN: usize = align_of::<ExecveEvent>();

pub const EXECVE_EVENT_ABI_VERSION_OFFSET: usize = offset_of!(ExecveEvent, abi_version);
pub const EXECVE_EVENT_SIZE_OFFSET: usize = offset_of!(ExecveEvent, event_size);
pub const EXECVE_EVENT_FLAGS_OFFSET: usize = offset_of!(ExecveEvent, flags);
pub const EXECVE_EVENT_TIMESTAMP_NS_OFFSET: usize = offset_of!(ExecveEvent, timestamp_ns);
pub const EXECVE_EVENT_PID_OFFSET: usize = offset_of!(ExecveEvent, pid);
pub const EXECVE_EVENT_UID_OFFSET: usize = offset_of!(ExecveEvent, uid);
pub const EXECVE_EVENT_SYSCALL_RET_OFFSET: usize = offset_of!(ExecveEvent, syscall_ret);
pub const EXECVE_EVENT_COMM_OFFSET: usize = offset_of!(ExecveEvent, comm);
pub const EXECVE_EVENT_FILENAME_LEN_OFFSET: usize = offset_of!(ExecveEvent, filename_len);
pub const EXECVE_EVENT_ARGS_COUNT_OFFSET: usize = offset_of!(ExecveEvent, args_count);
pub const EXECVE_EVENT_ARGS_TOTAL_LEN_OFFSET: usize = offset_of!(ExecveEvent, args_total_len);
pub const EXECVE_EVENT_FILENAME_OFFSET: usize = offset_of!(ExecveEvent, filename);
pub const EXECVE_EVENT_ARGUMENT_LENGTHS_OFFSET: usize = offset_of!(ExecveEvent, argument_lengths);
pub const EXECVE_EVENT_ARGUMENTS_OFFSET: usize = offset_of!(ExecveEvent, arguments);

// Layout drift must fail both userspace and eBPF builds.
const _: () = assert!(EXECVE_EVENT_V1_SIZE == 40);
const _: () = assert!(EXECVE_EVENT_V1_ALIGN == 8);
const _: () = assert!(EXECVE_EVENT_SIZE == 1864);
const _: () = assert!(EXECVE_EVENT_ALIGN == 8);
const _: () = assert!(EXECVE_EVENT_SIZE <= u16::MAX as usize);
const _: () = assert!(EXECVE_EVENT_ABI_VERSION_OFFSET == 0);
const _: () = assert!(EXECVE_EVENT_SIZE_OFFSET == 2);
const _: () = assert!(EXECVE_EVENT_FLAGS_OFFSET == 4);
const _: () = assert!(EXECVE_EVENT_TIMESTAMP_NS_OFFSET == 8);
const _: () = assert!(EXECVE_EVENT_PID_OFFSET == 16);
const _: () = assert!(EXECVE_EVENT_UID_OFFSET == 20);
const _: () = assert!(EXECVE_EVENT_SYSCALL_RET_OFFSET == 24);
const _: () = assert!(EXECVE_EVENT_COMM_OFFSET == 32);
const _: () = assert!(EXECVE_EVENT_FILENAME_LEN_OFFSET == 48);
const _: () = assert!(EXECVE_EVENT_ARGS_COUNT_OFFSET == 50);
const _: () = assert!(EXECVE_EVENT_ARGS_TOTAL_LEN_OFFSET == 52);
const _: () = assert!(EXECVE_EVENT_FILENAME_OFFSET == 56);
const _: () = assert!(EXECVE_EVENT_ARGUMENT_LENGTHS_OFFSET == 312);
const _: () = assert!(EXECVE_EVENT_ARGUMENTS_OFFSET == 328);

impl ExecveEventV1 {
    pub const fn new(timestamp_ns: u64, pid: u32, uid: u32, comm: [u8; TASK_COMM_LEN]) -> Self {
        Self {
            abi_version: EXECVE_EVENT_V1_ABI_VERSION,
            event_size: EXECVE_EVENT_V1_SIZE as u16,
            flags: 0,
            timestamp_ns,
            pid,
            uid,
            comm,
        }
    }
}

impl Default for ExecveEventV1 {
    fn default() -> Self {
        Self::new(0, 0, 0, [0; TASK_COMM_LEN])
    }
}

impl ExecveEvent {
    pub const fn new(timestamp_ns: u64, pid: u32, uid: u32, comm: [u8; TASK_COMM_LEN]) -> Self {
        Self {
            abi_version: EXECVE_EVENT_ABI_VERSION,
            event_size: EXECVE_EVENT_SIZE as u16,
            flags: 0,
            timestamp_ns,
            pid,
            uid,
            syscall_ret: EXECVE_RESULT_UNKNOWN,
            comm,
            filename_len: 0,
            args_count: 0,
            reserved_u8: 0,
            args_total_len: 0,
            reserved_u16: 0,
            filename: [0; EXECVE_FILENAME_LEN],
            argument_lengths: [0; EXECVE_MAX_ARGS],
            arguments: [[0; EXECVE_ARG_LEN]; EXECVE_MAX_ARGS],
        }
    }

    #[cfg(feature = "std")]
    pub fn filename_bytes(&self) -> &[u8] {
        &self.filename[..usize::from(self.filename_len).min(EXECVE_FILENAME_LEN)]
    }

    #[cfg(feature = "std")]
    pub fn argument_bytes(&self, index: usize) -> Option<&[u8]> {
        if index >= usize::from(self.args_count) || index >= EXECVE_MAX_ARGS {
            return None;
        }
        let length = usize::from(self.argument_lengths[index]).min(EXECVE_ARG_LEN);
        Some(&self.arguments[index][..length])
    }
}

impl Default for ExecveEvent {
    fn default() -> Self {
        Self::new(0, 0, 0, [0; TASK_COMM_LEN])
    }
}

/// A validated event returned by the version-aware userspace parser.
#[cfg(feature = "std")]
// Keep the event inline to avoid one heap allocation per RingBuf record.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParsedExecveEvent {
    V1(ExecveEventV1),
    V2(ExecveEvent),
}

#[cfg(feature = "std")]
impl ParsedExecveEvent {
    pub const fn abi_version(&self) -> u16 {
        match self {
            Self::V1(event) => event.abi_version,
            Self::V2(event) => event.abi_version,
        }
    }

    pub const fn event_size(&self) -> u16 {
        match self {
            Self::V1(event) => event.event_size,
            Self::V2(event) => event.event_size,
        }
    }
}

/// Error returned when a RingBuf payload cannot be interpreted safely.
#[cfg(feature = "std")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventParseError {
    TruncatedPrefix {
        expected: usize,
        actual: usize,
    },
    UnsupportedVersion {
        actual: u16,
    },
    InvalidDeclaredSize {
        expected: usize,
        actual: usize,
    },
    UnsupportedFlags {
        supported: u32,
        actual: u32,
    },
    TruncatedPayload {
        expected: usize,
        actual: usize,
    },
    TrailingBytes {
        expected: usize,
        actual: usize,
    },
    InvalidFilenameLength {
        maximum: usize,
        actual: usize,
    },
    InvalidArgumentCount {
        maximum: usize,
        actual: usize,
    },
    InvalidArgumentLength {
        index: usize,
        maximum: usize,
        actual: usize,
    },
    InvalidArgumentsTotal {
        expected: usize,
        actual: usize,
    },
    NonZeroReservedFields,
    UnknownSyscallResult,
}

#[cfg(feature = "std")]
impl core::fmt::Display for EventParseError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TruncatedPrefix { expected, actual } => write!(
                formatter,
                "event prefix is truncated: expected at least {expected} bytes, got {actual}"
            ),
            Self::UnsupportedVersion { actual } => {
                write!(formatter, "unsupported event ABI version {actual}")
            }
            Self::InvalidDeclaredSize { expected, actual } => write!(
                formatter,
                "invalid declared event size {actual}; expected {expected} bytes"
            ),
            Self::UnsupportedFlags { supported, actual } => write!(
                formatter,
                "unsupported event flags {actual:#x}; this build supports {supported:#x}"
            ),
            Self::TruncatedPayload { expected, actual } => write!(
                formatter,
                "event payload is truncated: expected {expected} bytes, got {actual}"
            ),
            Self::TrailingBytes { expected, actual } => write!(
                formatter,
                "event payload has trailing bytes: expected {expected} bytes, got {actual}"
            ),
            Self::InvalidFilenameLength { maximum, actual } => write!(
                formatter,
                "filename length {actual} exceeds the maximum {maximum}"
            ),
            Self::InvalidArgumentCount { maximum, actual } => write!(
                formatter,
                "argument count {actual} exceeds the maximum {maximum}"
            ),
            Self::InvalidArgumentLength {
                index,
                maximum,
                actual,
            } => write!(
                formatter,
                "argument {index} length {actual} exceeds the maximum {maximum}"
            ),
            Self::InvalidArgumentsTotal { expected, actual } => write!(
                formatter,
                "argument byte total is {actual}; expected {expected}"
            ),
            Self::NonZeroReservedFields => write!(formatter, "reserved event fields are non-zero"),
            Self::UnknownSyscallResult => {
                write!(formatter, "event still contains an unknown syscall result")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for EventParseError {}

/// Parses one complete RingBuf item using its declared ABI version.
#[cfg(feature = "std")]
pub fn parse_execve_event(data: &[u8]) -> Result<ParsedExecveEvent, EventParseError> {
    if data.len() < EXECVE_EVENT_PREFIX_SIZE {
        return Err(EventParseError::TruncatedPrefix {
            expected: EXECVE_EVENT_PREFIX_SIZE,
            actual: data.len(),
        });
    }

    let abi_version = u16::from_ne_bytes([data[0], data[1]]);
    let declared_size = u16::from_ne_bytes([data[2], data[3]]) as usize;
    let expected_size = match abi_version {
        EXECVE_EVENT_V1_ABI_VERSION => EXECVE_EVENT_V1_SIZE,
        EXECVE_EVENT_ABI_VERSION => EXECVE_EVENT_SIZE,
        actual => return Err(EventParseError::UnsupportedVersion { actual }),
    };

    if declared_size != expected_size {
        return Err(EventParseError::InvalidDeclaredSize {
            expected: expected_size,
            actual: declared_size,
        });
    }
    if data.len() < declared_size {
        return Err(EventParseError::TruncatedPayload {
            expected: declared_size,
            actual: data.len(),
        });
    }
    if data.len() > declared_size {
        return Err(EventParseError::TrailingBytes {
            expected: declared_size,
            actual: data.len(),
        });
    }

    match abi_version {
        EXECVE_EVENT_V1_ABI_VERSION => {
            // SAFETY: size is exact, unaligned reads are supported, and every
            // bit pattern is valid for this integer/byte-only type.
            let event = unsafe { core::ptr::read_unaligned(data.as_ptr().cast::<ExecveEventV1>()) };
            if event.flags != 0 {
                return Err(EventParseError::UnsupportedFlags {
                    supported: 0,
                    actual: event.flags,
                });
            }
            Ok(ParsedExecveEvent::V1(event))
        }
        EXECVE_EVENT_ABI_VERSION => {
            // SAFETY: same reasoning as the v1 branch above.
            let event = unsafe { core::ptr::read_unaligned(data.as_ptr().cast::<ExecveEvent>()) };
            validate_v2(&event)?;
            Ok(ParsedExecveEvent::V2(event))
        }
        _ => unreachable!(),
    }
}

#[cfg(feature = "std")]
fn validate_v2(event: &ExecveEvent) -> Result<(), EventParseError> {
    if event.flags & !EXECVE_EVENT_SUPPORTED_FLAGS != 0 {
        return Err(EventParseError::UnsupportedFlags {
            supported: EXECVE_EVENT_SUPPORTED_FLAGS,
            actual: event.flags,
        });
    }
    if event.reserved_u8 != 0 || event.reserved_u16 != 0 {
        return Err(EventParseError::NonZeroReservedFields);
    }
    if event.syscall_ret == EXECVE_RESULT_UNKNOWN {
        return Err(EventParseError::UnknownSyscallResult);
    }

    let filename_len = usize::from(event.filename_len);
    if filename_len >= EXECVE_FILENAME_LEN {
        return Err(EventParseError::InvalidFilenameLength {
            maximum: EXECVE_FILENAME_LEN - 1,
            actual: filename_len,
        });
    }

    let args_count = usize::from(event.args_count);
    if args_count > EXECVE_MAX_ARGS {
        return Err(EventParseError::InvalidArgumentCount {
            maximum: EXECVE_MAX_ARGS,
            actual: args_count,
        });
    }

    let mut total = 0usize;
    for index in 0..args_count {
        let length = usize::from(event.argument_lengths[index]);
        if length >= EXECVE_ARG_LEN {
            return Err(EventParseError::InvalidArgumentLength {
                index,
                maximum: EXECVE_ARG_LEN - 1,
                actual: length,
            });
        }
        total += length;
    }
    let declared_total = usize::from(event.args_total_len);
    if total != declared_total {
        return Err(EventParseError::InvalidArgumentsTotal {
            expected: total,
            actual: declared_total,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event_bytes<T>(event: &T) -> &[u8] {
        // SAFETY: the slice covers the initialized bytes of a live value.
        unsafe {
            core::slice::from_raw_parts(core::ptr::from_ref(event).cast::<u8>(), size_of::<T>())
        }
    }

    fn populated_v2_event() -> ExecveEvent {
        let mut event = ExecveEvent::new(42, 1001, 1000, *b"fish\0\0\0\0\0\0\0\0\0\0\0\0");
        event.syscall_ret = 0;
        event.filename[..14].copy_from_slice(b"/usr/bin/cargo");
        event.filename_len = 14;
        event.arguments[0][..5].copy_from_slice(b"cargo");
        event.arguments[1][..5].copy_from_slice(b"build");
        event.argument_lengths[0] = 5;
        event.argument_lengths[1] = 5;
        event.args_count = 2;
        event.args_total_len = 10;
        event
    }

    #[test]
    fn version_1_layout_remains_stable() {
        assert_eq!(EXECVE_EVENT_V1_SIZE, 40);
        assert_eq!(EXECVE_EVENT_V1_ALIGN, 8);
    }

    #[test]
    fn version_2_layout_is_stable() {
        assert_eq!(EXECVE_EVENT_SIZE, 1864);
        assert_eq!(EXECVE_EVENT_ALIGN, 8);
        assert_eq!(EXECVE_EVENT_ABI_VERSION_OFFSET, 0);
        assert_eq!(EXECVE_EVENT_SIZE_OFFSET, 2);
        assert_eq!(EXECVE_EVENT_FLAGS_OFFSET, 4);
        assert_eq!(EXECVE_EVENT_TIMESTAMP_NS_OFFSET, 8);
        assert_eq!(EXECVE_EVENT_PID_OFFSET, 16);
        assert_eq!(EXECVE_EVENT_UID_OFFSET, 20);
        assert_eq!(EXECVE_EVENT_SYSCALL_RET_OFFSET, 24);
        assert_eq!(EXECVE_EVENT_COMM_OFFSET, 32);
        assert_eq!(EXECVE_EVENT_FILENAME_LEN_OFFSET, 48);
        assert_eq!(EXECVE_EVENT_ARGS_COUNT_OFFSET, 50);
        assert_eq!(EXECVE_EVENT_ARGS_TOTAL_LEN_OFFSET, 52);
        assert_eq!(EXECVE_EVENT_FILENAME_OFFSET, 56);
        assert_eq!(EXECVE_EVENT_ARGUMENT_LENGTHS_OFFSET, 312);
        assert_eq!(EXECVE_EVENT_ARGUMENTS_OFFSET, 328);
    }

    #[test]
    fn parses_v1_for_rolling_upgrade_compatibility() {
        let event = ExecveEventV1::new(42, 1001, 1000, *b"cargo\0\0\0\0\0\0\0\0\0\0\0");
        assert_eq!(
            parse_execve_event(event_bytes(&event)),
            Ok(ParsedExecveEvent::V1(event))
        );
    }

    #[test]
    fn parses_v2_from_unaligned_bytes() {
        let event = populated_v2_event();
        let mut storage = std::vec![0];
        storage.extend_from_slice(event_bytes(&event));
        assert_eq!(
            parse_execve_event(&storage[1..]),
            Ok(ParsedExecveEvent::V2(event))
        );
    }

    #[test]
    fn exposes_filename_and_arguments() {
        let event = populated_v2_event();
        assert_eq!(event.filename_bytes(), b"/usr/bin/cargo");
        assert_eq!(event.argument_bytes(0), Some(b"cargo".as_slice()));
        assert_eq!(event.argument_bytes(1), Some(b"build".as_slice()));
        assert_eq!(event.argument_bytes(2), None);
    }

    #[test]
    fn rejects_a_truncated_prefix() {
        assert_eq!(
            parse_execve_event(&[0; EXECVE_EVENT_PREFIX_SIZE - 1]),
            Err(EventParseError::TruncatedPrefix {
                expected: EXECVE_EVENT_PREFIX_SIZE,
                actual: EXECVE_EVENT_PREFIX_SIZE - 1,
            })
        );
    }

    #[test]
    fn rejects_an_unsupported_version() {
        let event = populated_v2_event();
        let mut bytes = event_bytes(&event).to_vec();
        bytes[..2].copy_from_slice(&(EXECVE_EVENT_ABI_VERSION + 1).to_ne_bytes());
        assert!(matches!(
            parse_execve_event(&bytes),
            Err(EventParseError::UnsupportedVersion { .. })
        ));
    }

    #[test]
    fn rejects_an_invalid_declared_size() {
        let event = populated_v2_event();
        let mut bytes = event_bytes(&event).to_vec();
        bytes[2..4].copy_from_slice(&((EXECVE_EVENT_SIZE - 1) as u16).to_ne_bytes());
        assert!(matches!(
            parse_execve_event(&bytes),
            Err(EventParseError::InvalidDeclaredSize { .. })
        ));
    }

    #[test]
    fn rejects_unsupported_flags() {
        let mut event = populated_v2_event();
        event.flags = 1 << 31;
        assert!(matches!(
            parse_execve_event(event_bytes(&event)),
            Err(EventParseError::UnsupportedFlags { .. })
        ));
    }

    #[test]
    fn rejects_invalid_capture_lengths() {
        let mut event = populated_v2_event();
        event.filename_len = EXECVE_FILENAME_LEN as u16;
        assert!(matches!(
            parse_execve_event(event_bytes(&event)),
            Err(EventParseError::InvalidFilenameLength { .. })
        ));

        let mut event = populated_v2_event();
        event.args_count = (EXECVE_MAX_ARGS + 1) as u8;
        assert!(matches!(
            parse_execve_event(event_bytes(&event)),
            Err(EventParseError::InvalidArgumentCount { .. })
        ));

        let mut event = populated_v2_event();
        event.argument_lengths[0] = EXECVE_ARG_LEN as u8;
        assert!(matches!(
            parse_execve_event(event_bytes(&event)),
            Err(EventParseError::InvalidArgumentLength { .. })
        ));
    }

    #[test]
    fn rejects_an_inconsistent_argument_total() {
        let mut event = populated_v2_event();
        event.args_total_len += 1;
        assert!(matches!(
            parse_execve_event(event_bytes(&event)),
            Err(EventParseError::InvalidArgumentsTotal { .. })
        ));
    }

    #[test]
    fn rejects_an_event_emitted_before_syscall_exit() {
        let mut event = populated_v2_event();
        event.syscall_ret = EXECVE_RESULT_UNKNOWN;
        assert_eq!(
            parse_execve_event(event_bytes(&event)),
            Err(EventParseError::UnknownSyscallResult)
        );
    }

    #[test]
    fn rejects_a_truncated_payload() {
        let event = populated_v2_event();
        let bytes = event_bytes(&event);
        assert!(matches!(
            parse_execve_event(&bytes[..bytes.len() - 1]),
            Err(EventParseError::TruncatedPayload { .. })
        ));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let event = populated_v2_event();
        let mut bytes = event_bytes(&event).to_vec();
        bytes.push(0);
        assert!(matches!(
            parse_execve_event(&bytes),
            Err(EventParseError::TrailingBytes { .. })
        ));
    }
}

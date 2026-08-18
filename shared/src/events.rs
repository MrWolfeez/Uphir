//! Versioned event ABI shared by the eBPF program and userspace.

use core::mem::{align_of, offset_of, size_of};

/// ABI version emitted by the current eBPF program.
pub const EXECVE_EVENT_ABI_VERSION: u16 = 1;

/// Linux `TASK_COMM_LEN`, including the trailing NUL when the name fits.
pub const TASK_COMM_LEN: usize = 16;

/// Number of bytes required to read the version and declared event size.
pub const EXECVE_EVENT_PREFIX_SIZE: usize = 4;

/// Flag bits understood by ABI version 1.
pub const EXECVE_EVENT_SUPPORTED_FLAGS: u32 = 0;

/// Stable RingBuf payload for an `execve` entry event.
///
/// The structure deliberately contains only fixed-width integers and byte
/// arrays. `repr(C, align(8))` plus the compile-time assertions below make its
/// layout identical for the eBPF and userspace targets.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecveEvent {
    /// Version used to interpret this payload.
    pub abi_version: u16,
    /// Total payload size, in bytes, including this header.
    pub event_size: u16,
    /// Reserved for ABI-compatible event metadata. Must be zero in version 1.
    pub flags: u32,
    /// Monotonic nanoseconds returned by `bpf_ktime_get_ns`.
    pub timestamp_ns: u64,
    /// Thread-group ID (userspace process ID) at `sys_enter_execve`.
    pub pid: u32,
    /// Real user ID at `sys_enter_execve`.
    pub uid: u32,
    /// Current kernel task name, NUL-padded and limited to `TASK_COMM_LEN`.
    pub comm: [u8; TASK_COMM_LEN],
}

/// Size of a version 1 RingBuf payload.
pub const EXECVE_EVENT_SIZE: usize = size_of::<ExecveEvent>();

/// Required alignment of a version 1 RingBuf payload.
pub const EXECVE_EVENT_ALIGN: usize = align_of::<ExecveEvent>();

pub const EXECVE_EVENT_ABI_VERSION_OFFSET: usize = offset_of!(ExecveEvent, abi_version);
pub const EXECVE_EVENT_SIZE_OFFSET: usize = offset_of!(ExecveEvent, event_size);
pub const EXECVE_EVENT_FLAGS_OFFSET: usize = offset_of!(ExecveEvent, flags);
pub const EXECVE_EVENT_TIMESTAMP_NS_OFFSET: usize = offset_of!(ExecveEvent, timestamp_ns);
pub const EXECVE_EVENT_PID_OFFSET: usize = offset_of!(ExecveEvent, pid);
pub const EXECVE_EVENT_UID_OFFSET: usize = offset_of!(ExecveEvent, uid);
pub const EXECVE_EVENT_COMM_OFFSET: usize = offset_of!(ExecveEvent, comm);

// Any layout drift must fail both the userspace and eBPF builds.
const _: () = assert!(EXECVE_EVENT_SIZE == 40);
const _: () = assert!(EXECVE_EVENT_ALIGN == 8);
const _: () = assert!(EXECVE_EVENT_SIZE <= u16::MAX as usize);
const _: () = assert!(EXECVE_EVENT_ABI_VERSION_OFFSET == 0);
const _: () = assert!(EXECVE_EVENT_SIZE_OFFSET == 2);
const _: () = assert!(EXECVE_EVENT_FLAGS_OFFSET == 4);
const _: () = assert!(EXECVE_EVENT_TIMESTAMP_NS_OFFSET == 8);
const _: () = assert!(EXECVE_EVENT_PID_OFFSET == 16);
const _: () = assert!(EXECVE_EVENT_UID_OFFSET == 20);
const _: () = assert!(EXECVE_EVENT_COMM_OFFSET == 24);

impl ExecveEvent {
    /// Constructs a valid version 1 event.
    pub const fn new(timestamp_ns: u64, pid: u32, uid: u32, comm: [u8; TASK_COMM_LEN]) -> Self {
        Self {
            abi_version: EXECVE_EVENT_ABI_VERSION,
            event_size: EXECVE_EVENT_SIZE as u16,
            flags: 0,
            timestamp_ns,
            pid,
            uid,
            comm,
        }
    }
}

impl Default for ExecveEvent {
    fn default() -> Self {
        Self::new(0, 0, 0, [0; TASK_COMM_LEN])
    }
}

/// Error returned when a RingBuf payload cannot be interpreted safely.
#[cfg(feature = "std")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventParseError {
    TruncatedPrefix { expected: usize, actual: usize },
    UnsupportedVersion { supported: u16, actual: u16 },
    InvalidDeclaredSize { expected: usize, actual: usize },
    UnsupportedFlags { supported: u32, actual: u32 },
    TruncatedPayload { expected: usize, actual: usize },
    TrailingBytes { expected: usize, actual: usize },
}

#[cfg(feature = "std")]
impl core::fmt::Display for EventParseError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TruncatedPrefix { expected, actual } => write!(
                formatter,
                "event prefix is truncated: expected at least {expected} bytes, got {actual}"
            ),
            Self::UnsupportedVersion { supported, actual } => write!(
                formatter,
                "unsupported event ABI version {actual}; this build supports version {supported}"
            ),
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
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for EventParseError {}

/// Parses one complete RingBuf item using the version 1 ABI.
///
/// The parser is strict: unknown versions, inconsistent declared sizes,
/// truncation, and trailing bytes are rejected before the payload is copied.
#[cfg(feature = "std")]
pub fn parse_execve_event(data: &[u8]) -> Result<ExecveEvent, EventParseError> {
    if data.len() < EXECVE_EVENT_PREFIX_SIZE {
        return Err(EventParseError::TruncatedPrefix {
            expected: EXECVE_EVENT_PREFIX_SIZE,
            actual: data.len(),
        });
    }

    let abi_version = u16::from_ne_bytes([data[0], data[1]]);
    if abi_version != EXECVE_EVENT_ABI_VERSION {
        return Err(EventParseError::UnsupportedVersion {
            supported: EXECVE_EVENT_ABI_VERSION,
            actual: abi_version,
        });
    }

    let declared_size = u16::from_ne_bytes([data[2], data[3]]) as usize;
    if declared_size != EXECVE_EVENT_SIZE {
        return Err(EventParseError::InvalidDeclaredSize {
            expected: EXECVE_EVENT_SIZE,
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

    // SAFETY: length is exactly `size_of::<ExecveEvent>()`; unaligned reads are
    // supported; and every bit pattern is valid for this integer/byte-only type.
    let event = unsafe { core::ptr::read_unaligned(data.as_ptr().cast::<ExecveEvent>()) };

    if event.flags & !EXECVE_EVENT_SUPPORTED_FLAGS != 0 {
        return Err(EventParseError::UnsupportedFlags {
            supported: EXECVE_EVENT_SUPPORTED_FLAGS,
            actual: event.flags,
        });
    }

    Ok(event)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event_bytes(event: &ExecveEvent) -> &[u8] {
        // SAFETY: the slice covers the initialized bytes of a live value.
        unsafe {
            core::slice::from_raw_parts(
                core::ptr::from_ref(event).cast::<u8>(),
                size_of::<ExecveEvent>(),
            )
        }
    }

    #[test]
    fn version_1_layout_is_stable() {
        assert_eq!(EXECVE_EVENT_SIZE, 40);
        assert_eq!(EXECVE_EVENT_ALIGN, 8);
        assert_eq!(EXECVE_EVENT_ABI_VERSION_OFFSET, 0);
        assert_eq!(EXECVE_EVENT_SIZE_OFFSET, 2);
        assert_eq!(EXECVE_EVENT_FLAGS_OFFSET, 4);
        assert_eq!(EXECVE_EVENT_TIMESTAMP_NS_OFFSET, 8);
        assert_eq!(EXECVE_EVENT_PID_OFFSET, 16);
        assert_eq!(EXECVE_EVENT_UID_OFFSET, 20);
        assert_eq!(EXECVE_EVENT_COMM_OFFSET, 24);
    }

    #[test]
    fn parses_a_valid_event_from_unaligned_bytes() {
        let event = ExecveEvent::new(42, 1001, 1000, *b"cargo\0\0\0\0\0\0\0\0\0\0\0");
        let mut storage = std::vec![0];
        storage.extend_from_slice(event_bytes(&event));

        assert_eq!(parse_execve_event(&storage[1..]), Ok(event));
    }

    #[test]
    fn rejects_a_truncated_prefix() {
        let error = parse_execve_event(&[0; EXECVE_EVENT_PREFIX_SIZE - 1]);
        assert_eq!(
            error,
            Err(EventParseError::TruncatedPrefix {
                expected: EXECVE_EVENT_PREFIX_SIZE,
                actual: EXECVE_EVENT_PREFIX_SIZE - 1,
            })
        );
    }

    #[test]
    fn rejects_an_unsupported_version() {
        let event = ExecveEvent::default();
        let mut bytes = event_bytes(&event).to_vec();
        bytes[..2].copy_from_slice(&(EXECVE_EVENT_ABI_VERSION + 1).to_ne_bytes());

        assert!(matches!(
            parse_execve_event(&bytes),
            Err(EventParseError::UnsupportedVersion { .. })
        ));
    }

    #[test]
    fn rejects_an_invalid_declared_size() {
        let event = ExecveEvent::default();
        let mut bytes = event_bytes(&event).to_vec();
        bytes[2..4].copy_from_slice(&((EXECVE_EVENT_SIZE - 1) as u16).to_ne_bytes());

        assert!(matches!(
            parse_execve_event(&bytes),
            Err(EventParseError::InvalidDeclaredSize { .. })
        ));
    }

    #[test]
    fn rejects_unsupported_flags() {
        let event = ExecveEvent::default();
        let mut bytes = event_bytes(&event).to_vec();
        bytes[4..8].copy_from_slice(&1_u32.to_ne_bytes());

        assert!(matches!(
            parse_execve_event(&bytes),
            Err(EventParseError::UnsupportedFlags { .. })
        ));
    }

    #[test]
    fn rejects_a_truncated_payload() {
        let event = ExecveEvent::default();
        let bytes = event_bytes(&event);

        assert!(matches!(
            parse_execve_event(&bytes[..bytes.len() - 1]),
            Err(EventParseError::TruncatedPayload { .. })
        ));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let event = ExecveEvent::default();
        let mut bytes = event_bytes(&event).to_vec();
        bytes.push(0);

        assert!(matches!(
            parse_execve_event(&bytes),
            Err(EventParseError::TrailingBytes { .. })
        ));
    }
}

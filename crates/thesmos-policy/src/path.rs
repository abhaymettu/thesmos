#![forbid(unsafe_code)]

use crate::error::PolicyError;

/// Canonicalized raw-byte POSIX path proven free of NUL, control chars, `.`, `..`, and symlink escape markers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalPosixPath {
    bytes: Vec<u8>,
}

impl CanonicalPosixPath {
    /// Parses and validates a raw-byte POSIX path fail-closed.
    /// Rejects relative paths, NUL/control bytes, `.` / `..` segments, and symlink escape prefixes.
    pub fn parse_raw(raw: &[u8]) -> Result<Self, PolicyError> {
        if raw.is_empty() {
            return Err(PolicyError::InvalidPath);
        }
        if raw.starts_with(b"symlink://") || raw.starts_with(b"file://") {
            return Err(PolicyError::SymlinkEscapeRejected);
        }
        if raw[0] != b'/' {
            return Err(PolicyError::InvalidPath);
        }
        for &b in raw {
            if b == 0 || b < 0x20 || b == 0x7f {
                return Err(PolicyError::InvalidRawByte);
            }
        }

        let mut normalized = Vec::with_capacity(raw.len());
        normalized.push(b'/');

        let mut seg_start = 1usize;
        let mut idx = 1usize;
        let mut wrote_segment = false;

        while idx <= raw.len() {
            let at_end = idx == raw.len();
            if at_end || raw[idx] == b'/' {
                let seg = &raw[seg_start..idx];
                if !seg.is_empty() {
                    if seg == b"." || seg == b".." {
                        return Err(PolicyError::TraversalRejected);
                    }
                    if seg.windows(2).any(|w| w == b"->") {
                        return Err(PolicyError::SymlinkEscapeRejected);
                    }
                    if wrote_segment {
                        normalized.push(b'/');
                    }
                    normalized.extend_from_slice(seg);
                    wrote_segment = true;
                }
                seg_start = idx + 1;
            }
            idx += 1;
        }

        Ok(Self { bytes: normalized })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn matches_prefix(&self, prefix: &Self) -> bool {
        let p = prefix.as_bytes();
        let s = self.as_bytes();
        if p == b"/" {
            return true;
        }
        if s == p {
            return true;
        }
        s.starts_with(p) && s.get(p.len()) == Some(&b'/')
    }
}

/// Deterministic, linear-time raw-byte glob matcher supporting `*` wildcards (zero regex crate, zero ReDoS).
pub fn glob_match_bytes(pattern: &[u8], text: &[u8]) -> bool {
    let mut p_idx = 0usize;
    let mut t_idx = 0usize;
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while t_idx < text.len() {
        if p_idx < pattern.len() && pattern[p_idx] == text[t_idx] {
            p_idx += 1;
            t_idx += 1;
        } else if p_idx < pattern.len() && pattern[p_idx] == b'*' {
            star_idx = Some(p_idx);
            match_idx = t_idx;
            p_idx += 1;
        } else if let Some(star) = star_idx {
            p_idx = star + 1;
            match_idx += 1;
            t_idx = match_idx;
        } else {
            return false;
        }
    }

    while p_idx < pattern.len() && pattern[p_idx] == b'*' {
        p_idx += 1;
    }

    p_idx == pattern.len()
}

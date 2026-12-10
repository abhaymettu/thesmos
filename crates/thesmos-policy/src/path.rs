#![forbid(unsafe_code)]

use crate::error::PolicyError;

pub const MAX_PATH_BYTES: usize = 4096;

/// Canonicalized raw-byte POSIX path proven free of NUL, control chars, `.`, `..`, and symlink escape markers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalPosixPath {
    bytes: Vec<u8>,
}

impl CanonicalPosixPath {
    /// Parses and validates a raw-byte POSIX path fail-closed.
    /// Rejects relative paths, oversized paths (> 4096 B), NUL/control bytes, `.` / `..` segments, and symlink escape prefixes.
    pub fn parse_raw(raw: &[u8]) -> Result<Self, PolicyError> {
        if raw.is_empty() {
            return Err(PolicyError::InvalidPath);
        }
        if raw.len() > MAX_PATH_BYTES {
            return Err(PolicyError::PathTooLong {
                len: raw.len(),
                max: MAX_PATH_BYTES,
            });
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

/// Deterministic worst-case `O(N + M)` raw-byte glob matcher supporting `*` wildcards.
/// Splits pattern on `*`, enforces anchored prefix/suffix, and matches middle literal segments
/// greedily left-to-right via KMP (zero quadratic backtracking, zero regex crate).
pub fn glob_match_bytes(pattern: &[u8], text: &[u8]) -> bool {
    let Some(first_star) = pattern.iter().position(|&b| b == b'*') else {
        return pattern == text;
    };

    let prefix = &pattern[..first_star];
    if !text.starts_with(prefix) {
        return false;
    }
    let mut cursor = prefix.len();

    let last_star = pattern
        .iter()
        .rposition(|&b| b == b'*')
        .unwrap_or(first_star);
    let suffix = &pattern[last_star + 1..];
    if text.len() < cursor + suffix.len() {
        return false;
    }
    let end = text.len() - suffix.len();
    if &text[end..] != suffix {
        return false;
    }

    if first_star == last_star {
        return true;
    }

    for seg in pattern[first_star + 1..last_star].split(|&b| b == b'*') {
        if seg.is_empty() {
            continue;
        }
        match kmp_find(&text[cursor..end], seg) {
            Some(pos) => cursor += pos + seg.len(),
            None => return false,
        }
    }

    true
}

fn kmp_find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    if needle.len() == 1 {
        let b = needle[0];
        return haystack.iter().position(|&x| x == b);
    }

    let mut lps = vec![0usize; needle.len()];
    let mut len = 0usize;
    let mut i = 1usize;
    while i < needle.len() {
        if needle[i] == needle[len] {
            len += 1;
            lps[i] = len;
            i += 1;
        } else if len > 0 {
            len = lps[len - 1];
        } else {
            lps[i] = 0;
            i += 1;
        }
    }

    let mut hi = 0usize;
    let mut ni = 0usize;
    while hi < haystack.len() {
        if haystack[hi] == needle[ni] {
            hi += 1;
            ni += 1;
            if ni == needle.len() {
                return Some(hi - ni);
            }
        } else if ni > 0 {
            ni = lps[ni - 1];
        } else {
            hi += 1;
        }
    }
    None
}

#![forbid(unsafe_code)]

use serde::Serialize;
use serde_json::Value;

use crate::error::ContractError;

/// Deterministic length-prefixed binary encoder for BLAKE3 domain-separated hashing.
#[derive(Debug, Clone)]
pub struct CanonicalEncoder {
    buf: Vec<u8>,
}

impl CanonicalEncoder {
    pub fn new(domain: &[u8]) -> Self {
        let mut enc = Self {
            buf: Vec::with_capacity(domain.len() + 64),
        };
        enc.write_bytes(domain);
        enc
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_u64(bytes.len() as u64);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn digest_hex(self) -> String {
        blake3::hash(&self.buf).to_hex().to_string()
    }
}

/// Recursively sorts all JSON object keys to guarantee deterministic canonical JSON serialization.
pub fn canonicalize_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = serde_json::Map::with_capacity(map.len());
            for k in keys {
                if let Some(v) = map.get(k) {
                    sorted.insert(k.clone(), canonicalize_json_value(v));
                }
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

/// Serializes any `Serialize` type into compact, sorted-key canonical JSON.
pub fn to_canonical_json<T: Serialize>(value: &T) -> Result<String, ContractError> {
    let raw = serde_json::to_value(value).map_err(|e| ContractError::InvalidJson(e.to_string()))?;
    let sorted = canonicalize_json_value(&raw);
    serde_json::to_string(&sorted).map_err(|e| ContractError::InvalidJson(e.to_string()))
}

/// Computes a domain-separated BLAKE3 hex digest over the canonical JSON encoding of `value`.
pub fn canonical_blake3_hex<T: Serialize>(domain: &[u8], value: &T) -> Result<String, ContractError> {
    let json = to_canonical_json(value)?;
    let mut enc = CanonicalEncoder::new(domain);
    enc.write_str(&json);
    Ok(enc.digest_hex())
}

/// Computes raw BLAKE3 hex digest of arbitrary bytes.
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Encodes arbitrary bytes to lowercase hex without external dependencies.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes lowercase/uppercase hex into bytes, rejecting odd lengths or non-hex digits.
pub fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, ContractError> {
    let raw = hex.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(ContractError::InvalidField(
            "hex string has odd length".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for &[hi_b, lo_b] in raw.as_chunks::<2>().0 {
        let hi = decode_nibble(hi_b)?;
        let lo = decode_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_nibble(b: u8) -> Result<u8, ContractError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ContractError::InvalidField(format!(
            "invalid hex byte: 0x{b:02x}"
        ))),
    }
}

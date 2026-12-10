#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thesmos_contracts::fs_guard::{StateRoot, validate_single_file_name};
use thesmos_contracts::{
    CanonicalEncoder, CapabilityGrantV1, ZERO_HASH_HEX, hex_to_bytes, to_canonical_json,
};

use crate::error::PolicyError;

const SCHEMA_GRANT_USAGE_LOG_V1: &str = "grant_usage_log.v1";

/// Verifies a `CapabilityGrantV1`'s Ed25519 signature against `trusted_issuers` (fail-closed).
/// Returns the matched trusted issuer's 64-char hex public key on success.
pub fn verify_grant_signature(
    grant: &CapabilityGrantV1,
    trusted_issuers: &BTreeSet<String>,
) -> Result<String, String> {
    if trusted_issuers.is_empty() {
        return Err("no trusted grant issuer keys configured".to_string());
    }
    let sig_hex = grant
        .signature_hex
        .as_deref()
        .ok_or_else(|| "missing Ed25519 grant signature".to_string())?;
    let sig_bytes = hex_to_bytes(sig_hex).map_err(|e| format!("malformed grant signature: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "grant signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = grant.signing_bytes();

    if let Some(ref pk_hex) = grant.issuer_pubkey_hex {
        if !trusted_issuers.contains(pk_hex) {
            return Err("grant issuer_pubkey_hex is not in trusted_grant_issuers".to_string());
        }
        verify_with_hex_pk(pk_hex, &payload, &sig)?;
        return Ok(pk_hex.clone());
    }

    if is_hex_pubkey(&grant.issuer) {
        if !trusted_issuers.contains(&grant.issuer) {
            return Err("grant issuer pubkey is not in trusted_grant_issuers".to_string());
        }
        verify_with_hex_pk(&grant.issuer, &payload, &sig)?;
        return Ok(grant.issuer.clone());
    }

    for pk_hex in trusted_issuers {
        if verify_with_hex_pk(pk_hex, &payload, &sig).is_ok() {
            return Ok(pk_hex.clone());
        }
    }

    Err("grant signature did not verify against any trusted issuer key".to_string())
}

fn is_hex_pubkey(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verify_with_hex_pk(pk_hex: &str, payload: &[u8], sig: &Signature) -> Result<(), String> {
    let pk_bytes = hex_to_bytes(pk_hex).map_err(|e| format!("invalid issuer pubkey hex: {e}"))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "issuer pubkey must be 32 bytes".to_string())?;
    let verifying = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|_| "invalid Ed25519 issuer public key".to_string())?;
    verifying
        .verify(payload, sig)
        .map_err(|_| "invalid Ed25519 grant signature".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GrantUsageEntry {
    schema_version: String,
    seq: u64,
    grant_id: String,
    used_after: u32,
    max_uses: u32,
    timestamp_unix: u64,
    prev_hash_blake3: String,
    entry_hash_blake3: String,
}

impl GrantUsageEntry {
    fn compute_hash_hex(&self) -> String {
        let mut enc = CanonicalEncoder::new(b"thesmos.grant_usage_log.v1");
        enc.write_str(&self.schema_version);
        enc.write_u64(self.seq);
        enc.write_str(&self.grant_id);
        enc.write_u32(self.used_after);
        enc.write_u32(self.max_uses);
        enc.write_u64(self.timestamp_unix);
        enc.write_str(&self.prev_hash_blake3);
        enc.digest_hex()
    }
}

/// Tracks `CapabilityGrantV1` usage counts to enforce `max_uses` (including single-use grants).
/// Supports both pure in-memory mode and durable BLAKE3-chained fsynced append-only files
/// pinned to a `StateRoot` directory FD (immune to parent-directory `renameat2` substitution).
#[derive(Debug)]
pub struct GrantUsageStore {
    backing: Option<(StateRoot, String)>,
    usage_counts: BTreeMap<String, u32>,
    last_seq: u64,
    last_hash: String,
}

impl GrantUsageStore {
    pub fn in_memory() -> Self {
        Self {
            backing: None,
            usage_counts: BTreeMap::new(),
            last_seq: 0,
            last_hash: ZERO_HASH_HEX.to_string(),
        }
    }

    /// Opens or creates a grant usage log strictly beneath a pinned `StateRoot` directory FD.
    pub fn open_in_root(root: StateRoot, file_name: impl Into<String>) -> Result<Self, PolicyError> {
        let file_name = file_name.into();
        validate_single_file_name(&file_name).map_err(|e| PolicyError::Io(e.to_string()))?;
        let _lock = root
            .lock_exclusive()
            .map_err(|e| PolicyError::Io(e.to_string()))?;
        let mut store = Self {
            backing: Some((root, file_name)),
            usage_counts: BTreeMap::new(),
            last_seq: 0,
            last_hash: ZERO_HASH_HEX.to_string(),
        };
        if let Some((ref r, ref name)) = store.backing
            && r.inspect_regular_file(name)
                .map_err(|e| PolicyError::Io(e.to_string()))?
                .is_some()
        {
            let mut replayed = Self::in_memory();
            replayed.replay_in_root(r, name)?;
            store.usage_counts = replayed.usage_counts;
            store.last_seq = replayed.last_seq;
            store.last_hash = replayed.last_hash;
        }
        Ok(store)
    }

    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let (root, file_name) = StateRoot::open_for_state_path(path, true)
            .map_err(|e| PolicyError::Io(e.to_string()))?;
        Self::open_in_root(root, file_name)
    }

    pub fn used_count(&self, grant_id: &str) -> u32 {
        self.usage_counts.get(grant_id).copied().unwrap_or(0)
    }

    pub fn remaining_uses(&self, grant: &CapabilityGrantV1) -> u32 {
        grant.max_uses.saturating_sub(self.used_count(&grant.grant_id))
    }

    /// Atomically checks `used < grant.max_uses`, persists the increment (if file-backed),
    /// and returns remaining uses after this consumption.
    pub fn check_and_consume(
        &mut self,
        grant: &CapabilityGrantV1,
        now_unix: u64,
    ) -> Result<u32, PolicyError> {
        let lock = if let Some((ref root, ref file_name)) = self.backing {
            let lock = root
                .lock_exclusive()
                .map_err(|e| PolicyError::Io(e.to_string()))?;
            let mut fresh = Self::in_memory();
            if root
                .inspect_regular_file(file_name)
                .map_err(|e| PolicyError::Io(e.to_string()))?
                .is_some()
            {
                fresh.replay_in_root(root, file_name)?;
            }
            self.usage_counts = fresh.usage_counts;
            self.last_seq = fresh.last_seq;
            self.last_hash = fresh.last_hash;
            Some(lock)
        } else {
            None
        };

        let used = self.used_count(&grant.grant_id);
        if grant.max_uses == 0 || used >= grant.max_uses {
            return Err(PolicyError::GrantExhausted {
                grant_id: grant.grant_id.clone(),
                used,
                max_uses: grant.max_uses,
            });
        }
        let next_used = used + 1;
        let next_seq = self.last_seq + 1;

        let mut entry = GrantUsageEntry {
            schema_version: SCHEMA_GRANT_USAGE_LOG_V1.to_string(),
            seq: next_seq,
            grant_id: grant.grant_id.clone(),
            used_after: next_used,
            max_uses: grant.max_uses,
            timestamp_unix: now_unix,
            prev_hash_blake3: self.last_hash.clone(),
            entry_hash_blake3: String::new(),
        };
        entry.entry_hash_blake3 = entry.compute_hash_hex();

        if let Some((ref root, ref file_name)) = self.backing {
            let line = to_canonical_json(&entry)?;
            let (mut file, created_new, _) = root
                .open_regular_append(file_name)
                .map_err(|e| PolicyError::Io(e.to_string()))?;
            writeln!(file, "{line}").map_err(|e| PolicyError::Io(e.to_string()))?;
            file.sync_all().map_err(|e| PolicyError::Io(e.to_string()))?;
            if created_new && let Some(ref dir_lock) = lock {
                dir_lock
                    .sync_dir()
                    .map_err(|e| PolicyError::Io(e.to_string()))?;
            }
        }

        self.usage_counts.insert(grant.grant_id.clone(), next_used);
        self.last_seq = next_seq;
        self.last_hash = entry.entry_hash_blake3;
        Ok(grant.max_uses.saturating_sub(next_used))
    }

    fn replay_in_root(&mut self, root: &StateRoot, file_name: &str) -> Result<(), PolicyError> {
        let (file, _) = root
            .open_regular_read(file_name)
            .map_err(|e| PolicyError::Io(e.to_string()))?;
        let reader = BufReader::new(file);
        for line in reader.lines() {
            let line = line.map_err(|e| PolicyError::Io(e.to_string()))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: GrantUsageEntry =
                serde_json::from_str(trimmed).map_err(|e| PolicyError::GrantStoreCorrupted {
                    seq: self.last_seq + 1,
                    detail: format!("invalid json: {e}"),
                })?;
            if entry.schema_version != SCHEMA_GRANT_USAGE_LOG_V1 {
                return Err(PolicyError::GrantStoreCorrupted {
                    seq: entry.seq,
                    detail: format!("unexpected schema_version '{}'", entry.schema_version),
                });
            }
            if entry.seq != self.last_seq + 1 {
                return Err(PolicyError::GrantStoreCorrupted {
                    seq: entry.seq,
                    detail: format!("expected seq {}, got {}", self.last_seq + 1, entry.seq),
                });
            }
            if entry.prev_hash_blake3 != self.last_hash {
                return Err(PolicyError::GrantStoreCorrupted {
                    seq: entry.seq,
                    detail: "prev_hash_blake3 chain broken".to_string(),
                });
            }
            let expected_hash = entry.compute_hash_hex();
            if entry.entry_hash_blake3 != expected_hash {
                return Err(PolicyError::GrantStoreCorrupted {
                    seq: entry.seq,
                    detail: format!(
                        "entry_hash_blake3 mismatch: expected {expected_hash}, got {}",
                        entry.entry_hash_blake3
                    ),
                });
            }
            let prev_used = self.used_count(&entry.grant_id);
            if entry.used_after != prev_used + 1 || entry.used_after > entry.max_uses {
                return Err(PolicyError::GrantStoreCorrupted {
                    seq: entry.seq,
                    detail: format!(
                        "invalid usage transition for '{}': {} -> {} (max {})",
                        entry.grant_id, prev_used, entry.used_after, entry.max_uses
                    ),
                });
            }
            self.usage_counts.insert(entry.grant_id, entry.used_after);
            self.last_seq = entry.seq;
            self.last_hash = entry.entry_hash_blake3;
        }
        Ok(())
    }
}

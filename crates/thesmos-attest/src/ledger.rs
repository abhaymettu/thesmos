#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thesmos_contracts::{
    AttestationEventV1, AttestationKindV1, SCHEMA_ATTESTATION_EVENT_V1, ZERO_HASH_HEX,
    to_canonical_json,
};

use crate::error::AttestError;
use crate::merkle::{compute_merkle_root_hex, merkle_leaf_hash};
use crate::witness::{
    WitnessKeypair, cosign_event_2of2, decode_pubkey_bytes, verify_2of2_witnesses,
    verify_single_witness_sig,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerVerificationReport {
    pub valid: bool,
    pub event_count: usize,
    pub commit_boundaries_verified: usize,
    pub final_merkle_root_blake3: String,
    pub head_event_hash_blake3: String,
}

/// Append-only hash-chained + RFC 9162 BLAKE3 Merkle attestation ledger.
#[derive(Debug)]
pub struct AttestationLedger {
    path: PathBuf,
    events: Vec<AttestationEventV1>,
    leaf_hashes: Vec<[u8; 32]>,
    trusted_witnesses: Option<BTreeSet<String>>,
    synced_bytes: u64,
}

impl AttestationLedger {
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self, AttestError> {
        Self::open_or_create_with_trusted_witnesses(path, None)
    }

    pub fn open_or_create_with_trusted_witnesses(
        path: impl AsRef<Path>,
        trusted_witnesses: Option<&BTreeSet<String>>,
    ) -> Result<Self, AttestError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let _lock = acquire_exclusive_lock(&path)?;
        let mut ledger = Self {
            path: path.clone(),
            events: Vec::new(),
            leaf_hashes: Vec::new(),
            trusted_witnesses: trusted_witnesses.cloned(),
            synced_bytes: 0,
        };
        if path.exists() {
            let loaded = read_events_from_file(&path)?;
            verify_event_chain(&loaded, trusted_witnesses)?;
            for ev in &loaded {
                ledger.leaf_hashes.push(event_merkle_leaf(ev));
            }
            ledger.events = loaded;
            ledger.synced_bytes = fs::metadata(&path)?.len();
        }
        Ok(ledger)
    }

    /// Appends a standard local attestation event (0 WAN RTT).
    pub fn append_event(
        &mut self,
        event_kind: AttestationKindV1,
        claim_id: impl Into<String>,
        payload_digest_blake3: impl Into<String>,
        items_checked: u64,
        timestamp_unix: u64,
    ) -> Result<AttestationEventV1, AttestError> {
        let _lock = acquire_exclusive_lock(&self.path)?;
        self.sync_from_disk_locked()?;
        if matches!(
            event_kind,
            AttestationKindV1::CommitBoundary | AttestationKindV1::AtifSeal
        ) {
            return Err(AttestError::InsufficientWitnesses {
                seq: (self.events.len() + 1) as u64,
                found: 0,
            });
        }
        let mut event = self.build_unsigned_event(
            event_kind,
            claim_id.into(),
            payload_digest_blake3.into(),
            items_checked,
            timestamp_unix,
        )?;
        event.event_hash_blake3 = event.compute_hash_hex();
        self.persist_event_locked(event.clone())?;
        Ok(event)
    }

    /// Appends an irreversible `J1` commit-boundary or `ATIF-v1.7` seal event with mandatory 2-of-2 witness cosigning.
    pub fn append_cosigned_commit(
        &mut self,
        event_kind: AttestationKindV1,
        claim_id: impl Into<String>,
        payload_digest_blake3: impl Into<String>,
        items_checked: u64,
        timestamp_unix: u64,
        witnesses: (&WitnessKeypair, &WitnessKeypair),
    ) -> Result<AttestationEventV1, AttestError> {
        let _lock = acquire_exclusive_lock(&self.path)?;
        self.sync_from_disk_locked()?;
        let mut event = self.build_unsigned_event(
            event_kind,
            claim_id.into(),
            payload_digest_blake3.into(),
            items_checked,
            timestamp_unix,
        )?;
        cosign_event_2of2(&mut event, witnesses.0, witnesses.1)?;
        self.persist_event_locked(event.clone())?;
        Ok(event)
    }

    pub fn events(&self) -> &[AttestationEventV1] {
        &self.events
    }

    fn sync_from_disk_locked(&mut self) -> Result<(), AttestError> {
        if !self.path.exists() {
            if !self.events.is_empty() {
                return Err(AttestError::LedgerTampered {
                    seq: self.events.len() as u64,
                    detail: "ledger file disappeared on disk".to_string(),
                });
            }
            self.synced_bytes = 0;
            return Ok(());
        }
        let disk_len = fs::metadata(&self.path)?.len();
        if disk_len == self.synced_bytes && self.synced_bytes > 0 {
            return Ok(());
        }
        let loaded = read_events_from_file(&self.path)?;
        if self.trusted_witnesses.is_some() {
            verify_event_chain(&loaded, self.trusted_witnesses.as_ref())?;
        } else {
            verify_event_chain_for_writer_sync(&loaded)?;
        }
        let mut leaves = Vec::with_capacity(loaded.len());
        for ev in &loaded {
            leaves.push(event_merkle_leaf(ev));
        }
        self.leaf_hashes = leaves;
        self.events = loaded;
        self.synced_bytes = disk_len;
        Ok(())
    }

    fn build_unsigned_event(
        &self,
        event_kind: AttestationKindV1,
        claim_id: String,
        payload_digest_blake3: String,
        items_checked: u64,
        timestamp_unix: u64,
    ) -> Result<AttestationEventV1, AttestError> {
        let seq = (self.events.len() + 1) as u64;
        if requires_nonzero_items(event_kind) && items_checked == 0 {
            return Err(AttestError::VacuousClaim { seq });
        }
        let prev_hash = self
            .events
            .last()
            .map_or_else(|| ZERO_HASH_HEX.to_string(), |e| e.event_hash_blake3.clone());

        let mut next_leaves = self.leaf_hashes.clone();
        let leaf = merkle_leaf_hash_for_fields(seq, event_kind, &claim_id, &payload_digest_blake3);
        next_leaves.push(leaf);
        let merkle_root_blake3 = compute_merkle_root_hex(&next_leaves);

        Ok(AttestationEventV1 {
            schema_version: SCHEMA_ATTESTATION_EVENT_V1.to_string(),
            seq,
            event_kind,
            claim_id,
            payload_digest_blake3,
            items_checked,
            prev_hash_blake3: prev_hash,
            merkle_root_blake3,
            timestamp_unix,
            witness_signatures: Vec::new(),
            event_hash_blake3: String::new(),
        })
    }

    fn persist_event_locked(&mut self, event: AttestationEventV1) -> Result<(), AttestError> {
        let line = to_canonical_json(&event)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{line}")?;
        file.sync_all()?;
        self.synced_bytes = file.metadata()?.len();
        self.leaf_hashes.push(event_merkle_leaf(&event));
        self.events.push(event);
        Ok(())
    }
}

/// Verifies an attestation ledger file on disk fail-closed.
pub fn verify_ledger_file(
    path: impl AsRef<Path>,
    trusted_witnesses: Option<&BTreeSet<String>>,
) -> Result<LedgerVerificationReport, AttestError> {
    let path = path.as_ref();
    let _shared_lock = try_acquire_shared_lock(path);
    let events = read_events_from_file(path)?;
    verify_event_chain(&events, trusted_witnesses)
}

pub fn verify_event_chain(
    events: &[AttestationEventV1],
    trusted_witnesses: Option<&BTreeSet<String>>,
) -> Result<LedgerVerificationReport, AttestError> {
    let mut prev_hash = ZERO_HASH_HEX.to_string();
    let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(events.len());
    let mut commit_boundaries_verified = 0usize;

    for (idx, ev) in events.iter().enumerate() {
        let expected_seq = (idx + 1) as u64;
        ev.validate()?;
        if ev.seq != expected_seq {
            return Err(AttestError::LedgerTampered {
                seq: ev.seq,
                detail: format!("expected seq {expected_seq}, got {}", ev.seq),
            });
        }
        if ev.prev_hash_blake3 != prev_hash {
            return Err(AttestError::LedgerTampered {
                seq: ev.seq,
                detail: "prev_hash_blake3 chain discontinuity".to_string(),
            });
        }
        if requires_nonzero_items(ev.event_kind) && ev.items_checked == 0 {
            return Err(AttestError::VacuousClaim { seq: ev.seq });
        }

        leaves.push(event_merkle_leaf(ev));
        let expected_root = compute_merkle_root_hex(&leaves);
        if ev.merkle_root_blake3 != expected_root {
            return Err(AttestError::LedgerTampered {
                seq: ev.seq,
                detail: format!(
                    "merkle_root_blake3 mismatch: expected {expected_root}, got {}",
                    ev.merkle_root_blake3
                ),
            });
        }

        if matches!(
            ev.event_kind,
            AttestationKindV1::CommitBoundary | AttestationKindV1::AtifSeal
        ) {
            verify_2of2_witnesses(ev, trusted_witnesses)?;
            commit_boundaries_verified += 1;
        } else if !ev.witness_signatures.is_empty() {
            let payload = ev.signing_payload();
            let allowed_bytes: Option<BTreeSet<[u8; 32]>> = match trusted_witnesses {
                Some(keys) => {
                    let mut set = BTreeSet::new();
                    for k in keys {
                        set.insert(decode_pubkey_bytes(k)?);
                    }
                    Some(set)
                }
                None => None,
            };
            for ws in &ev.witness_signatures {
                if let Some(ref allowed) = allowed_bytes {
                    let pk = decode_pubkey_bytes(&ws.pubkey_hex)?;
                    if !allowed.contains(&pk) {
                        return Err(AttestError::UntrustedWitness(ws.witness_id.clone()));
                    }
                }
                verify_single_witness_sig(&payload, ws)?;
            }
        }

        prev_hash = ev.event_hash_blake3.clone();
    }

    let final_merkle_root_blake3 = compute_merkle_root_hex(&leaves);
    Ok(LedgerVerificationReport {
        valid: true,
        event_count: events.len(),
        commit_boundaries_verified,
        final_merkle_root_blake3,
        head_event_hash_blake3: prev_hash,
    })
}

fn read_events_from_file(path: &Path) -> Result<Vec<AttestationEventV1>, AttestError> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev = AttestationEventV1::from_json_str(trimmed)?;
        events.push(ev);
    }
    Ok(events)
}

fn requires_nonzero_items(kind: AttestationKindV1) -> bool {
    matches!(
        kind,
        AttestationKindV1::ToolExec
            | AttestationKindV1::CommitBoundary
            | AttestationKindV1::AtifSeal
    )
}

fn event_merkle_leaf(ev: &AttestationEventV1) -> [u8; 32] {
    merkle_leaf_hash_for_fields(ev.seq, ev.event_kind, &ev.claim_id, &ev.payload_digest_blake3)
}

fn merkle_leaf_hash_for_fields(
    seq: u64,
    kind: AttestationKindV1,
    claim_id: &str,
    payload_digest: &str,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(16 + claim_id.len() + payload_digest.len());
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.push(kind as u8);
    buf.extend_from_slice(claim_id.as_bytes());
    buf.push(0xff);
    buf.extend_from_slice(payload_digest.as_bytes());
    merkle_leaf_hash(&buf)
}

fn verify_event_chain_for_writer_sync(events: &[AttestationEventV1]) -> Result<(), AttestError> {
    let mut prev_hash = ZERO_HASH_HEX.to_string();
    let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(events.len());
    for (idx, ev) in events.iter().enumerate() {
        let expected_seq = (idx + 1) as u64;
        ev.validate()?;
        if ev.seq != expected_seq {
            return Err(AttestError::LedgerTampered {
                seq: ev.seq,
                detail: format!("expected seq {expected_seq}, got {}", ev.seq),
            });
        }
        if ev.prev_hash_blake3 != prev_hash {
            return Err(AttestError::LedgerTampered {
                seq: ev.seq,
                detail: "prev_hash_blake3 chain discontinuity".to_string(),
            });
        }
        if requires_nonzero_items(ev.event_kind) && ev.items_checked == 0 {
            return Err(AttestError::VacuousClaim { seq: ev.seq });
        }
        leaves.push(event_merkle_leaf(ev));
        let expected_root = compute_merkle_root_hex(&leaves);
        if ev.merkle_root_blake3 != expected_root {
            return Err(AttestError::LedgerTampered {
                seq: ev.seq,
                detail: format!(
                    "merkle_root_blake3 mismatch: expected {expected_root}, got {}",
                    ev.merkle_root_blake3
                ),
            });
        }
        let payload = ev.signing_payload();
        let mut distinct_keys = BTreeSet::new();
        for ws in &ev.witness_signatures {
            let pk = decode_pubkey_bytes(&ws.pubkey_hex)?;
            verify_single_witness_sig(&payload, ws)?;
            distinct_keys.insert(pk);
        }
        if matches!(
            ev.event_kind,
            AttestationKindV1::CommitBoundary | AttestationKindV1::AtifSeal
        ) && distinct_keys.len() < 2
        {
            return Err(AttestError::InsufficientWitnesses {
                seq: ev.seq,
                found: distinct_keys.len(),
            });
        }
        prev_hash = ev.event_hash_blake3.clone();
    }
    Ok(())
}

fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn acquire_exclusive_lock(path: &Path) -> Result<File, AttestError> {
    let lock_path = lock_path_for(path);
    let lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    lock_file.lock()?;
    Ok(lock_file)
}

fn try_acquire_shared_lock(path: &Path) -> Option<File> {
    let lock_path = lock_path_for(path);
    let lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .ok()?;
    lock_file.lock_shared().ok()?;
    Some(lock_file)
}

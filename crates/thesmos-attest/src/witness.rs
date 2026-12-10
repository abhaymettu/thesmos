#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use thesmos_contracts::{
    AttestationEventV1, WitnessSignatureV1, bytes_to_hex, hex_to_bytes,
};

use crate::error::AttestError;

#[derive(Clone)]
pub struct WitnessKeypair {
    witness_id: String,
    signing: SigningKey,
}

impl std::fmt::Debug for WitnessKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WitnessKeypair")
            .field("witness_id", &self.witness_id)
            .field("pubkey_hex", &self.pubkey_hex())
            .finish_non_exhaustive()
    }
}

impl WitnessKeypair {
    pub fn from_seed(witness_id: impl Into<String>, seed: [u8; 32]) -> Self {
        Self {
            witness_id: witness_id.into(),
            signing: SigningKey::from_bytes(&seed),
        }
    }

    pub fn witness_id(&self) -> &str {
        &self.witness_id
    }

    pub fn pubkey_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn pubkey_hex(&self) -> String {
        bytes_to_hex(&self.pubkey_bytes())
    }

    pub fn sign_event(&self, event: &AttestationEventV1) -> WitnessSignatureV1 {
        let payload = event.signing_payload();
        let sig = self.signing.sign(&payload);
        WitnessSignatureV1 {
            witness_id: self.witness_id.clone(),
            pubkey_hex: self.pubkey_hex(),
            signature_hex: bytes_to_hex(&sig.to_bytes()),
        }
    }
}

/// Applies 2-of-2 witness cosigning to an `AttestationEventV1` and seals its `event_hash_blake3`.
pub fn cosign_event_2of2(
    event: &mut AttestationEventV1,
    witness_a: &WitnessKeypair,
    witness_b: &WitnessKeypair,
) -> Result<(), AttestError> {
    if witness_a.pubkey_bytes() == witness_b.pubkey_bytes() {
        return Err(AttestError::InsufficientWitnesses {
            seq: event.seq,
            found: 1,
        });
    }
    event.witness_signatures = vec![witness_a.sign_event(event), witness_b.sign_event(event)];
    event.event_hash_blake3 = event.compute_hash_hex();
    Ok(())
}

/// Verifies all attached witness signatures and enforces 2-of-2 distinct valid witnesses.
/// When `trusted_pubkeys_hex` is `Some`, every witness key must belong to that allowlist.
pub fn verify_2of2_witnesses(
    event: &AttestationEventV1,
    trusted_pubkeys_hex: Option<&BTreeSet<String>>,
) -> Result<(), AttestError> {
    let payload = event.signing_payload();
    let mut valid_keys = BTreeSet::new();

    for ws in &event.witness_signatures {
        if let Some(allowed) = trusted_pubkeys_hex
            && !allowed.contains(&ws.pubkey_hex)
        {
            return Err(AttestError::UntrustedWitness(ws.witness_id.clone()));
        }
        verify_single_witness_sig(&payload, ws)?;
        valid_keys.insert(ws.pubkey_hex.clone());
    }

    if valid_keys.len() < 2 {
        return Err(AttestError::InsufficientWitnesses {
            seq: event.seq,
            found: valid_keys.len(),
        });
    }
    Ok(())
}

pub fn verify_single_witness_sig(
    payload: &[u8],
    ws: &WitnessSignatureV1,
) -> Result<(), AttestError> {
    let pk_bytes = hex_to_bytes(&ws.pubkey_hex)?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| AttestError::InvalidPublicKey)?;
    let verifying = VerifyingKey::from_bytes(&pk_arr).map_err(|_| AttestError::InvalidPublicKey)?;

    let sig_bytes = hex_to_bytes(&ws.signature_hex)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| AttestError::InvalidSignature(ws.witness_id.clone()))?;
    let sig = Signature::from_bytes(&sig_arr);

    verifying
        .verify(payload, &sig)
        .map_err(|_| AttestError::InvalidSignature(ws.witness_id.clone()))
}

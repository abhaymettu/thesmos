#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thesmos_contracts::{SensitivityZone, TrajectoryAtifV1};

use crate::error::AttestError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DivergenceChannel {
    PromptTemplate,
    WriterRecords,
    StepCount,
    StepMetadata,
    MessageEdits,
    RawMessage,
    PolicyDecision,
    QuiescentCowRoot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayVerification {
    pub deterministic_match: bool,
    pub steps_replayed: usize,
    pub divergence_step: Option<u64>,
    pub divergence_channel: Option<DivergenceChannel>,
}

/// Validates an `ATIF-v1.7` trajectory's quiescent-boundary CoW chain, O94 sensitivity monotonicity,
/// and `<= 2048 B` logbook index cap.
pub fn validate_atif_trajectory(traj: &TrajectoryAtifV1) -> Result<(), AttestError> {
    traj.validate()?;
    if traj.steps.is_empty() {
        return Err(AttestError::AtifVerificationFailed(
            "empty trajectory steps rejected".to_string(),
        ));
    }
    if !traj.outcome_grounded_durable {
        return Err(AttestError::AtifVerificationFailed(
            "trajectory must be outcome_grounded_durable".to_string(),
        ));
    }
    if let Some(last) = traj.steps.last()
        && last.quiescent_cow_root_blake3 != traj.final_cow_root_blake3
    {
        return Err(AttestError::AtifVerificationFailed(
            "final_cow_root_blake3 does not match last step quiescent_cow_root_blake3".to_string(),
        ));
    }
    for (idx, step) in traj.steps.iter().enumerate() {
        let expected_id = (idx + 1) as u64;
        if step.step_id != expected_id {
            return Err(AttestError::AtifVerificationFailed(format!(
                "non-contiguous step_id: expected {expected_id}, got {}",
                step.step_id
            )));
        }
        if step.sensitivity == SensitivityZone::ZoneC && !step.redacted {
            return Err(AttestError::AtifVerificationFailed(format!(
                "Zone-C step {} must be tombstone-redacted in exportable trajectory",
                step.step_id
            )));
        }
    }
    Ok(())
}

/// Deterministic 4-channel `ATIF-v1.7` replay verifier (J3a).
pub fn verify_atif_replay(
    recorded: &TrajectoryAtifV1,
    candidate: &TrajectoryAtifV1,
) -> Result<ReplayVerification, AttestError> {
    validate_atif_trajectory(recorded)?;
    validate_atif_trajectory(candidate)?;

    if recorded.prompt_template_blake3 != candidate.prompt_template_blake3 {
        return Ok(ReplayVerification {
            deterministic_match: false,
            steps_replayed: 0,
            divergence_step: Some(0),
            divergence_channel: Some(DivergenceChannel::PromptTemplate),
        });
    }
    if recorded.writer_records != candidate.writer_records
        || recorded.max_sensitivity != candidate.max_sensitivity
        || recorded.outcome_grounded_durable != candidate.outcome_grounded_durable
    {
        return Ok(ReplayVerification {
            deterministic_match: false,
            steps_replayed: 0,
            divergence_step: Some(0),
            divergence_channel: Some(DivergenceChannel::WriterRecords),
        });
    }

    let common = recorded.steps.len().min(candidate.steps.len());
    for idx in 0..common {
        let a = &recorded.steps[idx];
        let b = &candidate.steps[idx];
        if a.actor != b.actor || a.sensitivity != b.sensitivity || a.redacted != b.redacted {
            return Ok(ReplayVerification {
                deterministic_match: false,
                steps_replayed: idx,
                divergence_step: Some(a.step_id),
                divergence_channel: Some(DivergenceChannel::StepMetadata),
            });
        }
        if a.message_edits != b.message_edits {
            return Ok(ReplayVerification {
                deterministic_match: false,
                steps_replayed: idx,
                divergence_step: Some(a.step_id),
                divergence_channel: Some(DivergenceChannel::MessageEdits),
            });
        }
        if a.raw_message != b.raw_message {
            return Ok(ReplayVerification {
                deterministic_match: false,
                steps_replayed: idx,
                divergence_step: Some(a.step_id),
                divergence_channel: Some(DivergenceChannel::RawMessage),
            });
        }
        if a.policy_decision_digest != b.policy_decision_digest {
            return Ok(ReplayVerification {
                deterministic_match: false,
                steps_replayed: idx,
                divergence_step: Some(a.step_id),
                divergence_channel: Some(DivergenceChannel::PolicyDecision),
            });
        }
        if a.quiescent_cow_root_blake3 != b.quiescent_cow_root_blake3 {
            return Ok(ReplayVerification {
                deterministic_match: false,
                steps_replayed: idx,
                divergence_step: Some(a.step_id),
                divergence_channel: Some(DivergenceChannel::QuiescentCowRoot),
            });
        }
    }

    if recorded.steps.len() != candidate.steps.len() {
        return Ok(ReplayVerification {
            deterministic_match: false,
            steps_replayed: common,
            divergence_step: Some((common + 1) as u64),
            divergence_channel: Some(DivergenceChannel::StepCount),
        });
    }

    if common == 0 {
        return Err(AttestError::AtifVerificationFailed(
            "cannot verify replay with zero steps".to_string(),
        ));
    }
    if recorded.final_cow_root_blake3 != candidate.final_cow_root_blake3 {
        return Err(AttestError::AtifVerificationFailed(
            "final_cow_root_blake3 mismatch".to_string(),
        ));
    }

    Ok(ReplayVerification {
        deterministic_match: true,
        steps_replayed: common,
        divergence_step: None,
        divergence_channel: None,
    })
}

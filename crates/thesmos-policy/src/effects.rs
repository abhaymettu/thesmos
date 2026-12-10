#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thesmos_contracts::{DecisionOutcome, HookDeclarationV1};

use crate::error::PolicyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediationStage {
    Enter,
    Send,
    Complete,
    Exit,
}

impl MediationStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enter => "Enter",
            Self::Send => "Send",
            Self::Complete => "Complete",
            Self::Exit => "Exit",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MediationEffect {
    Abort { code: String, detail: String },
    AttachContext { key: String, value: String },
    SupplyDecision(DecisionOutcome),
    ModifyDecision(DecisionOutcome),
    AttachDiagnostic { field: String, message: String },
    ReceiptTag { key: String, value: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldedEffects {
    pub decision: DecisionOutcome,
    pub abort_detail: Option<(String, String)>,
    pub context: BTreeMap<String, String>,
    pub receipt_tags: BTreeMap<String, String>,
    pub diagnostics: Vec<(String, String)>,
}

/// Activation-time static slot conflict rejection (`J1` before Turn 0).
pub fn validate_hook_declarations(hooks: &[HookDeclarationV1]) -> Result<(), PolicyError> {
    if hooks.is_empty() {
        return Ok(());
    }
    let mut supply_owner: Option<&str> = None;
    let mut ctx_owners: BTreeMap<&str, &str> = BTreeMap::new();
    let mut tag_owners: BTreeMap<&str, &str> = BTreeMap::new();
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();

    for hook in hooks {
        if !seen_ids.insert(hook.hook_id.as_str()) {
            return Err(PolicyError::SlotConflict(format!(
                "duplicate hook_id '{}'",
                hook.hook_id
            )));
        }
        if hook.reserves_supply_decision {
            if let Some(prev) = supply_owner {
                return Err(PolicyError::SlotConflict(format!(
                    "SupplyDecision already reserved by '{prev}', conflicted by '{}'",
                    hook.hook_id
                )));
            }
            supply_owner = Some(hook.hook_id.as_str());
        }
        for key in &hook.reserved_context_keys {
            if let Some(prev) = ctx_owners.insert(key.as_str(), hook.hook_id.as_str()) {
                return Err(PolicyError::SlotConflict(format!(
                    "context key '{key}' already reserved by '{prev}', conflicted by '{}'",
                    hook.hook_id
                )));
            }
        }
        for tag in &hook.reserved_receipt_tags {
            if let Some(prev) = tag_owners.insert(tag.as_str(), hook.hook_id.as_str()) {
                return Err(PolicyError::SlotConflict(format!(
                    "receipt tag '{tag}' already reserved by '{prev}', conflicted by '{}'",
                    hook.hook_id
                )));
            }
        }
    }
    Ok(())
}

/// Pure, order-independent fail-closed monotonic effect fold (`Abort > Deny > Escalate > Allow`).
/// Rejects `Complete`-stage attempts to weaken an existing `Deny` or `Abort` decision.
pub fn fold_effects(
    stage: MediationStage,
    baseline: DecisionOutcome,
    effects: &[MediationEffect],
) -> Result<FoldedEffects, PolicyError> {
    if effects.is_empty() {
        return Ok(FoldedEffects {
            decision: baseline,
            abort_detail: None,
            context: BTreeMap::new(),
            receipt_tags: BTreeMap::new(),
            diagnostics: Vec::new(),
        });
    }

    let mut current_decision = baseline;
    let mut abort_detail: Option<(String, String)> = None;
    let mut context: BTreeMap<String, String> = BTreeMap::new();
    let mut receipt_tags: BTreeMap<String, String> = BTreeMap::new();
    let mut diagnostics: Vec<(String, String)> = Vec::new();
    let mut saw_supply = false;

    for effect in effects {
        validate_stage_effect(stage, effect)?;
        match effect {
            MediationEffect::Abort { code, detail } => {
                current_decision = DecisionOutcome::Abort;
                let candidate = (code.clone(), detail.clone());
                match &abort_detail {
                    None => abort_detail = Some(candidate),
                    Some(existing) if candidate < *existing => abort_detail = Some(candidate),
                    Some(_) => {}
                }
            }
            MediationEffect::SupplyDecision(d) => {
                if saw_supply {
                    return Err(PolicyError::SlotConflict(
                        "multiple SupplyDecision effects in one stage".to_string(),
                    ));
                }
                saw_supply = true;
                if *d < baseline {
                    return Err(PolicyError::MonotonicityViolation {
                        from: format!("{baseline:?}"),
                        to: format!("{d:?}"),
                    });
                }
                current_decision = current_decision.join_monotonic(*d);
            }
            MediationEffect::ModifyDecision(d) => {
                if *d < baseline {
                    return Err(PolicyError::MonotonicityViolation {
                        from: format!("{baseline:?}"),
                        to: format!("{d:?}"),
                    });
                }
                current_decision = current_decision.join_monotonic(*d);
            }
            MediationEffect::AttachContext { key, value } => {
                if let Some(prev) = context.get(key)
                    && prev != value
                {
                    return Err(PolicyError::KeyConflict { key: key.clone() });
                }
                context.insert(key.clone(), value.clone());
            }
            MediationEffect::ReceiptTag { key, value } => {
                if let Some(prev) = receipt_tags.get(key)
                    && prev != value
                {
                    return Err(PolicyError::KeyConflict { key: key.clone() });
                }
                receipt_tags.insert(key.clone(), value.clone());
            }
            MediationEffect::AttachDiagnostic { field, message } => {
                diagnostics.push((field.clone(), message.clone()));
            }
        }
    }

    diagnostics.sort();

    Ok(FoldedEffects {
        decision: current_decision,
        abort_detail,
        context,
        receipt_tags,
        diagnostics,
    })
}

fn validate_stage_effect(
    stage: MediationStage,
    effect: &MediationEffect,
) -> Result<(), PolicyError> {
    let allowed = matches!(
        (stage, effect),
        (_, MediationEffect::Abort { .. })
            | (_, MediationEffect::AttachDiagnostic { .. })
            | (_, MediationEffect::ReceiptTag { .. })
            | (
                MediationStage::Enter | MediationStage::Send,
                MediationEffect::AttachContext { .. }
            )
            | (MediationStage::Send, MediationEffect::SupplyDecision(_))
            | (MediationStage::Complete, MediationEffect::ModifyDecision(_))
    );
    if !allowed {
        return Err(PolicyError::InvalidStageEffect {
            stage: stage.as_str().to_string(),
            effect: format!("{effect:?}"),
        });
    }
    Ok(())
}

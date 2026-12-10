#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalEncoder, canonical_blake3_hex};
use crate::error::ContractError;

pub const SCHEMA_POLICY_BUNDLE_V1: &str = "policy_bundle.v1";
pub const SCHEMA_CAPABILITY_GRANT_V1: &str = "capability_grant.v1";
pub const SCHEMA_DECISION_RECEIPT_V1: &str = "decision_receipt.v1";
pub const SCHEMA_BUDGET_LEDGER_V1: &str = "budget_ledger.v1";
pub const SCHEMA_ATTESTATION_EVENT_V1: &str = "attestation_event.v1";
pub const SCHEMA_TRAJECTORY_ATIF_V1: &str = "trajectory_atif.v1";
pub const SCHEMA_POLICY_DESCRIBE_V1: &str = "thesmos.policy_describe.v1";
pub const ATIF_SPEC_VERSION: &str = "ATIF-v1.7";
pub const MAX_LOGBOOK_INDEX_BYTES: usize = 2048;

pub const ZERO_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Three-tier information-flow sensitivity lattice (`ZoneA < ZoneB < ZoneC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityZone {
    ZoneA = 0,
    ZoneB = 1,
    ZoneC = 2,
}

impl SensitivityZone {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZoneA => "zone_a",
            Self::ZoneB => "zone_b",
            Self::ZoneC => "zone_c",
        }
    }

    /// Monotonic lattice join: result is always >= both inputs.
    pub fn join(self, other: Self) -> Self {
        if self >= other { self } else { other }
    }

    /// Verifies monotonic sensitivity-label preservation (`O94 T-SENS-MONO`).
    pub fn check_distillation_output(inputs: &[Self], output: Self) -> Result<(), ContractError> {
        let joined = inputs
            .iter()
            .copied()
            .fold(Self::ZoneA, Self::join);
        if output < joined {
            return Err(ContractError::SensitivityDowngradeDenied {
                input: joined.as_str().to_string(),
                output: output.as_str().to_string(),
            });
        }
        Ok(())
    }
}

/// Earned-autonomy trust tiers (`L0 <= L1 <= L2 <= L3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TrustTier {
    #[serde(rename = "L0_SHADOW")]
    L0Shadow = 0,
    #[serde(rename = "L1_STAGE_GATED")]
    L1StageGated = 1,
    #[serde(rename = "L2_FINAL_GATE")]
    L2FinalGate = 2,
    #[serde(rename = "L3_BOUNDED_AUTO")]
    L3BoundedAuto = 3,
}

impl TrustTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::L0Shadow => "L0_SHADOW",
            Self::L1StageGated => "L1_STAGE_GATED",
            Self::L2FinalGate => "L2_FINAL_GATE",
            Self::L3BoundedAuto => "L3_BOUNDED_AUTO",
        }
    }

    pub fn demote_one(self) -> Self {
        match self {
            Self::L0Shadow | Self::L1StageGated => Self::L0Shadow,
            Self::L2FinalGate => Self::L1StageGated,
            Self::L3BoundedAuto => Self::L2FinalGate,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Permit,
    Forbid,
}

/// Fail-closed decision precedence lattice: `Abort > Deny > Escalate > Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    Allow = 0,
    Escalate = 1,
    Deny = 2,
    Abort = 3,
}

impl DecisionOutcome {
    pub fn join_monotonic(self, other: Self) -> Self {
        if self >= other { self } else { other }
    }
}

/// 1. Frozen wire schema: `policy_bundle.v1`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyBundleV1 {
    pub schema_version: String,
    pub bundle_id: String,
    pub default_effect: RuleEffect,
    pub rules: Vec<PolicyRuleV1>,
    #[serde(default)]
    pub hooks: Vec<HookDeclarationV1>,
    #[serde(default = "default_p0")]
    pub p0_null_violation_rate: f64,
    #[serde(default = "default_alpha")]
    pub alpha: f64,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub trusted_grant_issuers: BTreeSet<String>,
}

fn default_p0() -> f64 {
    0.01
}

fn default_alpha() -> f64 {
    0.01
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRuleV1 {
    pub id: String,
    pub effect: RuleEffect,
    pub event: String,
    pub principal_pattern: String,
    pub action_pattern: String,
    pub resource_pattern: String,
    pub min_trust_tier: TrustTier,
    pub max_sensitivity: SensitivityZone,
    #[serde(default)]
    pub require_grant: bool,
    #[serde(default)]
    pub invariant_ids: Vec<String>,
    #[serde(default)]
    pub runtimes: Vec<String>,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookDeclarationV1 {
    pub hook_id: String,
    pub stages: Vec<String>,
    pub fail_closed: bool,
    pub reserves_supply_decision: bool,
    #[serde(default)]
    pub reserved_context_keys: Vec<String>,
    #[serde(default)]
    pub reserved_receipt_tags: Vec<String>,
}

impl PolicyBundleV1 {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != SCHEMA_POLICY_BUNDLE_V1 {
            return Err(ContractError::UnsupportedSchemaVersion {
                expected: SCHEMA_POLICY_BUNDLE_V1.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        if self.default_effect != RuleEffect::Forbid {
            return Err(ContractError::InvalidField(
                "policy_bundle.v1 requires fail-closed default_effect = forbid".to_string(),
            ));
        }
        if self.bundle_id.trim().is_empty() {
            return Err(ContractError::InvalidField(
                "bundle_id must not be empty".to_string(),
            ));
        }
        if !self.p0_null_violation_rate.is_finite()
            || !(0.0..1.0).contains(&self.p0_null_violation_rate)
            || self.p0_null_violation_rate == 0.0
            || !(0.95 / self.p0_null_violation_rate).is_finite()
        {
            return Err(ContractError::InvalidField(
                "p0_null_violation_rate must be finite in (0.0, 1.0) with finite betting ceiling"
                    .to_string(),
            ));
        }
        if !self.alpha.is_finite()
            || !(0.0..1.0).contains(&self.alpha)
            || self.alpha == 0.0
            || !(1.0 / self.alpha).is_finite()
        {
            return Err(ContractError::InvalidField(
                "alpha must be finite in (0.0, 1.0) with finite threshold".to_string(),
            ));
        }
        for rule in &self.rules {
            if rule.id.trim().is_empty() {
                return Err(ContractError::InvalidField(
                    "rule.id must not be empty".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ContractError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|e| ContractError::InvalidJson(e.to_string()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn canonical_digest_hex(&self) -> Result<String, ContractError> {
        canonical_blake3_hex(b"thesmos.policy_bundle.v1", self)
    }
}

/// 2. Frozen wire schema: `capability_grant.v1`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityGrantV1 {
    pub schema_version: String,
    pub grant_id: String,
    #[serde(default)]
    pub parent_grant_id: Option<String>,
    pub issuer: String,
    pub subject: String,
    pub allowed_actions: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
    pub max_sensitivity: SensitivityZone,
    pub max_trust_tier: TrustTier,
    pub outward_allowed: bool,
    pub money_allowed: bool,
    pub max_uses: u32,
    pub expires_at_unix: u64,
    #[serde(default)]
    pub signature_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_pubkey_hex: Option<String>,
}

impl CapabilityGrantV1 {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != SCHEMA_CAPABILITY_GRANT_V1 {
            return Err(ContractError::UnsupportedSchemaVersion {
                expected: SCHEMA_CAPABILITY_GRANT_V1.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        if self.grant_id.trim().is_empty() || self.subject.trim().is_empty() {
            return Err(ContractError::InvalidField(
                "grant_id and subject must not be empty".to_string(),
            ));
        }
        // Hard non-waivable structural ceiling: outward / money / ZoneC capped <= L2_FINAL_GATE.
        if (self.outward_allowed || self.money_allowed || self.max_sensitivity == SensitivityZone::ZoneC)
            && self.max_trust_tier > TrustTier::L2FinalGate
        {
            return Err(ContractError::ScopeWideningRejected(
                "outward, money, or zone_c grants cannot exceed L2_FINAL_GATE".to_string(),
            ));
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ContractError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|e| ContractError::InvalidJson(e.to_string()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Monotonically attenuates a parent grant into a child grant.
    /// Rejects any attempt to widen subject, actions, canonical path prefixes, sensitivity,
    /// trust tier, flags, uses, expiry, or mismatched parent chain.
    pub fn narrow(&self, child: &Self) -> Result<Self, ContractError> {
        self.validate()?;
        child.validate()?;
        if self.subject != "*" && child.subject != self.subject {
            return Err(ContractError::ScopeWideningRejected(format!(
                "child subject '{}' escapes parent subject '{}'",
                child.subject, self.subject
            )));
        }
        if let Some(ref existing_parent) = child.parent_grant_id
            && existing_parent != &self.grant_id
        {
            return Err(ContractError::ScopeWideningRejected(format!(
                "child parent_grant_id '{}' does not match parent '{}'",
                existing_parent, self.grant_id
            )));
        }
        if child.max_sensitivity > self.max_sensitivity {
            return Err(ContractError::ScopeWideningRejected(
                "child max_sensitivity exceeds parent".to_string(),
            ));
        }
        if child.max_trust_tier > self.max_trust_tier {
            return Err(ContractError::ScopeWideningRejected(
                "child max_trust_tier exceeds parent".to_string(),
            ));
        }
        if child.outward_allowed && !self.outward_allowed {
            return Err(ContractError::ScopeWideningRejected(
                "child cannot enable outward_allowed".to_string(),
            ));
        }
        if child.money_allowed && !self.money_allowed {
            return Err(ContractError::ScopeWideningRejected(
                "child cannot enable money_allowed".to_string(),
            ));
        }
        if child.max_uses > self.max_uses {
            return Err(ContractError::ScopeWideningRejected(
                "child max_uses exceeds parent".to_string(),
            ));
        }
        if child.expires_at_unix > self.expires_at_unix {
            return Err(ContractError::ScopeWideningRejected(
                "child expires_at_unix exceeds parent".to_string(),
            ));
        }
        for act in &child.allowed_actions {
            let permitted = self
                .allowed_actions
                .iter()
                .any(|p| p == "*" || p == act);
            if !permitted {
                return Err(ContractError::ScopeWideningRejected(format!(
                    "child action '{act}' not permitted by parent"
                )));
            }
        }
        let parent_prefixes: Vec<String> = self
            .allowed_path_prefixes
            .iter()
            .map(|p| canonicalize_grant_prefix(p))
            .collect::<Result<Vec<_>, _>>()?;
        let mut normalized_child_prefixes = Vec::with_capacity(child.allowed_path_prefixes.len());
        for raw_prefix in &child.allowed_path_prefixes {
            let prefix = canonicalize_grant_prefix(raw_prefix)?;
            let permitted = parent_prefixes.iter().any(|parent_p| {
                parent_p == "/"
                    || prefix == *parent_p
                    || (prefix.starts_with(parent_p.as_str())
                        && prefix.as_bytes().get(parent_p.len()) == Some(&b'/'))
            });
            if !permitted {
                return Err(ContractError::ScopeWideningRejected(format!(
                    "child path prefix '{raw_prefix}' escapes parent prefixes"
                )));
            }
            normalized_child_prefixes.push(prefix);
        }
        let mut narrowed = child.clone();
        narrowed.allowed_path_prefixes = normalized_child_prefixes;
        narrowed.parent_grant_id = Some(self.grant_id.clone());
        Ok(narrowed)
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new(b"thesmos.capability_grant.sig.v1");
        enc.write_str(&self.schema_version);
        enc.write_str(&self.grant_id);
        match &self.parent_grant_id {
            Some(pid) => {
                enc.write_bool(true);
                enc.write_str(pid);
            }
            None => enc.write_bool(false),
        }
        enc.write_str(&self.issuer);
        enc.write_str(&self.subject);
        let mut actions = self.allowed_actions.clone();
        actions.sort();
        enc.write_u32(actions.len() as u32);
        for a in actions {
            enc.write_str(&a);
        }
        let mut prefixes = self.allowed_path_prefixes.clone();
        prefixes.sort();
        enc.write_u32(prefixes.len() as u32);
        for p in prefixes {
            enc.write_str(&p);
        }
        enc.write_u8(self.max_sensitivity as u8);
        enc.write_u8(self.max_trust_tier as u8);
        enc.write_bool(self.outward_allowed);
        enc.write_bool(self.money_allowed);
        enc.write_u32(self.max_uses);
        enc.write_u64(self.expires_at_unix);
        match &self.issuer_pubkey_hex {
            Some(pk) => {
                enc.write_bool(true);
                enc.write_str(pk);
            }
            None => enc.write_bool(false),
        }
        enc.into_bytes()
    }
}

fn canonicalize_grant_prefix(raw: &str) -> Result<String, ContractError> {
    if raw.is_empty() || !raw.starts_with('/') {
        return Err(ContractError::ScopeWideningRejected(format!(
            "grant path prefix '{raw}' must be a non-empty absolute POSIX path"
        )));
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(ContractError::ScopeWideningRejected(
            "grant path prefix contains forbidden NUL/control bytes".to_string(),
        ));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(ContractError::ScopeWideningRejected(format!(
                "grant path prefix '{raw}' contains forbidden traversal segment '{seg}'"
            )));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

/// 3. Frozen wire schema: `decision_receipt.v1`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionReceiptV1 {
    pub schema_version: String,
    pub receipt_id: String,
    pub bundle_digest_blake3: String,
    pub action_digest_blake3: String,
    pub decision: DecisionOutcome,
    pub matched_rule_ids: Vec<String>,
    pub reason: String,
    pub trust_tier: TrustTier,
    pub sensitivity: SensitivityZone,
    pub eval_duration_us: u64,
    pub items_checked: u64,
    pub timestamp_unix: u64,
    pub receipt_digest_blake3: String,
}

impl DecisionReceiptV1 {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != SCHEMA_DECISION_RECEIPT_V1 {
            return Err(ContractError::UnsupportedSchemaVersion {
                expected: SCHEMA_DECISION_RECEIPT_V1.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        let expected = self.compute_digest_hex();
        if self.receipt_digest_blake3 != expected {
            return Err(ContractError::InvalidField(format!(
                "receipt_digest_blake3 mismatch: expected {expected}, got {}",
                self.receipt_digest_blake3
            )));
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ContractError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|e| ContractError::InvalidJson(e.to_string()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn compute_digest_hex(&self) -> String {
        let mut enc = CanonicalEncoder::new(b"thesmos.decision_receipt.v1");
        enc.write_str(&self.schema_version);
        enc.write_str(&self.receipt_id);
        enc.write_str(&self.bundle_digest_blake3);
        enc.write_str(&self.action_digest_blake3);
        enc.write_u8(self.decision as u8);
        enc.write_u32(self.matched_rule_ids.len() as u32);
        for id in &self.matched_rule_ids {
            enc.write_str(id);
        }
        enc.write_str(&self.reason);
        enc.write_u8(self.trust_tier as u8);
        enc.write_u8(self.sensitivity as u8);
        enc.write_u64(self.eval_duration_us);
        enc.write_u64(self.items_checked);
        enc.write_u64(self.timestamp_unix);
        enc.digest_hex()
    }
}

/// 4. Frozen wire schema: `budget_ledger.v1`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetOpV1 {
    InitPool,
    Reserve,
    Settle,
    Release,
    ObserveOutcome,
    DemoteTrust,
    HumanPromoteTrust,
}

/// Deterministic `VilleMartingale` state snapshot persisted to WAL for crash-safe continuity (C18/C19).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MartingaleSnapshotV1 {
    pub step: u64,
    pub base_wealth: f64,
    pub cp_active_sum: f64,
    pub cp_residual: f64,
    pub demotion_count: u64,
}

/// Immutable security configuration durably recorded on `InitPool` WAL entries (S2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetPoolInitConfigV1 {
    pub can_report_cost: bool,
    pub outward_or_money_or_zone_c: bool,
    pub p0: f64,
    pub alpha: f64,
    pub max_allowed_tier: TrustTier,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetLedgerEntryV1 {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_id: Option<String>,
    pub seq: u64,
    pub pool_id: String,
    #[serde(default)]
    pub parent_pool_id: Option<String>,
    pub lease_id: String,
    pub lease_epoch: u64,
    pub op: BudgetOpV1,
    pub amount_microusd: u64,
    pub calls: u64,
    pub tokens: u64,
    #[serde(default)]
    pub trust_tier_after: Option<TrustTier>,
    #[serde(default)]
    pub martingale_wealth: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_config: Option<BudgetPoolInitConfigV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub martingale_state: Option<MartingaleSnapshotV1>,
    pub prev_hash_blake3: String,
    pub entry_hash_blake3: String,
    pub timestamp_unix: u64,
}

impl BudgetLedgerEntryV1 {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != SCHEMA_BUDGET_LEDGER_V1 {
            return Err(ContractError::UnsupportedSchemaVersion {
                expected: SCHEMA_BUDGET_LEDGER_V1.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        let expected = self.compute_hash_hex();
        if self.entry_hash_blake3 != expected {
            return Err(ContractError::InvalidField(format!(
                "entry_hash_blake3 mismatch: expected {expected}, got {}",
                self.entry_hash_blake3
            )));
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ContractError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|e| ContractError::InvalidJson(e.to_string()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn compute_hash_hex(&self) -> String {
        let mut enc = CanonicalEncoder::new(b"thesmos.budget_ledger.v1");
        enc.write_str(&self.schema_version);
        match &self.wal_id {
            Some(wid) => {
                enc.write_bool(true);
                enc.write_str(wid);
            }
            None => enc.write_bool(false),
        }
        enc.write_u64(self.seq);
        enc.write_str(&self.pool_id);
        match &self.parent_pool_id {
            Some(pid) => {
                enc.write_bool(true);
                enc.write_str(pid);
            }
            None => enc.write_bool(false),
        }
        enc.write_str(&self.lease_id);
        enc.write_u64(self.lease_epoch);
        enc.write_u8(self.op as u8);
        enc.write_u64(self.amount_microusd);
        enc.write_u64(self.calls);
        enc.write_u64(self.tokens);
        match self.trust_tier_after {
            Some(t) => {
                enc.write_bool(true);
                enc.write_u8(t as u8);
            }
            None => enc.write_bool(false),
        }
        match self.martingale_wealth {
            Some(w) => {
                enc.write_bool(true);
                enc.write_u64(w.to_bits());
            }
            None => enc.write_bool(false),
        }
        if let Some(ref cfg) = self.init_config {
            enc.write_bool(true);
            enc.write_bool(cfg.can_report_cost);
            enc.write_bool(cfg.outward_or_money_or_zone_c);
            enc.write_u64(cfg.p0.to_bits());
            enc.write_u64(cfg.alpha.to_bits());
            enc.write_u8(cfg.max_allowed_tier as u8);
        } else {
            enc.write_bool(false);
        }
        if let Some(ref ms) = self.martingale_state {
            enc.write_bool(true);
            enc.write_u64(ms.step);
            enc.write_u64(ms.base_wealth.to_bits());
            enc.write_u64(ms.cp_active_sum.to_bits());
            enc.write_u64(ms.cp_residual.to_bits());
            enc.write_u64(ms.demotion_count);
        } else {
            enc.write_bool(false);
        }
        enc.write_str(&self.prev_hash_blake3);
        enc.write_u64(self.timestamp_unix);
        enc.digest_hex()
    }
}

/// 5. Frozen wire schema: `attestation_event.v1`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationKindV1 {
    PolicyDecision,
    ToolExec,
    CommitBoundary,
    BudgetSettlement,
    TrustDemotion,
    AtifSeal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessSignatureV1 {
    pub witness_id: String,
    pub pubkey_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationEventV1 {
    pub schema_version: String,
    pub seq: u64,
    pub event_kind: AttestationKindV1,
    pub claim_id: String,
    pub payload_digest_blake3: String,
    pub items_checked: u64,
    pub prev_hash_blake3: String,
    pub merkle_root_blake3: String,
    pub timestamp_unix: u64,
    #[serde(default)]
    pub witness_signatures: Vec<WitnessSignatureV1>,
    pub event_hash_blake3: String,
}

impl AttestationEventV1 {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != SCHEMA_ATTESTATION_EVENT_V1 {
            return Err(ContractError::UnsupportedSchemaVersion {
                expected: SCHEMA_ATTESTATION_EVENT_V1.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        let expected = self.compute_hash_hex();
        if self.event_hash_blake3 != expected {
            return Err(ContractError::InvalidField(format!(
                "event_hash_blake3 mismatch: expected {expected}, got {}",
                self.event_hash_blake3
            )));
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ContractError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|e| ContractError::InvalidJson(e.to_string()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn signing_payload(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new(b"thesmos.attestation_event.sig.v1");
        enc.write_str(&self.schema_version);
        enc.write_u64(self.seq);
        enc.write_u8(self.event_kind as u8);
        enc.write_str(&self.claim_id);
        enc.write_str(&self.payload_digest_blake3);
        enc.write_u64(self.items_checked);
        enc.write_str(&self.prev_hash_blake3);
        enc.write_str(&self.merkle_root_blake3);
        enc.write_u64(self.timestamp_unix);
        enc.into_bytes()
    }

    pub fn compute_hash_hex(&self) -> String {
        let mut enc = CanonicalEncoder::new(b"thesmos.attestation_event.hash.v1");
        enc.write_bytes(&self.signing_payload());
        enc.write_u32(self.witness_signatures.len() as u32);
        for sig in &self.witness_signatures {
            enc.write_str(&sig.witness_id);
            enc.write_str(&sig.pubkey_hex);
            enc.write_str(&sig.signature_hex);
        }
        enc.digest_hex()
    }
}

/// 6. Frozen wire schema: `trajectory_atif.v1` (`ATIF-v1.7` + quiescent-boundary CoW + O94 durability marker)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtifStepV1 {
    pub step_id: u64,
    pub actor: String,
    pub raw_message: String,
    #[serde(default)]
    pub message_edits: Vec<String>,
    pub policy_decision_digest: String,
    pub quiescent_cow_root_blake3: String,
    pub sensitivity: SensitivityZone,
    #[serde(default)]
    pub redacted: bool,
    pub timestamp_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrajectoryAtifV1 {
    pub schema_version: String,
    pub atif_version: String,
    pub trajectory_id: String,
    pub prompt_template_blake3: String,
    pub writer_records: Vec<String>,
    pub max_sensitivity: SensitivityZone,
    pub outcome_grounded_durable: bool,
    pub logbook_index_bytes: usize,
    pub steps: Vec<AtifStepV1>,
    pub final_cow_root_blake3: String,
    pub trajectory_digest_blake3: String,
}

impl TrajectoryAtifV1 {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != SCHEMA_TRAJECTORY_ATIF_V1 {
            return Err(ContractError::UnsupportedSchemaVersion {
                expected: SCHEMA_TRAJECTORY_ATIF_V1.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        if self.atif_version != ATIF_SPEC_VERSION {
            return Err(ContractError::UnsupportedAtifVersion {
                expected: ATIF_SPEC_VERSION.to_string(),
                actual: self.atif_version.clone(),
            });
        }
        if self.logbook_index_bytes > MAX_LOGBOOK_INDEX_BYTES {
            return Err(ContractError::LogbookIndexCapExceeded {
                actual: self.logbook_index_bytes,
                limit: MAX_LOGBOOK_INDEX_BYTES,
            });
        }
        if self.steps.is_empty() {
            return Err(ContractError::InvalidField(
                "empty trajectory steps rejected".to_string(),
            ));
        }
        if !self.outcome_grounded_durable {
            return Err(ContractError::InvalidField(
                "trajectory must be outcome_grounded_durable".to_string(),
            ));
        }
        let step_zones: Vec<SensitivityZone> = self.steps.iter().map(|s| s.sensitivity).collect();
        SensitivityZone::check_distillation_output(&step_zones, self.max_sensitivity)?;

        let expected = self.compute_digest_hex();
        if self.trajectory_digest_blake3 != expected {
            return Err(ContractError::InvalidField(format!(
                "trajectory_digest_blake3 mismatch: expected {expected}, got {}",
                self.trajectory_digest_blake3
            )));
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ContractError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|e| ContractError::InvalidJson(e.to_string()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn compute_digest_hex(&self) -> String {
        let mut enc = CanonicalEncoder::new(b"thesmos.trajectory_atif.v1");
        enc.write_str(&self.schema_version);
        enc.write_str(&self.atif_version);
        enc.write_str(&self.trajectory_id);
        enc.write_str(&self.prompt_template_blake3);
        enc.write_u32(self.writer_records.len() as u32);
        for rec in &self.writer_records {
            enc.write_str(rec);
        }
        enc.write_u8(self.max_sensitivity as u8);
        enc.write_bool(self.outcome_grounded_durable);
        enc.write_u64(self.logbook_index_bytes as u64);
        enc.write_u32(self.steps.len() as u32);
        for s in &self.steps {
            enc.write_u64(s.step_id);
            enc.write_str(&s.actor);
            enc.write_str(&s.raw_message);
            enc.write_u32(s.message_edits.len() as u32);
            for edit in &s.message_edits {
                enc.write_str(edit);
            }
            enc.write_str(&s.policy_decision_digest);
            enc.write_str(&s.quiescent_cow_root_blake3);
            enc.write_u8(s.sensitivity as u8);
            enc.write_bool(s.redacted);
            enc.write_u64(s.timestamp_unix);
        }
        enc.write_str(&self.final_cow_root_blake3);
        enc.digest_hex()
    }
}

/// O62 deterministic introspection schema: `thesmos.policy_describe.v1`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDescribeV1 {
    pub schema_version: String,
    pub engine: String,
    pub policy_source_blake3: String,
    pub policies: Vec<PolicyDescribeRuleV1>,
    pub mediation_hooks: Vec<HookDeclarationV1>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDescribeRuleV1 {
    pub id: String,
    pub event: String,
    pub effect: RuleEffect,
    pub fail_mode: String,
    pub runtimes: Vec<String>,
    pub matchers: Vec<String>,
    pub invariant_ids: Vec<String>,
    pub min_trust_tier: TrustTier,
    pub max_sensitivity: SensitivityZone,
    pub summary: String,
}

/// HarnessTax per-call token cost decomposition sample (`arXiv:2612.05657`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessTaxCallSampleV1 {
    pub call_index: u64,
    pub prefix_instructions_tokens: u64,
    pub used_tool_schema_tokens: u64,
    pub unused_tool_schema_tokens: u64,
    pub accumulated_tool_output_tokens: u64,
    pub new_output_tokens: u64,
    pub subagent_overhead_tokens: u64,
}

/// Aggregated HarnessTax efficiency report across a session or benchmark run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessTaxReportV1 {
    pub schema_version: String,
    pub total_calls: u64,
    pub total_tokens: u64,
    pub prefix_instructions_tokens: u64,
    pub used_tool_schema_tokens: u64,
    pub unused_tool_schema_tokens: u64,
    pub accumulated_tool_output_tokens: u64,
    pub new_output_tokens: u64,
    pub subagent_overhead_tokens: u64,
    pub unused_schema_share: f64,
    pub rebilled_output_share: f64,
    pub prefix_overhead_share: f64,
    pub harness_tax_multiplier: f64,
}

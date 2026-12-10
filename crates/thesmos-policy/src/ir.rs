#![forbid(unsafe_code)]

use std::time::Instant;

use serde::{Deserialize, Serialize};
use thesmos_contracts::{
    CanonicalEncoder, CapabilityGrantV1, DecisionOutcome, DecisionReceiptV1, PolicyBundleV1,
    PolicyDescribeRuleV1, PolicyDescribeV1, RuleEffect, SCHEMA_DECISION_RECEIPT_V1,
    SCHEMA_POLICY_DESCRIBE_V1, SensitivityZone, TrustTier,
};

use crate::effects::{MediationEffect, MediationStage, fold_effects, validate_hook_declarations};
use crate::error::PolicyError;
use crate::path::{CanonicalPosixPath, glob_match_bytes};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequest {
    pub request_id: String,
    pub event: String,
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub trust_tier: TrustTier,
    pub sensitivity: SensitivityZone,
    #[serde(default)]
    pub symlink_escape_marker: bool,
    #[serde(default)]
    pub grant: Option<CapabilityGrantV1>,
    #[serde(default)]
    pub now_unix: u64,
}

impl ActionRequest {
    pub fn digest_hex(&self) -> String {
        let mut enc = CanonicalEncoder::new(b"thesmos.action_request.v1");
        enc.write_str(&self.request_id);
        enc.write_str(&self.event);
        enc.write_str(&self.principal);
        enc.write_str(&self.action);
        enc.write_str(&self.resource);
        enc.write_u8(self.trust_tier as u8);
        enc.write_u8(self.sensitivity as u8);
        enc.write_bool(self.symlink_escape_marker);
        enc.write_u64(self.now_unix);
        enc.digest_hex()
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    id: String,
    effect: RuleEffect,
    event: Vec<u8>,
    principal_pattern: Vec<u8>,
    action_pattern: Vec<u8>,
    resource_pattern: Vec<u8>,
    min_trust_tier: TrustTier,
    max_sensitivity: SensitivityZone,
    require_grant: bool,
}

/// Loop-free flat `PolicyIR` DAG compiled from `PolicyBundleV1`, evaluating in `< 50 us`.
#[derive(Debug, Clone)]
pub struct PolicyIr {
    bundle: PolicyBundleV1,
    bundle_digest_blake3: String,
    forbid_rules: Vec<CompiledRule>,
    permit_rules: Vec<CompiledRule>,
}

impl PolicyIr {
    pub fn compile(bundle: PolicyBundleV1) -> Result<Self, PolicyError> {
        bundle.validate()?;
        validate_hook_declarations(&bundle.hooks)?;

        let bundle_digest_blake3 = bundle.canonical_digest_hex()?;

        let mut forbid_rules = Vec::new();
        let mut permit_rules = Vec::new();

        let mut sorted_rules = bundle.rules.clone();
        sorted_rules.sort_by(|a, b| a.id.cmp(&b.id));

        for rule in sorted_rules {
            let compiled = CompiledRule {
                id: rule.id,
                effect: rule.effect,
                event: rule.event.into_bytes(),
                principal_pattern: rule.principal_pattern.into_bytes(),
                action_pattern: rule.action_pattern.into_bytes(),
                resource_pattern: rule.resource_pattern.into_bytes(),
                min_trust_tier: rule.min_trust_tier,
                max_sensitivity: rule.max_sensitivity,
                require_grant: rule.require_grant,
            };
            match compiled.effect {
                RuleEffect::Forbid => forbid_rules.push(compiled),
                RuleEffect::Permit => permit_rules.push(compiled),
            }
        }

        Ok(Self {
            bundle,
            bundle_digest_blake3,
            forbid_rules,
            permit_rules,
        })
    }

    pub fn bundle_digest_blake3(&self) -> &str {
        &self.bundle_digest_blake3
    }

    pub fn bundle(&self) -> &PolicyBundleV1 {
        &self.bundle
    }

    /// Evaluates an `ActionRequest` deterministically (fail-closed deny-by-default, deny-overrides-allow).
    /// When `hook_effects` is empty, skips effect-fold allocation completely (`0.000 ms` overhead).
    pub fn evaluate(&self, req: &ActionRequest) -> DecisionReceiptV1 {
        self.evaluate_with_hooks(req, MediationStage::Send, &[])
    }

    pub fn evaluate_with_hooks(
        &self,
        req: &ActionRequest,
        stage: MediationStage,
        hook_effects: &[MediationEffect],
    ) -> DecisionReceiptV1 {
        let t0 = Instant::now();
        let action_digest = req.digest_hex();

        let (base_decision, matched_ids, reason, items_checked) = self.eval_core(req);

        let (final_decision, final_reason) = if hook_effects.is_empty() {
            (base_decision, reason)
        } else {
            match fold_effects(stage, base_decision, hook_effects) {
                Ok(folded) => {
                    let msg = if let Some((code, detail)) = folded.abort_detail {
                        format!("aborted by hook ({code}): {detail}")
                    } else {
                        reason
                    };
                    (folded.decision, msg)
                }
                Err(err) => (
                    DecisionOutcome::Abort,
                    format!("fail-closed hook fold error: {err}"),
                ),
            }
        };

        let elapsed_us = t0.elapsed().as_micros() as u64;
        let mut receipt = DecisionReceiptV1 {
            schema_version: SCHEMA_DECISION_RECEIPT_V1.to_string(),
            receipt_id: format!("rcpt-{}", req.request_id),
            bundle_digest_blake3: self.bundle_digest_blake3.clone(),
            action_digest_blake3: action_digest,
            decision: final_decision,
            matched_rule_ids: matched_ids,
            reason: final_reason,
            trust_tier: req.trust_tier,
            sensitivity: req.sensitivity,
            eval_duration_us: elapsed_us,
            items_checked,
            timestamp_unix: req.now_unix,
            receipt_digest_blake3: String::new(),
        };
        receipt.receipt_digest_blake3 = receipt.compute_digest_hex();
        receipt
    }

    fn eval_core(&self, req: &ActionRequest) -> (DecisionOutcome, Vec<String>, String, u64) {
        if req.symlink_escape_marker {
            return (
                DecisionOutcome::Deny,
                vec![],
                "path rejected: symlink escape marker set".to_string(),
                1,
            );
        }

        let canonical_path = match CanonicalPosixPath::parse_raw(req.resource.as_bytes()) {
            Ok(p) => p,
            Err(err) => {
                return (DecisionOutcome::Deny, vec![], err.to_string(), 1);
            }
        };

        let mut items_checked: u64 = 1;
        let mut matched_forbids = Vec::new();

        for rule in &self.forbid_rules {
            items_checked += 1;
            if rule_matches_target(rule, req, canonical_path.as_bytes()) {
                matched_forbids.push(rule.id.clone());
            }
        }
        if !matched_forbids.is_empty() {
            return (
                DecisionOutcome::Deny,
                matched_forbids,
                "explicit forbid rule matched (deny-overrides-allow)".to_string(),
                items_checked,
            );
        }

        let mut matched_permits = Vec::new();
        let mut escalation_reason: Option<String> = None;

        for rule in &self.permit_rules {
            items_checked += 1;
            if !rule_matches_target(rule, req, canonical_path.as_bytes()) {
                continue;
            }
            if req.sensitivity > rule.max_sensitivity {
                escalation_reason = Some(format!(
                    "sensitivity {} exceeds rule '{}' ceiling {}",
                    req.sensitivity.as_str(),
                    rule.id,
                    rule.max_sensitivity.as_str()
                ));
                continue;
            }
            if req.trust_tier < rule.min_trust_tier {
                escalation_reason = Some(format!(
                    "trust_tier {} below rule '{}' minimum {}",
                    req.trust_tier.as_str(),
                    rule.id,
                    rule.min_trust_tier.as_str()
                ));
                continue;
            }
            if rule.require_grant {
                match verify_grant_for_request(req, &canonical_path) {
                    Ok(()) => matched_permits.push(rule.id.clone()),
                    Err(msg) => escalation_reason = Some(msg),
                }
            } else {
                matched_permits.push(rule.id.clone());
            }
        }

        if !matched_permits.is_empty() {
            return (
                DecisionOutcome::Allow,
                matched_permits,
                "explicit permit rule matched".to_string(),
                items_checked,
            );
        }

        if let Some(reason) = escalation_reason {
            return (DecisionOutcome::Deny, vec![], reason, items_checked);
        }

        (
            DecisionOutcome::Deny,
            vec![],
            "fail-closed deny-by-default: no permit rule matched".to_string(),
            items_checked,
        )
    }

    /// Deterministic O62 `thesmos.policy_describe.v1` introspection projection.
    pub fn describe(&self) -> PolicyDescribeV1 {
        let mut policies: Vec<PolicyDescribeRuleV1> = self
            .bundle
            .rules
            .iter()
            .map(|r| {
                let mut runtimes = r.runtimes.clone();
                runtimes.sort();
                let mut invariants = r.invariant_ids.clone();
                invariants.sort();
                let matchers = vec![
                    format!("principal:{}", r.principal_pattern),
                    format!("action:{}", r.action_pattern),
                    format!("resource:{}", r.resource_pattern),
                ];
                PolicyDescribeRuleV1 {
                    id: r.id.clone(),
                    event: r.event.clone(),
                    effect: r.effect,
                    fail_mode: "closed".to_string(),
                    runtimes,
                    matchers,
                    invariant_ids: invariants,
                    min_trust_tier: r.min_trust_tier,
                    max_sensitivity: r.max_sensitivity,
                    summary: r.summary.clone(),
                }
            })
            .collect();
        policies.sort_by(|a, b| a.id.cmp(&b.id));

        let mut hooks = self.bundle.hooks.clone();
        hooks.sort_by(|a, b| a.hook_id.cmp(&b.hook_id));

        PolicyDescribeV1 {
            schema_version: SCHEMA_POLICY_DESCRIBE_V1.to_string(),
            engine: "thesmos-policy-ir-v1".to_string(),
            policy_source_blake3: self.bundle_digest_blake3.clone(),
            policies,
            mediation_hooks: hooks,
        }
    }
}

fn rule_matches_target(rule: &CompiledRule, req: &ActionRequest, canonical_path: &[u8]) -> bool {
    glob_match_bytes(&rule.event, req.event.as_bytes())
        && glob_match_bytes(&rule.principal_pattern, req.principal.as_bytes())
        && glob_match_bytes(&rule.action_pattern, req.action.as_bytes())
        && glob_match_bytes(&rule.resource_pattern, canonical_path)
}

fn verify_grant_for_request(
    req: &ActionRequest,
    canonical_path: &CanonicalPosixPath,
) -> Result<(), String> {
    let grant = req
        .grant
        .as_ref()
        .ok_or_else(|| "capability grant required but missing".to_string())?;
    grant
        .validate()
        .map_err(|e| format!("invalid capability grant: {e}"))?;
    if grant.subject != req.principal && grant.subject != "*" {
        return Err(format!(
            "grant subject '{}' does not match principal '{}'",
            grant.subject, req.principal
        ));
    }
    if grant.max_uses == 0 {
        return Err("capability grant exhausted (max_uses == 0)".to_string());
    }
    if req.now_unix > grant.expires_at_unix {
        return Err("capability grant expired".to_string());
    }
    if req.sensitivity > grant.max_sensitivity {
        return Err("request sensitivity exceeds grant ceiling".to_string());
    }
    if req.trust_tier > grant.max_trust_tier {
        return Err("request trust_tier exceeds grant ceiling".to_string());
    }
    let action_ok = grant
        .allowed_actions
        .iter()
        .any(|a| glob_match_bytes(a.as_bytes(), req.action.as_bytes()));
    if !action_ok {
        return Err(format!("action '{}' not covered by grant", req.action));
    }
    let mut path_ok = false;
    for raw_prefix in &grant.allowed_path_prefixes {
        if let Ok(prefix) = CanonicalPosixPath::parse_raw(raw_prefix.as_bytes())
            && canonical_path.matches_prefix(&prefix)
        {
            path_ok = true;
            break;
        }
    }
    if !path_ok {
        return Err("resource path outside grant allowed_path_prefixes".to_string());
    }
    Ok(())
}

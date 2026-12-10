#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thesmos_contracts::{
    CanonicalEncoder, CapabilityGrantV1, DecisionOutcome, DecisionReceiptV1, PolicyBundleV1,
    PolicyDescribeRuleV1, PolicyDescribeV1, RuleEffect, SCHEMA_DECISION_RECEIPT_V1,
    SCHEMA_POLICY_DESCRIBE_V1, SensitivityZone, TrustTier,
};

use crate::effects::{MediationEffect, MediationStage, fold_effects, validate_hook_declarations};
use crate::error::PolicyError;
use crate::grants::{GrantUsageStore, verify_grant_signature};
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
        if let Some(ref grant) = self.grant {
            enc.write_bool(true);
            enc.write_bytes(&grant.signing_bytes());
            enc.write_str(grant.signature_hex.as_deref().unwrap_or(""));
        } else {
            enc.write_bool(false);
        }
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
    trusted_grant_issuers: BTreeSet<String>,
    forbid_rules: Vec<CompiledRule>,
    permit_rules: Vec<CompiledRule>,
}

impl PolicyIr {
    pub fn compile(bundle: PolicyBundleV1) -> Result<Self, PolicyError> {
        bundle.validate()?;
        validate_hook_declarations(&bundle.hooks)?;

        let bundle_digest_blake3 = bundle.canonical_digest_hex()?;
        let trusted_grant_issuers = bundle.trusted_grant_issuers.clone();

        let mut forbid_rules = Vec::new();
        let mut permit_rules = Vec::new();

        let mut sorted_rules = bundle.rules.clone();
        sorted_rules.sort_by(|a, b| a.id.cmp(&b.id));

        for rule in sorted_rules {
            let normalized_resource = normalize_resource_pattern(&rule.resource_pattern);
            let compiled = CompiledRule {
                id: rule.id,
                effect: rule.effect,
                event: rule.event.into_bytes(),
                principal_pattern: rule.principal_pattern.into_bytes(),
                action_pattern: rule.action_pattern.into_bytes(),
                resource_pattern: normalized_resource.into_bytes(),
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
            trusted_grant_issuers,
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

    pub fn trusted_grant_issuers(&self) -> &BTreeSet<String> {
        &self.trusted_grant_issuers
    }

    /// Evaluates an `ActionRequest` deterministically (fail-closed deny-by-default, deny-overrides-allow).
    /// Requests that depend on a `require_grant` rule fail closed without a `GrantUsageStore`;
    /// call `evaluate_with_grants` to verify and consume capability grants.
    pub fn evaluate(&self, req: &ActionRequest) -> DecisionReceiptV1 {
        self.evaluate_with_hooks_and_grants(req, MediationStage::Send, &[], None, None)
    }

    pub fn evaluate_with_grants(
        &self,
        req: &ActionRequest,
        extra_trusted_issuers: Option<&BTreeSet<String>>,
        grant_store: Option<&mut GrantUsageStore>,
    ) -> DecisionReceiptV1 {
        self.evaluate_with_hooks_and_grants(
            req,
            MediationStage::Send,
            &[],
            extra_trusted_issuers,
            grant_store,
        )
    }

    pub fn evaluate_with_hooks(
        &self,
        req: &ActionRequest,
        stage: MediationStage,
        hook_effects: &[MediationEffect],
    ) -> DecisionReceiptV1 {
        self.evaluate_with_hooks_and_grants(req, stage, hook_effects, None, None)
    }

    pub fn evaluate_with_hooks_and_grants(
        &self,
        req: &ActionRequest,
        stage: MediationStage,
        hook_effects: &[MediationEffect],
        extra_trusted_issuers: Option<&BTreeSet<String>>,
        grant_store: Option<&mut GrantUsageStore>,
    ) -> DecisionReceiptV1 {
        let t0 = Instant::now();
        let evaluated_at_unix = mediator_now_unix();
        let action_digest = req.digest_hex();

        let (base_decision, matched_ids, reason, items_checked) =
            self.eval_core(req, evaluated_at_unix, extra_trusted_issuers, grant_store);

        let (final_decision, final_reason) = if hook_effects.is_empty() {
            (base_decision, reason)
        } else {
            match fold_effects(stage, base_decision, hook_effects) {
                Ok(folded) => {
                    let msg = if let Some((code, detail)) = folded.abort_detail {
                        format!("aborted by hook ({code}): {detail}")
                    } else if folded.decision != base_decision {
                        format!(
                            "decision modified by hook from {base_decision:?} to {:?} (base: {reason})",
                            folded.decision
                        )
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
            timestamp_unix: evaluated_at_unix,
            receipt_digest_blake3: String::new(),
        };
        receipt.receipt_digest_blake3 = receipt.compute_digest_hex();
        receipt
    }

    fn eval_core(
        &self,
        req: &ActionRequest,
        evaluated_at_unix: u64,
        extra_trusted_issuers: Option<&BTreeSet<String>>,
        grant_store: Option<&mut GrantUsageStore>,
    ) -> (DecisionOutcome, Vec<String>, String, u64) {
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

        let mut unconditional_permits = Vec::new();
        let mut grant_required_permits = Vec::new();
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
                grant_required_permits.push(rule.id.clone());
            } else {
                unconditional_permits.push(rule.id.clone());
            }
        }

        if !unconditional_permits.is_empty() {
            return (
                DecisionOutcome::Allow,
                unconditional_permits,
                "explicit permit rule matched".to_string(),
                items_checked,
            );
        }

        if !grant_required_permits.is_empty() {
            let effective_trusted: std::borrow::Cow<'_, BTreeSet<String>> =
                match extra_trusted_issuers {
                    None => std::borrow::Cow::Borrowed(&self.trusted_grant_issuers),
                    Some(extra) if extra.is_empty() => {
                        std::borrow::Cow::Borrowed(&self.trusted_grant_issuers)
                    }
                    Some(extra) => {
                        let mut merged = self.trusted_grant_issuers.clone();
                        merged.extend(extra.iter().cloned());
                        std::borrow::Cow::Owned(merged)
                    }
                };

            match verify_grant_for_request(
                req,
                evaluated_at_unix,
                &canonical_path,
                effective_trusted.as_ref(),
                grant_store,
            ) {
                Ok(()) => {
                    return (
                        DecisionOutcome::Allow,
                        grant_required_permits,
                        "explicit permit rule matched with verified capability grant".to_string(),
                        items_checked,
                    );
                }
                Err(msg) => {
                    escalation_reason = Some(msg);
                }
            }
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

fn normalize_resource_pattern(pattern: &str) -> String {
    if pattern == "*" || !pattern.starts_with('/') {
        return pattern.to_string();
    }
    let mut out = String::with_capacity(pattern.len());
    let mut prev_slash = false;
    for ch in pattern.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

fn rule_matches_target(rule: &CompiledRule, req: &ActionRequest, canonical_path: &[u8]) -> bool {
    glob_match_bytes(&rule.event, req.event.as_bytes())
        && glob_match_bytes(&rule.principal_pattern, req.principal.as_bytes())
        && glob_match_bytes(&rule.action_pattern, req.action.as_bytes())
        && glob_match_bytes(&rule.resource_pattern, canonical_path)
}

fn mediator_now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn verify_grant_for_request(
    req: &ActionRequest,
    effective_now_unix: u64,
    canonical_path: &CanonicalPosixPath,
    trusted_issuers: &BTreeSet<String>,
    grant_store: Option<&mut GrantUsageStore>,
) -> Result<(), String> {
    let grant = req
        .grant
        .as_ref()
        .ok_or_else(|| "capability grant required but missing".to_string())?;
    grant
        .validate()
        .map_err(|e| format!("invalid capability grant: {e}"))?;
    verify_grant_signature(grant, trusted_issuers)?;
    if grant.subject != req.principal && grant.subject != "*" {
        return Err(format!(
            "grant subject '{}' does not match principal '{}'",
            grant.subject, req.principal
        ));
    }
    if grant.max_uses == 0 {
        return Err("capability grant exhausted (max_uses == 0)".to_string());
    }
    if effective_now_unix == 0 || effective_now_unix > grant.expires_at_unix {
        return Err("capability grant expired".to_string());
    }
    if (req.action.starts_with("outward.") || req.action.starts_with("net."))
        && !grant.outward_allowed
    {
        return Err("capability grant does not permit outward/network actions".to_string());
    }
    if (req.action.starts_with("money.") || req.action.starts_with("budget."))
        && !grant.money_allowed
    {
        return Err("capability grant does not permit money/budget actions".to_string());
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
    let store = grant_store.ok_or_else(|| {
        "grant usage store required to enforce single-use max_uses".to_string()
    })?;
    store
        .check_and_consume(grant, effective_now_unix)
        .map_err(|e| e.to_string())?;
    Ok(())
}

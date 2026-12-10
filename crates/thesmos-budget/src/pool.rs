#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thesmos_contracts::{
    BudgetLedgerEntryV1, BudgetOpV1, BudgetPoolInitConfigV1, CapabilityGrantV1, ContractError,
    MartingaleSnapshotV1, SCHEMA_BUDGET_LEDGER_V1, TrustTier, ZERO_HASH_HEX, hex_to_bytes,
    to_canonical_json,
};

use crate::error::BudgetError;
use crate::martingale::{MartingaleStepOutcome, VilleMartingale};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolConfig {
    pub pool_id: String,
    pub parent_pool_id: Option<String>,
    pub cap_microusd: u64,
    pub cap_calls: u64,
    pub cap_tokens: u64,
    pub can_report_cost: bool,
    pub initial_trust_tier: TrustTier,
    pub outward_or_money_or_zone_c: bool,
    pub p0: f64,
    pub alpha: f64,
}

#[derive(Debug, Clone)]
pub struct PoolState {
    pub config: PoolConfig,
    pub spent_microusd: u64,
    pub spent_calls: u64,
    pub spent_tokens: u64,
    pub reserved_microusd: u64,
    pub reserved_calls: u64,
    pub reserved_tokens: u64,
    pub martingale: VilleMartingale,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveLease {
    pub lease_id: String,
    pub pool_id: String,
    pub lease_epoch: u64,
    pub est_microusd: u64,
    pub est_calls: u64,
    pub est_tokens: u64,
}

#[derive(Debug)]
struct AppendEntryParams<'a> {
    pool_id: &'a str,
    parent_pool_id: Option<String>,
    lease_id: String,
    lease_epoch: u64,
    op: BudgetOpV1,
    amount_microusd: u64,
    calls: u64,
    tokens: u64,
    trust_tier_after: Option<TrustTier>,
    martingale_wealth: Option<f64>,
    init_config: Option<BudgetPoolInitConfigV1>,
    martingale_state: Option<MartingaleSnapshotV1>,
    timestamp_unix: u64,
}

/// Two-tier WAL-backed hierarchical `BudgetPool` with atomic write-before-exec reservations,
/// `lease_epoch` fencing, crash recovery, and demotion-only Ville martingale supervision.
#[derive(Debug)]
pub struct BudgetPoolManager {
    wal_path: PathBuf,
    pools: BTreeMap<String, PoolState>,
    active_leases: BTreeMap<String, ActiveLease>,
    seen_leases: BTreeSet<String>,
    consumed_grants: BTreeMap<String, u32>,
    last_seq: u64,
    last_hash: String,
    next_epoch: u64,
}

impl BudgetPoolManager {
    pub fn open_or_create(wal_path: impl AsRef<Path>) -> Result<Self, BudgetError> {
        let wal_path = wal_path.as_ref().to_path_buf();
        if let Some(parent) = wal_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut mgr = Self {
            wal_path: wal_path.clone(),
            pools: BTreeMap::new(),
            active_leases: BTreeMap::new(),
            seen_leases: BTreeSet::new(),
            consumed_grants: BTreeMap::new(),
            last_seq: 0,
            last_hash: ZERO_HASH_HEX.to_string(),
            next_epoch: 1,
        };
        if wal_path.exists() {
            mgr.recover_from_wal()?;
        }
        Ok(mgr)
    }

    pub fn create_pool(
        &mut self,
        config: PoolConfig,
        now_unix: u64,
    ) -> Result<BudgetLedgerEntryV1, BudgetError> {
        if self.pools.contains_key(&config.pool_id) {
            return Err(BudgetError::PoolAlreadyExists(config.pool_id));
        }
        if let Some(ref parent) = config.parent_pool_id
            && !self.pools.contains_key(parent)
        {
            return Err(BudgetError::PoolNotFound(parent.clone()));
        }
        let martingale = VilleMartingale::new(
            config.p0,
            config.alpha,
            config.initial_trust_tier,
            config.outward_or_money_or_zone_c,
        )?;
        let tier = martingale.trust_tier();
        let init_config = BudgetPoolInitConfigV1 {
            can_report_cost: config.can_report_cost,
            outward_or_money_or_zone_c: config.outward_or_money_or_zone_c,
            p0: config.p0,
            alpha: config.alpha,
            max_allowed_tier: martingale.max_allowed_tier(),
        };
        let entry = self.append_entry(AppendEntryParams {
            pool_id: &config.pool_id,
            parent_pool_id: config.parent_pool_id.clone(),
            lease_id: format!("init-{}", config.pool_id),
            lease_epoch: 0,
            op: BudgetOpV1::InitPool,
            amount_microusd: config.cap_microusd,
            calls: config.cap_calls,
            tokens: config.cap_tokens,
            trust_tier_after: Some(tier),
            martingale_wealth: Some(1.0),
            init_config: Some(init_config),
            martingale_state: Some(martingale.snapshot()),
            timestamp_unix: now_unix,
        })?;
        self.pools.insert(
            config.pool_id.clone(),
            PoolState {
                config,
                spent_microusd: 0,
                spent_calls: 0,
                spent_tokens: 0,
                reserved_microusd: 0,
                reserved_calls: 0,
                reserved_tokens: 0,
                martingale,
            },
        );
        Ok(entry)
    }

    /// Phase 1: Atomically checks ancestry headroom and writes a durable WAL reservation BEFORE action execution.
    pub fn reserve(
        &mut self,
        pool_id: &str,
        lease_id: &str,
        est_microusd: u64,
        est_calls: u64,
        est_tokens: u64,
        now_unix: u64,
    ) -> Result<ActiveLease, BudgetError> {
        if self.seen_leases.contains(lease_id) {
            return Err(BudgetError::DoubleSpendRejected(lease_id.to_string()));
        }
        let ancestry = self.ancestry_chain(pool_id)?;
        for anc_id in &ancestry {
            let state = self
                .pools
                .get(anc_id)
                .ok_or_else(|| BudgetError::PoolNotFound(anc_id.clone()))?;
            if state.config.cap_microusd > 0 && !state.config.can_report_cost {
                return Err(BudgetError::PricingUnavailable(anc_id.clone()));
            }
            if state.spent_microusd.saturating_add(state.reserved_microusd).saturating_add(est_microusd)
                > state.config.cap_microusd
            {
                return Err(BudgetError::BudgetExhausted {
                    pool_id: anc_id.clone(),
                    detail: "microusd cap exceeded".to_string(),
                });
            }
            if state.spent_calls.saturating_add(state.reserved_calls).saturating_add(est_calls)
                > state.config.cap_calls
            {
                return Err(BudgetError::BudgetExhausted {
                    pool_id: anc_id.clone(),
                    detail: "calls cap exceeded".to_string(),
                });
            }
            if state.spent_tokens.saturating_add(state.reserved_tokens).saturating_add(est_tokens)
                > state.config.cap_tokens
            {
                return Err(BudgetError::BudgetExhausted {
                    pool_id: anc_id.clone(),
                    detail: "tokens cap exceeded".to_string(),
                });
            }
        }

        let epoch = self.next_epoch;
        self.next_epoch += 1;
        let parent_id = self
            .pools
            .get(pool_id)
            .and_then(|p| p.config.parent_pool_id.clone());

        self.append_entry(AppendEntryParams {
            pool_id,
            parent_pool_id: parent_id,
            lease_id: lease_id.to_string(),
            lease_epoch: epoch,
            op: BudgetOpV1::Reserve,
            amount_microusd: est_microusd,
            calls: est_calls,
            tokens: est_tokens,
            trust_tier_after: None,
            martingale_wealth: None,
            init_config: None,
            martingale_state: None,
            timestamp_unix: now_unix,
        })?;

        for anc_id in &ancestry {
            if let Some(state) = self.pools.get_mut(anc_id) {
                state.reserved_microusd =
                    state.reserved_microusd.checked_add(est_microusd).ok_or_else(|| {
                        BudgetError::BudgetExhausted {
                            pool_id: anc_id.clone(),
                            detail: "reserved_microusd overflow".to_string(),
                        }
                    })?;
                state.reserved_calls =
                    state.reserved_calls.checked_add(est_calls).ok_or_else(|| {
                        BudgetError::BudgetExhausted {
                            pool_id: anc_id.clone(),
                            detail: "reserved_calls overflow".to_string(),
                        }
                    })?;
                state.reserved_tokens =
                    state.reserved_tokens.checked_add(est_tokens).ok_or_else(|| {
                        BudgetError::BudgetExhausted {
                            pool_id: anc_id.clone(),
                            detail: "reserved_tokens overflow".to_string(),
                        }
                    })?;
            }
        }

        let lease = ActiveLease {
            lease_id: lease_id.to_string(),
            pool_id: pool_id.to_string(),
            lease_epoch: epoch,
            est_microusd,
            est_calls,
            est_tokens,
        };
        self.seen_leases.insert(lease_id.to_string());
        self.active_leases.insert(lease_id.to_string(), lease.clone());
        Ok(lease)
    }

    /// Phase 2: Settles an active lease with `lease_epoch` fencing, swapping reserved -> spent durably.
    pub fn settle(
        &mut self,
        lease_id: &str,
        lease_epoch: u64,
        actual_microusd: u64,
        actual_calls: u64,
        actual_tokens: u64,
        now_unix: u64,
    ) -> Result<BudgetLedgerEntryV1, BudgetError> {
        let lease = self
            .active_leases
            .get(lease_id)
            .cloned()
            .ok_or_else(|| BudgetError::DoubleSpendRejected(lease_id.to_string()))?;

        if lease.lease_epoch != lease_epoch {
            return Err(BudgetError::LeaseFenced {
                lease_id: lease_id.to_string(),
                expected: lease.lease_epoch,
                actual: lease_epoch,
            });
        }

        let ancestry = self.ancestry_chain(&lease.pool_id)?;
        for anc_id in &ancestry {
            let state = self
                .pools
                .get(anc_id)
                .ok_or_else(|| BudgetError::PoolNotFound(anc_id.clone()))?;
            if state.config.cap_microusd > 0 && !state.config.can_report_cost {
                return Err(BudgetError::PricingUnavailable(anc_id.clone()));
            }
            let next_spent_usd = state.spent_microusd.saturating_add(actual_microusd);
            let next_res_usd = state.reserved_microusd.saturating_sub(lease.est_microusd);
            if next_spent_usd.saturating_add(next_res_usd) > state.config.cap_microusd {
                return Err(BudgetError::BudgetExhausted {
                    pool_id: anc_id.clone(),
                    detail: "actual microusd exceeds cap".to_string(),
                });
            }
            let next_spent_calls = state.spent_calls.saturating_add(actual_calls);
            let next_res_calls = state.reserved_calls.saturating_sub(lease.est_calls);
            if next_spent_calls.saturating_add(next_res_calls) > state.config.cap_calls {
                return Err(BudgetError::BudgetExhausted {
                    pool_id: anc_id.clone(),
                    detail: "actual calls exceeds cap".to_string(),
                });
            }
            let next_spent_tokens = state.spent_tokens.saturating_add(actual_tokens);
            let next_res_tokens = state.reserved_tokens.saturating_sub(lease.est_tokens);
            if next_spent_tokens.saturating_add(next_res_tokens) > state.config.cap_tokens {
                return Err(BudgetError::BudgetExhausted {
                    pool_id: anc_id.clone(),
                    detail: "actual tokens exceeds cap".to_string(),
                });
            }
        }

        let parent_id = self
            .pools
            .get(&lease.pool_id)
            .and_then(|p| p.config.parent_pool_id.clone());

        let entry = self.append_entry(AppendEntryParams {
            pool_id: &lease.pool_id,
            parent_pool_id: parent_id,
            lease_id: lease_id.to_string(),
            lease_epoch,
            op: BudgetOpV1::Settle,
            amount_microusd: actual_microusd,
            calls: actual_calls,
            tokens: actual_tokens,
            trust_tier_after: None,
            martingale_wealth: None,
            init_config: None,
            martingale_state: None,
            timestamp_unix: now_unix,
        })?;

        for anc_id in &ancestry {
            if let Some(state) = self.pools.get_mut(anc_id) {
                state.reserved_microusd = state.reserved_microusd.saturating_sub(lease.est_microusd);
                state.reserved_calls = state.reserved_calls.saturating_sub(lease.est_calls);
                state.reserved_tokens = state.reserved_tokens.saturating_sub(lease.est_tokens);
                state.spent_microusd =
                    state.spent_microusd.checked_add(actual_microusd).ok_or_else(|| {
                        BudgetError::BudgetExhausted {
                            pool_id: anc_id.clone(),
                            detail: "spent_microusd overflow".to_string(),
                        }
                    })?;
                state.spent_calls =
                    state.spent_calls.checked_add(actual_calls).ok_or_else(|| {
                        BudgetError::BudgetExhausted {
                            pool_id: anc_id.clone(),
                            detail: "spent_calls overflow".to_string(),
                        }
                    })?;
                state.spent_tokens =
                    state.spent_tokens.checked_add(actual_tokens).ok_or_else(|| {
                        BudgetError::BudgetExhausted {
                            pool_id: anc_id.clone(),
                            detail: "spent_tokens overflow".to_string(),
                        }
                    })?;
            }
        }
        self.active_leases.remove(lease_id);
        Ok(entry)
    }

    /// Cleanly releases an active lease with `lease_epoch` fencing, returning reserved capacity without spend.
    pub fn release(
        &mut self,
        lease_id: &str,
        lease_epoch: u64,
        now_unix: u64,
    ) -> Result<BudgetLedgerEntryV1, BudgetError> {
        let lease = self
            .active_leases
            .get(lease_id)
            .cloned()
            .ok_or_else(|| BudgetError::DoubleSpendRejected(lease_id.to_string()))?;

        if lease.lease_epoch != lease_epoch {
            return Err(BudgetError::LeaseFenced {
                lease_id: lease_id.to_string(),
                expected: lease.lease_epoch,
                actual: lease_epoch,
            });
        }

        let ancestry = self.ancestry_chain(&lease.pool_id)?;
        let parent_id = self
            .pools
            .get(&lease.pool_id)
            .and_then(|p| p.config.parent_pool_id.clone());

        let entry = self.append_entry(AppendEntryParams {
            pool_id: &lease.pool_id,
            parent_pool_id: parent_id,
            lease_id: lease_id.to_string(),
            lease_epoch,
            op: BudgetOpV1::Release,
            amount_microusd: lease.est_microusd,
            calls: lease.est_calls,
            tokens: lease.est_tokens,
            trust_tier_after: None,
            martingale_wealth: None,
            init_config: None,
            martingale_state: None,
            timestamp_unix: now_unix,
        })?;

        for anc_id in &ancestry {
            if let Some(state) = self.pools.get_mut(anc_id) {
                state.reserved_microusd = state.reserved_microusd.saturating_sub(lease.est_microusd);
                state.reserved_calls = state.reserved_calls.saturating_sub(lease.est_calls);
                state.reserved_tokens = state.reserved_tokens.saturating_sub(lease.est_tokens);
            }
        }
        self.active_leases.remove(lease_id);
        Ok(entry)
    }

    /// Feeds an execution outcome into the demotion-only Ville martingale and persists state to WAL.
    pub fn observe_trust_outcome(
        &mut self,
        pool_id: &str,
        violation: bool,
        now_unix: u64,
    ) -> Result<MartingaleStepOutcome, BudgetError> {
        let (outcome, parent_id, snapshot) = {
            let state = self
                .pools
                .get_mut(pool_id)
                .ok_or_else(|| BudgetError::PoolNotFound(pool_id.to_string()))?;
            let out = state.martingale.observe(violation);
            (out, state.config.parent_pool_id.clone(), state.martingale.snapshot())
        };
        let (op, lease_id) = if outcome.demoted {
            (BudgetOpV1::DemoteTrust, format!("demote-{}", self.last_seq + 1))
        } else {
            (BudgetOpV1::ObserveOutcome, format!("obs-{}", self.last_seq + 1))
        };
        self.append_entry(AppendEntryParams {
            pool_id,
            parent_pool_id: parent_id,
            lease_id,
            lease_epoch: self.next_epoch,
            op,
            amount_microusd: 0,
            calls: 0,
            tokens: 0,
            trust_tier_after: Some(outcome.trust_tier),
            martingale_wealth: Some(outcome.wealth),
            init_config: None,
            martingale_state: Some(snapshot),
            timestamp_unix: now_unix,
        })?;
        Ok(outcome)
    }

    /// The ONLY upward trust transition: requires a valid Ed25519 human-signed `CapabilityGrantV1`.
    pub fn promote_with_human_grant(
        &mut self,
        pool_id: &str,
        grant: &CapabilityGrantV1,
        human_pubkey: &[u8; 32],
        now_unix: u64,
    ) -> Result<TrustTier, BudgetError> {
        grant.validate()?;
        if grant.subject != pool_id {
            return Err(BudgetError::PromotionDenied(format!(
                "grant subject '{}' does not match pool_id '{pool_id}'",
                grant.subject
            )));
        }
        if grant.max_uses == 0 {
            return Err(BudgetError::PromotionDenied(
                "capability grant exhausted (max_uses == 0)".to_string(),
            ));
        }
        if now_unix > grant.expires_at_unix {
            return Err(BudgetError::PromotionDenied("grant expired".to_string()));
        }
        let used = self.consumed_grants.get(&grant.grant_id).copied().unwrap_or(0);
        if used >= grant.max_uses {
            return Err(BudgetError::PromotionDenied(format!(
                "capability grant '{}' already exhausted ({used}/{})",
                grant.grant_id, grant.max_uses
            )));
        }
        let sig_hex = grant.signature_hex.as_deref().ok_or_else(|| {
            BudgetError::PromotionDenied("missing Ed25519 human signature".to_string())
        })?;
        let sig_bytes = hex_to_bytes(sig_hex)?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            BudgetError::PromotionDenied("signature must be 64 bytes".to_string())
        })?;
        let verifying = VerifyingKey::from_bytes(human_pubkey).map_err(|_| {
            BudgetError::PromotionDenied("invalid human Ed25519 public key".to_string())
        })?;
        let sig = Signature::from_bytes(&sig_arr);
        verifying
            .verify(&grant.signing_bytes(), &sig)
            .map_err(|_| BudgetError::PromotionDenied("invalid Ed25519 signature".to_string()))?;

        let parent_id = {
            let state = self
                .pools
                .get(pool_id)
                .ok_or_else(|| BudgetError::PoolNotFound(pool_id.to_string()))?;
            if grant.max_trust_tier > state.martingale.max_allowed_tier() {
                return Err(BudgetError::PromotionDenied(format!(
                    "target tier {} exceeds structural ceiling {}",
                    grant.max_trust_tier.as_str(),
                    state.martingale.max_allowed_tier().as_str()
                )));
            }
            state.config.parent_pool_id.clone()
        };

        self.append_entry(AppendEntryParams {
            pool_id,
            parent_pool_id: parent_id,
            lease_id: grant.grant_id.clone(),
            lease_epoch: self.next_epoch,
            op: BudgetOpV1::HumanPromoteTrust,
            amount_microusd: 0,
            calls: 0,
            tokens: 0,
            trust_tier_after: Some(grant.max_trust_tier),
            martingale_wealth: Some(1.0),
            init_config: None,
            martingale_state: Some(MartingaleSnapshotV1 {
                step: 0,
                base_wealth: 1.0,
                cp_active_sum: 0.0,
                cp_residual: 1.0,
                demotion_count: self
                    .pools
                    .get(pool_id)
                    .map_or(0, |s| s.martingale.demotion_count()),
            }),
            timestamp_unix: now_unix,
        })?;

        let new_tier = self
            .pools
            .get_mut(pool_id)
            .ok_or_else(|| BudgetError::PoolNotFound(pool_id.to_string()))?
            .martingale
            .apply_verified_human_promotion(grant.max_trust_tier)?;
        *self.consumed_grants.entry(grant.grant_id.clone()).or_insert(0) += 1;
        Ok(new_tier)
    }

    pub fn pool(&self, pool_id: &str) -> Option<&PoolState> {
        self.pools.get(pool_id)
    }

    pub fn active_lease(&self, lease_id: &str) -> Option<&ActiveLease> {
        self.active_leases.get(lease_id)
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    fn ancestry_chain(&self, pool_id: &str) -> Result<Vec<String>, BudgetError> {
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        let mut cur = Some(pool_id.to_string());
        while let Some(id) = cur {
            if !visited.insert(id.clone()) {
                return Err(BudgetError::WalCorrupted {
                    seq: self.last_seq,
                    detail: format!("cyclic parent_pool_id detected at '{id}'"),
                });
            }
            let state = self
                .pools
                .get(&id)
                .ok_or_else(|| BudgetError::PoolNotFound(id.clone()))?;
            chain.push(id);
            cur = state.config.parent_pool_id.clone();
        }
        Ok(chain)
    }

    fn append_entry(
        &mut self,
        params: AppendEntryParams<'_>,
    ) -> Result<BudgetLedgerEntryV1, BudgetError> {
        let lock_path = self.wal_path.with_extension("lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        lock_file.lock()?;

        let seq = self.last_seq + 1;
        let mut entry = BudgetLedgerEntryV1 {
            schema_version: SCHEMA_BUDGET_LEDGER_V1.to_string(),
            seq,
            pool_id: params.pool_id.to_string(),
            parent_pool_id: params.parent_pool_id,
            lease_id: params.lease_id,
            lease_epoch: params.lease_epoch,
            op: params.op,
            amount_microusd: params.amount_microusd,
            calls: params.calls,
            tokens: params.tokens,
            trust_tier_after: params.trust_tier_after,
            martingale_wealth: params.martingale_wealth,
            init_config: params.init_config,
            martingale_state: params.martingale_state,
            prev_hash_blake3: self.last_hash.clone(),
            entry_hash_blake3: String::new(),
            timestamp_unix: params.timestamp_unix,
        };
        entry.entry_hash_blake3 = entry.compute_hash_hex();
        let line = to_canonical_json(&entry)?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)?;
        writeln!(file, "{line}")?;
        file.sync_all()?;
        drop(lock_file);

        self.last_seq = seq;
        self.last_hash = entry.entry_hash_blake3.clone();
        Ok(entry)
    }

    fn recover_from_wal(&mut self) -> Result<(), BudgetError> {
        let file = File::open(&self.wal_path)?;
        let reader = BufReader::new(file);
        let raw_lines: Vec<String> = reader.lines().collect::<Result<Vec<_>, _>>()?;

        let mut valid_lines: Vec<String> = Vec::with_capacity(raw_lines.len());
        let mut truncated_tail = false;

        for (idx, line) in raw_lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let is_last = idx + 1 == raw_lines.len();
            let entry = match BudgetLedgerEntryV1::from_json_str(trimmed) {
                Ok(e) => e,
                Err(ContractError::InvalidJson(_)) if is_last => {
                    // Cleanly truncate torn trailing frame from crash mid-write.
                    truncated_tail = true;
                    break;
                }
                Err(e) => {
                    return Err(BudgetError::WalCorrupted {
                        seq: self.last_seq + 1,
                        detail: e.to_string(),
                    });
                }
            };

            if entry.seq != self.last_seq + 1 {
                return Err(BudgetError::WalCorrupted {
                    seq: entry.seq,
                    detail: format!("expected seq {}, got {}", self.last_seq + 1, entry.seq),
                });
            }
            if entry.prev_hash_blake3 != self.last_hash {
                return Err(BudgetError::WalCorrupted {
                    seq: entry.seq,
                    detail: "prev_hash_blake3 chain broken".to_string(),
                });
            }

            self.apply_replayed_entry(&entry)?;
            self.last_seq = entry.seq;
            self.last_hash = entry.entry_hash_blake3;
            valid_lines.push(trimmed.to_string());
        }

        if truncated_tail {
            // Atomic write-rename rewrite excluding torn trailing frame.
            let tmp_path = self.wal_path.with_extension("wal.tmp");
            {
                let mut tmp = File::create(&tmp_path)?;
                for l in &valid_lines {
                    writeln!(tmp, "{l}")?;
                }
                tmp.sync_all()?;
            }
            fs::rename(&tmp_path, &self.wal_path)?;
        }

        Ok(())
    }

    fn apply_replayed_entry(&mut self, entry: &BudgetLedgerEntryV1) -> Result<(), BudgetError> {
        if entry.lease_epoch >= self.next_epoch {
            self.next_epoch = entry.lease_epoch + 1;
        }
        match entry.op {
            BudgetOpV1::InitPool => {
                if self.pools.contains_key(&entry.pool_id) {
                    return Err(BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: format!("duplicate InitPool for '{}'", entry.pool_id),
                    });
                }
                if let Some(ref parent) = entry.parent_pool_id
                    && (parent == &entry.pool_id || !self.pools.contains_key(parent))
                {
                    return Err(BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: format!("invalid or cyclic parent_pool_id '{parent}'"),
                    });
                }
                let cfg = entry.init_config.as_ref().ok_or_else(|| {
                    BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: "missing init_config on InitPool WAL entry".to_string(),
                    }
                })?;
                let expected_ceiling = if cfg.outward_or_money_or_zone_c {
                    TrustTier::L2FinalGate
                } else {
                    TrustTier::L3BoundedAuto
                };
                if cfg.max_allowed_tier != expected_ceiling {
                    return Err(BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: format!(
                            "init_config max_allowed_tier {} disagrees with expected ceiling {}",
                            cfg.max_allowed_tier.as_str(),
                            expected_ceiling.as_str()
                        ),
                    });
                }
                let tier = entry.trust_tier_after.unwrap_or(TrustTier::L1StageGated);
                if tier > expected_ceiling {
                    return Err(BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: format!(
                            "InitPool trust_tier_after {} exceeds structural ceiling {}",
                            tier.as_str(),
                            expected_ceiling.as_str()
                        ),
                    });
                }
                let config = PoolConfig {
                    pool_id: entry.pool_id.clone(),
                    parent_pool_id: entry.parent_pool_id.clone(),
                    cap_microusd: entry.amount_microusd,
                    cap_calls: entry.calls,
                    cap_tokens: entry.tokens,
                    can_report_cost: cfg.can_report_cost,
                    initial_trust_tier: tier,
                    outward_or_money_or_zone_c: cfg.outward_or_money_or_zone_c,
                    p0: cfg.p0,
                    alpha: cfg.alpha,
                };
                let martingale = VilleMartingale::new(
                    cfg.p0,
                    cfg.alpha,
                    tier,
                    cfg.outward_or_money_or_zone_c,
                )?;
                self.pools.insert(
                    entry.pool_id.clone(),
                    PoolState {
                        config,
                        spent_microusd: 0,
                        spent_calls: 0,
                        spent_tokens: 0,
                        reserved_microusd: 0,
                        reserved_calls: 0,
                        reserved_tokens: 0,
                        martingale,
                    },
                );
            }
            BudgetOpV1::Reserve => {
                if self.seen_leases.contains(&entry.lease_id) {
                    return Err(BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: format!("duplicate Reserve lease_id '{}'", entry.lease_id),
                    });
                }
                let ancestry = self.ancestry_chain(&entry.pool_id)?;
                for anc_id in &ancestry {
                    if let Some(state) = self.pools.get_mut(anc_id) {
                        state.reserved_microusd = state
                            .reserved_microusd
                            .checked_add(entry.amount_microusd)
                            .ok_or_else(|| BudgetError::WalCorrupted {
                                seq: entry.seq,
                                detail: "reserved_microusd overflow on replay".to_string(),
                            })?;
                        state.reserved_calls = state
                            .reserved_calls
                            .checked_add(entry.calls)
                            .ok_or_else(|| BudgetError::WalCorrupted {
                                seq: entry.seq,
                                detail: "reserved_calls overflow on replay".to_string(),
                            })?;
                        state.reserved_tokens = state
                            .reserved_tokens
                            .checked_add(entry.tokens)
                            .ok_or_else(|| BudgetError::WalCorrupted {
                                seq: entry.seq,
                                detail: "reserved_tokens overflow on replay".to_string(),
                            })?;
                    }
                }
                self.seen_leases.insert(entry.lease_id.clone());
                self.active_leases.insert(
                    entry.lease_id.clone(),
                    ActiveLease {
                        lease_id: entry.lease_id.clone(),
                        pool_id: entry.pool_id.clone(),
                        lease_epoch: entry.lease_epoch,
                        est_microusd: entry.amount_microusd,
                        est_calls: entry.calls,
                        est_tokens: entry.tokens,
                    },
                );
            }
            BudgetOpV1::Settle => {
                let lease = self.active_leases.remove(&entry.lease_id).ok_or_else(|| {
                    BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: format!("Settle references unknown lease '{}'", entry.lease_id),
                    }
                })?;
                if lease.pool_id != entry.pool_id || lease.lease_epoch != entry.lease_epoch {
                    return Err(BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: format!(
                            "Settle pool/epoch mismatch for lease '{}'",
                            entry.lease_id
                        ),
                    });
                }
                let ancestry = self.ancestry_chain(&lease.pool_id)?;
                for anc_id in &ancestry {
                    if let Some(state) = self.pools.get_mut(anc_id) {
                        state.reserved_microusd =
                            state.reserved_microusd.saturating_sub(lease.est_microusd);
                        state.reserved_calls =
                            state.reserved_calls.saturating_sub(lease.est_calls);
                        state.reserved_tokens =
                            state.reserved_tokens.saturating_sub(lease.est_tokens);
                        state.spent_microusd = state
                            .spent_microusd
                            .checked_add(entry.amount_microusd)
                            .ok_or_else(|| BudgetError::WalCorrupted {
                                seq: entry.seq,
                                detail: "spent_microusd overflow on replay".to_string(),
                            })?;
                        state.spent_calls = state
                            .spent_calls
                            .checked_add(entry.calls)
                            .ok_or_else(|| BudgetError::WalCorrupted {
                                seq: entry.seq,
                                detail: "spent_calls overflow on replay".to_string(),
                            })?;
                        state.spent_tokens = state
                            .spent_tokens
                            .checked_add(entry.tokens)
                            .ok_or_else(|| BudgetError::WalCorrupted {
                                seq: entry.seq,
                                detail: "spent_tokens overflow on replay".to_string(),
                            })?;
                    }
                }
            }
            BudgetOpV1::Release => {
                let lease = self.active_leases.remove(&entry.lease_id).ok_or_else(|| {
                    BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: format!("Release references unknown lease '{}'", entry.lease_id),
                    }
                })?;
                if lease.pool_id != entry.pool_id || lease.lease_epoch != entry.lease_epoch {
                    return Err(BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: format!(
                            "Release pool/epoch mismatch for lease '{}'",
                            entry.lease_id
                        ),
                    });
                }
                let ancestry = self.ancestry_chain(&lease.pool_id)?;
                for anc_id in &ancestry {
                    if let Some(state) = self.pools.get_mut(anc_id) {
                        state.reserved_microusd =
                            state.reserved_microusd.saturating_sub(lease.est_microusd);
                        state.reserved_calls =
                            state.reserved_calls.saturating_sub(lease.est_calls);
                        state.reserved_tokens =
                            state.reserved_tokens.saturating_sub(lease.est_tokens);
                    }
                }
            }
            BudgetOpV1::ObserveOutcome | BudgetOpV1::DemoteTrust => {
                let state = self.pools.get_mut(&entry.pool_id).ok_or_else(|| {
                    BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: format!("Observe/Demote references unknown pool '{}'", entry.pool_id),
                    }
                })?;
                if let Some(tier) = entry.trust_tier_after {
                    state
                        .martingale
                        .restore_from_replay(tier, entry.martingale_state.as_ref());
                }
            }
            BudgetOpV1::HumanPromoteTrust => {
                let state = self.pools.get_mut(&entry.pool_id).ok_or_else(|| {
                    BudgetError::WalCorrupted {
                        seq: entry.seq,
                        detail: format!("HumanPromoteTrust references unknown pool '{}'", entry.pool_id),
                    }
                })?;
                if let Some(tier) = entry.trust_tier_after {
                    if tier > state.martingale.max_allowed_tier() {
                        return Err(BudgetError::WalCorrupted {
                            seq: entry.seq,
                            detail: format!(
                                "HumanPromoteTrust tier {} exceeds ceiling {}",
                                tier.as_str(),
                                state.martingale.max_allowed_tier().as_str()
                            ),
                        });
                    }
                    state
                        .martingale
                        .restore_from_replay(tier, entry.martingale_state.as_ref());
                }
                *self.consumed_grants.entry(entry.lease_id.clone()).or_insert(0) += 1;
            }
        }
        Ok(())
    }
}

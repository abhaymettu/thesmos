#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thesmos_contracts::{MartingaleSnapshotV1, TrustTier};

use crate::error::BudgetError;

/// Demotion-only predictable betting test supermartingale (`VilleMartingale`).
///
/// Combines a base predictable betting supermartingale with an exact O(1) telescoping
/// change-point mixture (`w_t = 1 / (t * (t + 1))`, residual `R_t = 1 / (t + 1)`):
///
///   M_t = 0.5 * M_t^{base} + 0.5 * (R_t + S_t)
///   S_t = (S_{t-1} + w_t) * (1 + lambda_cp * (X_t - p0))
///
/// Under H0: E[X_t | F_{t-1}] <= p0, M_t is an exact non-negative test supermartingale
/// with M_0 = 1. By Ville's inequality, P_{H0}(exists t >= 1: M_t >= 1/alpha) <= alpha.
///
/// Crucially:
/// - Can ONLY demote trust (`demote_one()`); never self-promotes.
/// - Catches sleeper adversaries who behave benignly for thousands of steps then attack.
#[derive(Debug, Clone)]
pub struct VilleMartingale {
    p0: f64,
    alpha: f64,
    threshold: f64,
    lambda_base: f64,
    lambda_cp: f64,
    step: u64,
    base_wealth: f64,
    cp_active_sum: f64,
    cp_residual: f64,
    trust_tier: TrustTier,
    max_allowed_tier: TrustTier,
    demotion_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MartingaleStepOutcome {
    pub step: u64,
    pub wealth: f64,
    pub threshold: f64,
    pub demoted: bool,
    pub trust_tier: TrustTier,
}

impl VilleMartingale {
    pub fn new(
        p0: f64,
        alpha: f64,
        initial_tier: TrustTier,
        outward_or_money_or_zone_c: bool,
    ) -> Result<Self, BudgetError> {
        if !p0.is_finite() || !(0.0..1.0).contains(&p0) || p0 == 0.0 || !(0.95 / p0).is_finite() {
            return Err(BudgetError::InvalidParameter(
                "p0 must be strictly in (0.0, 1.0) with finite betting ceiling".to_string(),
            ));
        }
        if !alpha.is_finite()
            || !(0.0..1.0).contains(&alpha)
            || alpha == 0.0
            || !(1.0 / alpha).is_finite()
        {
            return Err(BudgetError::InvalidParameter(
                "alpha must be strictly in (0.0, 1.0) with finite threshold".to_string(),
            ));
        }
        let max_allowed_tier = if outward_or_money_or_zone_c {
            TrustTier::L2FinalGate
        } else {
            TrustTier::L3BoundedAuto
        };
        let clamped_tier = if initial_tier > max_allowed_tier {
            max_allowed_tier
        } else {
            initial_tier
        };

        // Keep lambda strictly below 1/p0 so (1 - lambda * p0) > 0 for all X_t = 0.
        let lambda_max = (0.95 / p0).max(0.0);
        let lambda_base = (0.25 / p0).min(lambda_max);
        let lambda_cp = (0.50 / p0).min(lambda_max);

        Ok(Self {
            p0,
            alpha,
            threshold: 1.0 / alpha,
            lambda_base,
            lambda_cp,
            step: 0,
            base_wealth: 1.0,
            cp_active_sum: 0.0,
            cp_residual: 1.0,
            trust_tier: clamped_tier,
            max_allowed_tier,
            demotion_count: 0,
        })
    }

    pub fn p0(&self) -> f64 {
        self.p0
    }

    pub fn alpha(&self) -> f64 {
        self.alpha
    }

    pub fn trust_tier(&self) -> TrustTier {
        self.trust_tier
    }

    pub fn max_allowed_tier(&self) -> TrustTier {
        self.max_allowed_tier
    }

    pub fn demotion_count(&self) -> u64 {
        self.demotion_count
    }

    pub fn wealth(&self) -> f64 {
        0.5 * self.base_wealth + 0.5 * (self.cp_residual + self.cp_active_sum)
    }

    /// Observes a single binary outcome (`violation = true` => X_t = 1, clean => X_t = 0).
    /// Can ONLY demote trust when `wealth >= 1/alpha`; NEVER promotes trust.
    pub fn observe(&mut self, violation: bool) -> MartingaleStepOutcome {
        self.step += 1;
        let x = if violation { 1.0 } else { 0.0 };

        let t = self.step as f64;
        let w_t = 1.0 / (t * (t + 1.0));
        self.cp_residual = 1.0 / (t + 1.0);

        let factor_base = (1.0 + self.lambda_base * (x - self.p0)).max(0.0);
        let factor_cp = (1.0 + self.lambda_cp * (x - self.p0)).max(0.0);

        self.base_wealth *= factor_base;
        self.cp_active_sum = (self.cp_active_sum + w_t) * factor_cp;

        let w = self.wealth();
        let mut demoted = false;
        if w >= self.threshold {
            let next_tier = self.trust_tier.demote_one();
            self.trust_tier = next_tier;
            self.demotion_count += 1;
            demoted = true;
            // Reset wealth cleanly after committing a demotion so subsequent steps monitor the new tier.
            self.step = 0;
            self.base_wealth = 1.0;
            self.cp_active_sum = 0.0;
            self.cp_residual = 1.0;
        }

        MartingaleStepOutcome {
            step: self.step,
            wealth: w,
            threshold: self.threshold,
            demoted,
            trust_tier: self.trust_tier,
        }
    }

    /// Applies an externally verified human-signed promotion up to `max_allowed_tier`.
    pub(crate) fn apply_verified_human_promotion(
        &mut self,
        target: TrustTier,
    ) -> Result<TrustTier, BudgetError> {
        if target > self.max_allowed_tier {
            return Err(BudgetError::PromotionDenied(format!(
                "target tier {} exceeds structural ceiling {}",
                target.as_str(),
                self.max_allowed_tier.as_str()
            )));
        }
        self.trust_tier = target;
        self.step = 0;
        self.base_wealth = 1.0;
        self.cp_active_sum = 0.0;
        self.cp_residual = 1.0;
        Ok(self.trust_tier)
    }

    pub fn snapshot(&self) -> MartingaleSnapshotV1 {
        MartingaleSnapshotV1 {
            step: self.step,
            base_wealth: self.base_wealth,
            cp_active_sum: self.cp_active_sum,
            cp_residual: self.cp_residual,
            demotion_count: self.demotion_count,
        }
    }

    pub(crate) fn restore_from_replay(
        &mut self,
        tier: TrustTier,
        snapshot: Option<&MartingaleSnapshotV1>,
    ) {
        self.trust_tier = tier;
        if let Some(s) = snapshot {
            self.step = s.step;
            self.base_wealth = s.base_wealth;
            self.cp_active_sum = s.cp_active_sum;
            self.cp_residual = s.cp_residual;
            self.demotion_count = s.demotion_count;
        }
    }
}

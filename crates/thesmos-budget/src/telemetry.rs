#![forbid(unsafe_code)]

use thesmos_contracts::{HarnessTaxCallSampleV1, HarnessTaxReportV1};

pub const SCHEMA_HARNESS_TAX_REPORT_V1: &str = "harness_tax_report.v1";

/// Accumulates per-call token cost decomposition samples (`arXiv:2612.05657`) and produces
/// a finite, division-by-zero-safe `HarnessTaxReportV1`.
#[derive(Debug, Default, Clone)]
pub struct HarnessTaxAccumulator {
    total_calls: u64,
    prefix_instructions_tokens: u64,
    used_tool_schema_tokens: u64,
    unused_tool_schema_tokens: u64,
    accumulated_tool_output_tokens: u64,
    new_output_tokens: u64,
    subagent_overhead_tokens: u64,
}

impl HarnessTaxAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_call(&mut self, sample: &HarnessTaxCallSampleV1) {
        self.total_calls = self.total_calls.saturating_add(1);
        self.prefix_instructions_tokens = self
            .prefix_instructions_tokens
            .saturating_add(sample.prefix_instructions_tokens);
        self.used_tool_schema_tokens = self
            .used_tool_schema_tokens
            .saturating_add(sample.used_tool_schema_tokens);
        self.unused_tool_schema_tokens = self
            .unused_tool_schema_tokens
            .saturating_add(sample.unused_tool_schema_tokens);
        self.accumulated_tool_output_tokens = self
            .accumulated_tool_output_tokens
            .saturating_add(sample.accumulated_tool_output_tokens);
        self.new_output_tokens = self
            .new_output_tokens
            .saturating_add(sample.new_output_tokens);
        self.subagent_overhead_tokens = self
            .subagent_overhead_tokens
            .saturating_add(sample.subagent_overhead_tokens);
    }

    pub fn total_calls(&self) -> u64 {
        self.total_calls
    }

    pub fn report(&self) -> HarnessTaxReportV1 {
        let total_tokens = self
            .prefix_instructions_tokens
            .saturating_add(self.used_tool_schema_tokens)
            .saturating_add(self.unused_tool_schema_tokens)
            .saturating_add(self.accumulated_tool_output_tokens)
            .saturating_add(self.new_output_tokens)
            .saturating_add(self.subagent_overhead_tokens);

        let (unused_schema_share, rebilled_output_share, prefix_overhead_share) =
            if total_tokens == 0 {
                (0.0, 0.0, 0.0)
            } else {
                let denom = total_tokens as f64;
                (
                    self.unused_tool_schema_tokens as f64 / denom,
                    self.accumulated_tool_output_tokens as f64 / denom,
                    self.prefix_instructions_tokens as f64 / denom,
                )
            };

        let productive_tokens = self
            .used_tool_schema_tokens
            .saturating_add(self.new_output_tokens);
        let harness_tax_multiplier = if total_tokens == 0 {
            1.0
        } else if productive_tokens == 0 {
            total_tokens as f64
        } else {
            total_tokens as f64 / productive_tokens as f64
        };

        HarnessTaxReportV1 {
            schema_version: SCHEMA_HARNESS_TAX_REPORT_V1.to_string(),
            total_calls: self.total_calls,
            total_tokens,
            prefix_instructions_tokens: self.prefix_instructions_tokens,
            used_tool_schema_tokens: self.used_tool_schema_tokens,
            unused_tool_schema_tokens: self.unused_tool_schema_tokens,
            accumulated_tool_output_tokens: self.accumulated_tool_output_tokens,
            new_output_tokens: self.new_output_tokens,
            subagent_overhead_tokens: self.subagent_overhead_tokens,
            unused_schema_share,
            rebilled_output_share,
            prefix_overhead_share,
            harness_tax_multiplier,
        }
    }
}

//! Paid-API cost equivalents and local electricity cost for metered requests.

use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Rate {
    pub provider: String,
    pub model_tier: String,
    pub display_name: String,
    /// Unix seconds from which this rate applies.
    pub effective_from_ts: i64,
    pub input_per_1m_usd: f64,
    pub output_per_1m_usd: f64,
    /// Fraction of prompt tokens billed for vision requests (paid APIs tokenize images
    /// differently from llama.cpp).
    pub vision_input_ratio: f64,
    pub batch_discount: f64,
}

/// Which rate a request is priced at: the one in force when it ran, or today's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceMode {
    Historical,
    Current,
}

impl PriceMode {
    pub fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("historical") {
            Self::Historical
        } else {
            Self::Current
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Historical => "historical",
            Self::Current => "current",
        }
    }
}

/// Default medium-tier comparison rates, seeded at `effective_from_ts = 0`.
pub fn default_rates() -> Vec<Rate> {
    let r = |provider: &str, tier: &str, name: &str, i: f64, o: f64, v: f64| Rate {
        provider: provider.into(),
        model_tier: tier.into(),
        display_name: name.into(),
        effective_from_ts: 0,
        input_per_1m_usd: i,
        output_per_1m_usd: o,
        vision_input_ratio: v,
        batch_discount: 0.50,
    };
    vec![
        r("anthropic", "claude-sonnet-5.5", "Claude Sonnet 5.5", 2.00, 10.00, 0.75),
        r("google", "gemini-3.1-pro", "Gemini 3.1 Pro", 2.00, 12.00, 0.58),
        r("google", "gemini-4-hydrogen", "Gemini 4 Hydrogen", 1.50, 7.50, 0.58),
        r("google", "gemini-3.8-flash", "Gemini 3.8 Flash", 0.75, 3.75, 0.58),
    ]
}

pub fn standard_usd(rate: &Rate, prompt_tokens: i64, completion_tokens: i64, vision: bool) -> f64 {
    let effective_input = if vision {
        prompt_tokens as f64 * rate.vision_input_ratio
    } else {
        prompt_tokens as f64
    };
    effective_input / 1e6 * rate.input_per_1m_usd
        + completion_tokens as f64 / 1e6 * rate.output_per_1m_usd
}

pub fn batch_usd(rate: &Rate, standard: f64) -> f64 {
    standard * (1.0 - rate.batch_discount)
}

pub fn electricity_usd(elapsed_ms: i64, gpu_watts: f64, usd_per_kwh: f64) -> f64 {
    elapsed_ms as f64 / 3_600_000.0 * (gpu_watts / 1000.0) * usd_per_kwh
}

/// Distinct model tiers, in first-seen order.
pub fn tiers(rates: &[Rate]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in rates {
        if !out.contains(&r.model_tier) {
            out.push(r.model_tier.clone());
        }
    }
    out
}

/// The rate for `tier` that applies to a request at `ts`: in historical mode the latest rate
/// effective at or before `ts`; in current mode the latest rate overall.
pub fn select_rate<'a>(rates: &'a [Rate], tier: &str, ts: i64, mode: PriceMode) -> Option<&'a Rate> {
    rates
        .iter()
        .filter(|r| r.model_tier == tier)
        .filter(|r| mode == PriceMode::Current || r.effective_from_ts <= ts)
        .max_by_key(|r| r.effective_from_ts)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Totals of the 43-page vision OCR baseline job.
    const P: i64 = 99_982;
    const C: i64 = 40_220;
    const MS: i64 = 315_390;

    fn rate(tier: &str) -> Rate {
        default_rates().into_iter().find(|r| r.model_tier == tier).unwrap()
    }

    fn close(a: f64, b: f64) {
        assert!((a - b).abs() < 0.0005, "{a} != {b}");
    }

    #[test]
    fn baseline_job_equivalents() {
        let claude = rate("claude-sonnet-5.5");
        let std = standard_usd(&claude, P, C, true);
        close(std, 0.552);
        close(batch_usd(&claude, std), 0.276);
        close(standard_usd(&rate("gemini-3.1-pro"), P, C, true), 0.599);
        close(standard_usd(&rate("gemini-4-hydrogen"), P, C, true), 0.389);
        close(standard_usd(&rate("gemini-3.8-flash"), P, C, true), 0.194);
        let e = electricity_usd(MS, 500.0, 0.15);
        assert!((e - 0.00657).abs() < 0.00001, "{e}");
    }

    #[test]
    fn text_requests_bill_all_prompt_tokens() {
        let claude = rate("claude-sonnet-5.5");
        close(standard_usd(&claude, 1_000_000, 0, false), 2.0);
        close(standard_usd(&claude, 1_000_000, 0, true), 1.5);
    }

    #[test]
    fn historical_vs_current_rate_selection() {
        let mut rates = default_rates();
        let mut newer = rate("claude-sonnet-5.5");
        newer.effective_from_ts = 2_000;
        newer.input_per_1m_usd = 4.0;
        rates.push(newer);
        let old = select_rate(&rates, "claude-sonnet-5.5", 1_000, PriceMode::Historical).unwrap();
        assert_eq!(old.input_per_1m_usd, 2.0);
        let hist_new = select_rate(&rates, "claude-sonnet-5.5", 3_000, PriceMode::Historical).unwrap();
        assert_eq!(hist_new.input_per_1m_usd, 4.0);
        let cur = select_rate(&rates, "claude-sonnet-5.5", 1_000, PriceMode::Current).unwrap();
        assert_eq!(cur.input_per_1m_usd, 4.0);
        assert_eq!(tiers(&rates).len(), 4);
    }
}

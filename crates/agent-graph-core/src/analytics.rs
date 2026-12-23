//! Token capture analytics, layered list-price estimation (`claudescope` pattern),
//! per-agent efficiency scorecards with explicit `n/a` reasons, cache-hit ratios,
//! skill & MCP usage breakdowns, timeline/heatmaps, bounded metadata-only incident mining,
//! and weekly Markdown digest generation.

use crate::inventory::query_top_skill_counts_filtered;
use crate::model::{CostSource, Emit, TokenUsage};
use crate::paths::path_key;
use crate::search::extract_skills_from_call;
use crate::store::{con_has_provenance, is_schema_v1};
use anyhow::Context;
use chrono::{SecondsFormat, Utc};
use duckdb::{AccessMode, Config, Connection, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};

pub const PRICING_DISCLAIMER: &str =
    "List-price estimates only (based on public API rate cards), not subscription charges.";
pub const LITELLM_PRICING_URL: &str =
    "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json";
pub const PRICING_CACHE_TTL_SECS: u64 = 86_400;
const MAX_PRICING_JSON_BYTES: u64 = 16 * 1024 * 1024;
const MAX_OVERRIDE_JSON_BYTES: u64 = 1024 * 1024;
const CURL_TIMEOUT_SECS: u64 = 20;

// ---------------------------------------------------------------------------
// 1. MetricValue<T> — never fake `0` when an agent cannot report a metric
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum MetricValue<T> {
    Value { value: T },
    Na { reason: String },
}

impl<T> MetricValue<T> {
    #[must_use]
    pub fn val(v: T) -> Self {
        Self::Value { value: v }
    }

    #[must_use]
    pub fn na(reason: impl Into<String>) -> Self {
        Self::Na {
            reason: reason.into(),
        }
    }

    #[must_use]
    pub fn is_na(&self) -> bool {
        matches!(self, Self::Na { .. })
    }

    #[must_use]
    pub fn as_value(&self) -> Option<&T> {
        match self {
            Self::Value { value } => Some(value),
            Self::Na { .. } => None,
        }
    }
}

impl MetricValue<f64> {
    #[must_use]
    pub fn format_usd(&self) -> String {
        match self {
            Self::Value { value } => format!("${value:.4}"),
            Self::Na { reason } => format!("n/a ({reason})"),
        }
    }

    #[must_use]
    pub fn format_pct(&self) -> String {
        match self {
            Self::Value { value } => format!("{:.1}%", value * 100.0),
            Self::Na { reason } => format!("n/a ({reason})"),
        }
    }

    #[must_use]
    pub fn format_f1(&self) -> String {
        match self {
            Self::Value { value } => format!("{value:.1}"),
            Self::Na { reason } => format!("n/a ({reason})"),
        }
    }
}

impl MetricValue<i64> {
    #[must_use]
    pub fn format_int(&self) -> String {
        match self {
            Self::Value { value } => value.to_string(),
            Self::Na { reason } => format!("n/a ({reason})"),
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Layered List-Price Catalog (`claudescope` pattern)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ModelPrice {
    pub input_per_token: f64,
    pub output_per_token: f64,
    pub cache_write_per_token: Option<f64>,
    pub cache_read_per_token: Option<f64>,
    #[serde(default)]
    pub force: bool,
}

impl ModelPrice {
    #[must_use]
    pub const fn from_per_1m(
        input_per_1m: f64,
        output_per_1m: f64,
        cache_write_per_1m: Option<f64>,
        cache_read_per_1m: Option<f64>,
    ) -> Self {
        Self {
            input_per_token: input_per_1m / 1_000_000.0,
            output_per_token: output_per_1m / 1_000_000.0,
            cache_write_per_token: match cache_write_per_1m {
                Some(v) => Some(v / 1_000_000.0),
                None => None,
            },
            cache_read_per_token: match cache_read_per_1m {
                Some(v) => Some(v / 1_000_000.0),
                None => None,
            },
            force: false,
        }
    }

    fn is_valid(&self) -> bool {
        self.input_per_token.is_finite()
            && self.input_per_token >= 0.0
            && self.output_per_token.is_finite()
            && self.output_per_token >= 0.0
            && self
                .cache_write_per_token
                .is_none_or(|v| v.is_finite() && v >= 0.0)
            && self
                .cache_read_per_token
                .is_none_or(|v| v.is_finite() && v >= 0.0)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PricingResolution {
    pub cost_usd: Option<f64>,
    pub cost_source: Option<CostSource>,
}

#[derive(Debug, Clone, Default)]
pub struct PricingCatalog {
    litellm_exact: HashMap<String, ModelPrice>,
    local_overrides: HashMap<String, ModelPrice>,
    default_rate: Option<ModelPrice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingRefreshResult {
    pub cache_path: String,
    pub refreshed: bool,
    pub model_count: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackfillStats {
    pub updated_steps: usize,
    pub still_unpriced_steps: usize,
}

#[derive(Debug, Deserialize)]
struct OverrideEntryJson {
    #[serde(default)]
    input_per_1m: Option<f64>,
    #[serde(default)]
    output_per_1m: Option<f64>,
    #[serde(default)]
    cache_write_per_1m: Option<f64>,
    #[serde(default)]
    cache_read_per_1m: Option<f64>,
    #[serde(default)]
    input_cost_per_token: Option<f64>,
    #[serde(default)]
    output_cost_per_token: Option<f64>,
    #[serde(default)]
    cache_creation_input_token_cost: Option<f64>,
    #[serde(default)]
    cache_read_input_token_cost: Option<f64>,
    #[serde(default)]
    force: bool,
}

fn read_bounded_bytes(path: &Path, cap: u64) -> anyhow::Result<Vec<u8>> {
    let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut buf = Vec::new();
    f.take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        anyhow::bail!(
            "{} exceeds safety read limit of {cap} bytes",
            path.display()
        );
    }
    Ok(buf)
}

#[must_use]
pub fn default_pricing_cache_path(out_dir: &Path) -> PathBuf {
    out_dir
        .join("pricing-cache")
        .join("model_prices_and_context_window.json")
}

#[must_use]
pub fn default_pricing_overrides_path(out_dir: &Path) -> PathBuf {
    out_dir.join("pricing-overrides.json")
}

fn normalize_model_candidates(raw_model: &str) -> Vec<String> {
    let trimmed = raw_model.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut cands = Vec::new();
    cands.push(trimmed.clone());
    for prefix in [
        "anthropic/",
        "openai/",
        "xai/",
        "google/",
        "gemini/",
        "openrouter/",
        "bedrock/",
        "vertex_ai/",
    ] {
        if let Some(stripped) = trimmed.strip_prefix(prefix) {
            cands.push(stripped.to_string());
        }
    }
    cands
}

fn is_local_zero_rated_model(raw_model: &str) -> bool {
    let low = raw_model.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    const LOCAL_PREFIXES: &[&str] = &[
        "ollama/",
        "ollama:",
        "lmstudio/",
        "lm-studio/",
        "vllm/",
        "llamacpp/",
        "llama.cpp/",
        "local/",
        "mlx/",
    ];
    LOCAL_PREFIXES.iter().any(|p| low.starts_with(p))
        || matches!(
            low.as_str(),
            "ollama" | "lmstudio" | "vllm" | "llamacpp" | "local" | "mlx"
        )
}

fn is_openai_cached_inclusive(model: Option<&str>, agent: &str) -> bool {
    let m = model.unwrap_or("").trim().to_ascii_lowercase();
    let base = m.rsplit('/').next().unwrap_or(&m);
    // Gemini CLI and Qwen Code record Gemini-style usage, whose `promptTokenCount` includes
    // cached tokens.
    agent == "codex"
        || agent == "qwen"
        || agent == "gemini_cli"
        || base.starts_with("gpt-")
        || base.starts_with("o1")
        || base.starts_with("o3")
        || base.starts_with("o4")
        || base.starts_with("codex")
}

fn compute_step_cost(rate: ModelPrice, usage: &TokenUsage, openai_inclusive: bool) -> f64 {
    let input = usage.input_tokens.unwrap_or(0).max(0) as f64;
    let output = usage.output_tokens.unwrap_or(0).max(0) as f64;
    let cache_write = usage.cache_write_tokens.unwrap_or(0).max(0) as f64;
    let cache_read = usage.cache_read_tokens.unwrap_or(0).max(0) as f64;

    let billed_input = if openai_inclusive && cache_read <= input {
        (input - cache_read).max(0.0)
    } else {
        input
    };

    let cw_rate = rate
        .cache_write_per_token
        .unwrap_or(rate.input_per_token * 1.25);
    let cr_rate = rate
        .cache_read_per_token
        .unwrap_or(rate.input_per_token * 0.1);

    let raw = billed_input * rate.input_per_token
        + output * rate.output_per_token
        + cache_write * cw_rate
        + cache_read * cr_rate;
    if raw.is_finite() && raw >= 0.0 {
        raw
    } else {
        0.0
    }
}

/// Static list-price model-family fallback rates (USD per 1M tokens).
fn lookup_family_fallback(raw_model: &str) -> Option<ModelPrice> {
    let low = raw_model.trim().to_ascii_lowercase();
    let m = low.rsplit('/').next().unwrap_or(&low);

    // Anthropic Claude family list prices
    if m.contains("claude")
        || m.starts_with("opus")
        || m.starts_with("sonnet")
        || m.starts_with("haiku")
    {
        if m.contains("opus-4-6")
            || m.contains("opus-4.6")
            || m.contains("opus-4-5")
            || m.contains("opus-4.5")
        {
            return Some(ModelPrice::from_per_1m(5.0, 25.0, Some(6.25), Some(0.50)));
        }
        if m.contains("opus-4") || m == "opus" {
            return Some(ModelPrice::from_per_1m(15.0, 75.0, Some(18.75), Some(1.50)));
        }
        if m.contains("sonnet-4")
            || m.contains("3-7-sonnet")
            || m.contains("3.7-sonnet")
            || m.contains("3-5-sonnet")
            || m.contains("3.5-sonnet")
            || m == "sonnet"
        {
            return Some(ModelPrice::from_per_1m(3.0, 15.0, Some(3.75), Some(0.30)));
        }
        if m.contains("haiku-4") || m.contains("4-5-haiku") {
            return Some(ModelPrice::from_per_1m(1.0, 5.0, Some(1.25), Some(0.10)));
        }
        if m.contains("3-5-haiku") || m.contains("3.5-haiku") || m == "haiku" {
            return Some(ModelPrice::from_per_1m(0.80, 4.0, Some(1.0), Some(0.08)));
        }
    }

    // OpenAI / Codex families
    if m.starts_with("gpt-5-mini") {
        return Some(ModelPrice::from_per_1m(0.25, 2.0, None, Some(0.025)));
    }
    if m.starts_with("codex-mini") || m.contains("codex-mini") {
        return Some(ModelPrice::from_per_1m(1.50, 6.0, None, Some(0.375)));
    }
    if m.starts_with("gpt-5")
        || m.starts_with("gpt-5.")
        || m.contains("codex-max")
        || m == "gpt-5-codex"
    {
        return Some(ModelPrice::from_per_1m(1.25, 10.0, None, Some(0.125)));
    }
    if m.starts_with("gpt-4.1-mini") {
        return Some(ModelPrice::from_per_1m(0.40, 1.60, None, Some(0.10)));
    }
    if m.starts_with("gpt-4.1") {
        return Some(ModelPrice::from_per_1m(2.0, 8.0, None, Some(0.50)));
    }
    if m.starts_with("gpt-4o-mini") {
        return Some(ModelPrice::from_per_1m(0.15, 0.60, None, Some(0.075)));
    }
    if m.starts_with("gpt-4o") {
        return Some(ModelPrice::from_per_1m(2.50, 10.0, None, Some(1.25)));
    }
    if m.starts_with("o4-mini") || m.starts_with("o3-mini") {
        return Some(ModelPrice::from_per_1m(1.10, 4.40, None, Some(0.275)));
    }
    if m.starts_with("o3") {
        return Some(ModelPrice::from_per_1m(2.0, 8.0, None, Some(0.50)));
    }

    // Google Gemini families
    if m.starts_with("gemini-2.5-flash") || m.starts_with("gemini-2.0-flash") {
        return Some(ModelPrice::from_per_1m(0.30, 2.50, None, Some(0.075)));
    }
    if m.starts_with("gemini-2.5-pro") || m.starts_with("gemini-3") {
        return Some(ModelPrice::from_per_1m(1.25, 10.0, None, Some(0.31)));
    }

    // xAI Grok families
    if m.starts_with("grok-code") || m.starts_with("grok-3-mini") {
        return Some(ModelPrice::from_per_1m(0.30, 0.50, None, Some(0.075)));
    }
    if m.starts_with("grok-4") || m.starts_with("grok-3") {
        return Some(ModelPrice::from_per_1m(3.0, 15.0, None, Some(0.75)));
    }

    // DeepSeek & Qwen families
    if m.starts_with("deepseek-r1") || m.starts_with("deepseek-reasoner") {
        return Some(ModelPrice::from_per_1m(0.55, 2.19, None, Some(0.14)));
    }
    if m.starts_with("deepseek-chat") || m.starts_with("deepseek-v3") {
        return Some(ModelPrice::from_per_1m(0.27, 1.10, None, Some(0.07)));
    }
    if m.starts_with("qwen3") || m.starts_with("qwen-2.5") || m.starts_with("qwen2.5") {
        return Some(ModelPrice::from_per_1m(0.40, 1.20, None, None));
    }

    None
}

impl PricingCatalog {
    /// Load cached LiteLLM table + local overrides synchronously from `out_dir` (never hits network).
    pub fn load_for_out_dir(out_dir: Option<&Path>) -> Self {
        let mut cat = Self::default();
        let Some(dir) = out_dir else {
            return cat;
        };

        let cache_path = default_pricing_cache_path(dir);
        if cache_path.is_file()
            && let Ok(bytes) = read_bounded_bytes(&cache_path, MAX_PRICING_JSON_BYTES)
        {
            cat.ingest_litellm_bytes(&bytes);
        }

        let overrides_path = default_pricing_overrides_path(dir);
        if overrides_path.is_file()
            && let Ok(bytes) = read_bounded_bytes(&overrides_path, MAX_OVERRIDE_JSON_BYTES)
        {
            cat.ingest_overrides_bytes(&bytes);
        }

        cat
    }

    pub fn ingest_litellm_bytes(&mut self, raw: &[u8]) -> usize {
        let Ok(map) = serde_json::from_slice::<BTreeMap<String, Value>>(raw) else {
            return 0;
        };
        let mut loaded = 0usize;
        for (k, v) in map {
            let Some(obj) = v.as_object() else {
                continue;
            };
            let Some(inp) = obj.get("input_cost_per_token").and_then(Value::as_f64) else {
                continue;
            };
            let Some(outp) = obj.get("output_cost_per_token").and_then(Value::as_f64) else {
                continue;
            };
            let cw = obj
                .get("cache_creation_input_token_cost")
                .and_then(Value::as_f64);
            let cr = obj
                .get("cache_read_input_token_cost")
                .and_then(Value::as_f64);
            let rate = ModelPrice {
                input_per_token: inp,
                output_per_token: outp,
                cache_write_per_token: cw,
                cache_read_per_token: cr,
                force: false,
            };
            if rate.is_valid() {
                self.litellm_exact.insert(k.to_ascii_lowercase(), rate);
                loaded += 1;
            }
        }
        loaded
    }

    pub fn ingest_overrides_bytes(&mut self, raw: &[u8]) -> usize {
        let Ok(map) = serde_json::from_slice::<BTreeMap<String, OverrideEntryJson>>(raw) else {
            return 0;
        };
        let mut loaded = 0usize;
        for (k, entry) in map {
            let inp = entry
                .input_cost_per_token
                .or_else(|| entry.input_per_1m.map(|v| v / 1_000_000.0));
            let outp = entry
                .output_cost_per_token
                .or_else(|| entry.output_per_1m.map(|v| v / 1_000_000.0));
            let (Some(i_tok), Some(o_tok)) = (inp, outp) else {
                continue;
            };
            let cw = entry
                .cache_creation_input_token_cost
                .or_else(|| entry.cache_write_per_1m.map(|v| v / 1_000_000.0));
            let cr = entry
                .cache_read_input_token_cost
                .or_else(|| entry.cache_read_per_1m.map(|v| v / 1_000_000.0));
            let rate = ModelPrice {
                input_per_token: i_tok,
                output_per_token: o_tok,
                cache_write_per_token: cw,
                cache_read_per_token: cr,
                force: entry.force,
            };
            if !rate.is_valid() {
                continue;
            }
            let key = k.trim().to_ascii_lowercase();
            if key == "default" {
                self.default_rate = Some(rate);
            } else {
                self.local_overrides.insert(key, rate);
            }
            loaded += 1;
        }
        loaded
    }

    /// Resolve a step's list-price USD estimate according to the 5-layer pricing hierarchy.
    #[must_use]
    pub fn resolve_cost(
        &self,
        model: Option<&str>,
        agent: &str,
        usage: &TokenUsage,
    ) -> PricingResolution {
        let has_tokens = usage.input_tokens.unwrap_or(0) > 0
            || usage.output_tokens.unwrap_or(0) > 0
            || usage.cache_write_tokens.unwrap_or(0) > 0
            || usage.cache_read_tokens.unwrap_or(0) > 0;
        if !has_tokens {
            return PricingResolution {
                cost_usd: None,
                cost_source: None,
            };
        }

        let Some(model_str) = model.map(str::trim).filter(|s| !s.is_empty()) else {
            if let Some(def) = self.default_rate {
                return PricingResolution {
                    cost_usd: Some(compute_step_cost(
                        def,
                        usage,
                        is_openai_cached_inclusive(None, agent),
                    )),
                    cost_source: Some(CostSource::DefaultRate),
                };
            }
            return PricingResolution {
                cost_usd: None,
                cost_source: Some(CostSource::Unpriced),
            };
        };

        let openai_inc = is_openai_cached_inclusive(Some(model_str), agent);
        let cands = normalize_model_candidates(model_str);

        // Layer 1: Provider override (local runtimes zero-rated)
        if is_local_zero_rated_model(model_str) {
            return PricingResolution {
                cost_usd: Some(0.0),
                cost_source: Some(CostSource::LocalZeroRated),
            };
        }

        // Layer 2a: Explicit forced local override
        for c in &cands {
            if let Some(ov) = self.local_overrides.get(c)
                && ov.force
            {
                return PricingResolution {
                    cost_usd: Some(compute_step_cost(*ov, usage, openai_inc)),
                    cost_source: Some(CostSource::LocalOverride),
                };
            }
        }

        // Layer 2b: Fetched LiteLLM exact-id table
        for c in &cands {
            if let Some(rate) = self.litellm_exact.get(c) {
                return PricingResolution {
                    cost_usd: Some(compute_step_cost(*rate, usage, openai_inc)),
                    cost_source: Some(CostSource::LitellmExact),
                };
            }
        }

        // Layer 3: Local overrides (non-forced)
        for c in &cands {
            if let Some(ov) = self.local_overrides.get(c) {
                return PricingResolution {
                    cost_usd: Some(compute_step_cost(*ov, usage, openai_inc)),
                    cost_source: Some(CostSource::LocalOverride),
                };
            }
        }

        // Layer 4: Static model-family fallback
        if let Some(rate) = lookup_family_fallback(model_str) {
            return PricingResolution {
                cost_usd: Some(compute_step_cost(rate, usage, openai_inc)),
                cost_source: Some(CostSource::FamilyFallback),
            };
        }

        // Layer 5: Explicit default rate, otherwise visibly Unpriced
        if let Some(def) = self.default_rate {
            return PricingResolution {
                cost_usd: Some(compute_step_cost(def, usage, openai_inc)),
                cost_source: Some(CostSource::DefaultRate),
            };
        }

        PricingResolution {
            cost_usd: None,
            cost_source: Some(CostSource::Unpriced),
        }
    }

    /// Stamp list-price `cost_usd` & `cost_source` onto every step carrying tokens in `emit`.
    pub fn stamp_emit(&self, emit: &mut Emit, extra_session_models: &HashMap<String, String>) {
        let mut session_models: HashMap<String, String> = extra_session_models.clone();
        for s in &emit.sessions {
            if let Some(ref m) = s.model
                && !m.trim().is_empty()
            {
                session_models.insert(s.session_id.clone(), m.clone());
            }
        }
        for st in &mut emit.steps {
            let Some(ref mut u) = st.usage else {
                continue;
            };
            if u.cost_source.is_some() {
                continue;
            }
            let model = st
                .model
                .as_deref()
                .or_else(|| session_models.get(&st.session_id).map(String::as_str));
            let res = self.resolve_cost(model, &st.agent, u);
            u.cost_usd = res.cost_usd;
            u.cost_source = res.cost_source;
        }
    }
}

fn spawn_pipe_reader_bounded<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < max_bytes {
                        let rem = max_bytes - out.len();
                        out.extend_from_slice(&buf[..n.min(rem)]);
                    }
                }
                Err(_) => break,
            }
        }
        out
    })
}

/// Fetch LiteLLM's exact-id pricing catalog into `<out_dir>/pricing-cache/` when stale (>= 24h) or `force`.
pub fn refresh_pricing_catalog(
    out_dir: &Path,
    force: bool,
) -> anyhow::Result<PricingRefreshResult> {
    let cache_path = default_pricing_cache_path(out_dir);
    if !force
        && cache_path.is_file()
        && let Ok(meta) = std::fs::metadata(&cache_path)
        && let Ok(modified) = meta.modified()
        && let Ok(age) = SystemTime::now().duration_since(modified)
        && age.as_secs() < PRICING_CACHE_TTL_SECS
    {
        let existing = PricingCatalog::load_for_out_dir(Some(out_dir));
        return Ok(PricingRefreshResult {
            cache_path: cache_path.display().to_string(),
            refreshed: false,
            model_count: existing.litellm_exact.len(),
            detail: format!(
                "cache fresh ({}s old, TTL={}s)",
                age.as_secs(),
                PRICING_CACHE_TTL_SECS
            ),
        });
    }

    let mut cmd = Command::new("curl");
    cmd.args([
        "--max-time",
        "15",
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        LITELLM_PRICING_URL,
    ])
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped());

    let Ok(mut child) = cmd.spawn() else {
        let existing = PricingCatalog::load_for_out_dir(Some(out_dir));
        return Ok(PricingRefreshResult {
            cache_path: cache_path.display().to_string(),
            refreshed: false,
            model_count: existing.litellm_exact.len(),
            detail: "curl unavailable; using cached/fallback pricing".to_string(),
        });
    };

    let stdout_h = child
        .stdout
        .take()
        .map(|s| spawn_pipe_reader_bounded(s, MAX_PRICING_JSON_BYTES as usize));
    let stderr_h = child
        .stderr
        .take()
        .map(|s| spawn_pipe_reader_bounded(s, 16_384));

    let start = Instant::now();
    let mut done = None;
    while start.elapsed() < Duration::from_secs(CURL_TIMEOUT_SECS) {
        if let Ok(Some(st)) = child.try_wait() {
            done = Some(st);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let Some(status) = done else {
        let _ = child.kill();
        let _ = child.wait();
        if let Some(h) = stdout_h {
            let _ = h.join();
        }
        if let Some(h) = stderr_h {
            let _ = h.join();
        }
        let existing = PricingCatalog::load_for_out_dir(Some(out_dir));
        return Ok(PricingRefreshResult {
            cache_path: cache_path.display().to_string(),
            refreshed: false,
            model_count: existing.litellm_exact.len(),
            detail: "curl timed out; preserved cached/fallback pricing".to_string(),
        });
    };

    let stdout = stdout_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr = stderr_h.and_then(|h| h.join().ok()).unwrap_or_default();
    if !status.success() {
        let err_msg = String::from_utf8_lossy(&stderr).trim().to_string();
        let existing = PricingCatalog::load_for_out_dir(Some(out_dir));
        return Ok(PricingRefreshResult {
            cache_path: cache_path.display().to_string(),
            refreshed: false,
            model_count: existing.litellm_exact.len(),
            detail: format!("fetch failed ({err_msg}); preserved cached/fallback pricing"),
        });
    }

    let mut test_cat = PricingCatalog::default();
    let parsed_count = test_cat.ingest_litellm_bytes(&stdout);
    if parsed_count == 0 {
        anyhow::bail!("fetched pricing payload contained zero valid models");
    }

    if let Some(parent) = cache_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = cache_path.with_extension("json.tmp");
    std::fs::write(&tmp, &stdout)?;
    if cache_path.exists() {
        let _ = std::fs::remove_file(&cache_path);
    }
    std::fs::rename(&tmp, &cache_path)?;

    Ok(PricingRefreshResult {
        cache_path: cache_path.display().to_string(),
        refreshed: true,
        model_count: parsed_count,
        detail: "updated daily LiteLLM pricing table".to_string(),
    })
}

/// Idempotently stamp or re-evaluate `cost_usd` & `cost_source` on existing DuckDB steps.
pub fn backfill_step_costs(
    db_path: &Path,
    out_dir: Option<&Path>,
) -> anyhow::Result<BackfillStats> {
    if !db_path.is_file() || is_schema_v1(db_path)? {
        return Ok(BackfillStats {
            updated_steps: 0,
            still_unpriced_steps: 0,
        });
    }
    let _lock = crate::store::DbWriterLockGuard::acquire(db_path)?;
    let con = Connection::open(db_path)?;
    ensure_step_cost_columns(&con)?;

    let catalog = PricingCatalog::load_for_out_dir(out_dir.or_else(|| db_path.parent()));
    let mut to_update: Vec<(String, Option<f64>, &'static str)> = Vec::new();
    let mut still_unpriced = 0usize;

    {
        let mut stmt = con.prepare(
            "SELECT st.step_id, st.agent, coalesce(st.model, s.model), \
                    st.input_tokens, st.output_tokens, st.cache_write_tokens, st.cache_read_tokens \
             FROM steps st \
             JOIN sessions s ON s.session_id = st.session_id \
             WHERE (coalesce(st.input_tokens, 0) > 0 OR coalesce(st.output_tokens, 0) > 0 \
                    OR coalesce(st.cache_write_tokens, 0) > 0 OR coalesce(st.cache_read_tokens, 0) > 0) \
               AND (st.cost_source IS NULL OR st.cost_source = 'unpriced')",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let step_id: String = r.get(0)?;
            let agent: String = r.get(1)?;
            let model: Option<String> = r.get(2)?;
            let usage = TokenUsage {
                input_tokens: r.get(3)?,
                output_tokens: r.get(4)?,
                cache_write_tokens: r.get(5)?,
                cache_read_tokens: r.get(6)?,
                cost_usd: None,
                cost_source: None,
            };
            let res = catalog.resolve_cost(model.as_deref(), &agent, &usage);
            let src_str = res.cost_source.unwrap_or(CostSource::Unpriced).as_str();
            if res.cost_usd.is_none() {
                still_unpriced += 1;
            }
            to_update.push((step_id, res.cost_usd, src_str));
        }
    }

    if to_update.is_empty() {
        return Ok(BackfillStats {
            updated_steps: 0,
            still_unpriced_steps: 0,
        });
    }

    con.execute_batch(
        "BEGIN TRANSACTION;
         CREATE OR REPLACE TEMP TABLE _cost_updates (
             step_id VARCHAR,
             cost_usd DOUBLE,
             cost_source VARCHAR
         );",
    )?;
    {
        let mut app = con.appender("_cost_updates")?;
        for (sid, cost, src) in &to_update {
            let cval = match cost {
                Some(v) => duckdb::types::Value::Double(*v),
                None => duckdb::types::Value::Null,
            };
            app.append_row([
                duckdb::types::Value::Text(sid.clone()),
                cval,
                duckdb::types::Value::Text((*src).to_string()),
            ])?;
        }
        app.flush()?;
    }
    con.execute_batch(
        "UPDATE steps
         SET cost_usd = u.cost_usd, cost_source = u.cost_source
         FROM _cost_updates u
         WHERE steps.step_id = u.step_id;
         COMMIT;",
    )?;

    Ok(BackfillStats {
        updated_steps: to_update.len(),
        still_unpriced_steps: still_unpriced,
    })
}

pub(crate) fn ensure_step_cost_columns(con: &Connection) -> anyhow::Result<()> {
    for (col, ty) in [
        ("cost_usd", "DOUBLE"),
        ("cost_source", "VARCHAR"),
        ("model", "VARCHAR"),
    ] {
        let count: i64 = con.query_row(
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'steps' AND column_name = ?",
            [col],
            |r| r.get(0),
        )?;
        if count == 0 {
            con.execute_batch(&format!("ALTER TABLE steps ADD COLUMN {col} {ty}"))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Analytics Queries, Efficiency Scorecard, Usage, Heatmap, Incidents
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct AnalyticsQuery {
    pub project_prefix: Option<String>,
    pub agent: Option<String>,
    pub source_id: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub include_pruned: bool,
    pub session_ids: Option<Vec<String>>,
    pub incident_limit: usize,
    pub skill_limit: usize,
    pub mcp_limit: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CostSummary {
    pub disclaimer: String,
    pub estimated_cost_usd: f64,
    pub priced_steps: i64,
    pub unpriced_steps: i64,
    pub local_zero_rated_steps: i64,
    pub unpriced_tokens: i64,
    pub by_cost_source: BTreeMap<String, i64>,
    pub unpriced_models: Vec<UnpricedModelRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnpricedModelRow {
    pub model: String,
    pub steps: i64,
    pub tokens: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionCacheRow {
    pub session_id: String,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub cache_hit_ratio: MetricValue<f64>,
    pub cache_read_tokens: i64,
    pub input_tokens: i64,
    pub cache_write_tokens: i64,
    pub estimated_cost_usd: MetricValue<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheHitSummary {
    pub overall: MetricValue<f64>,
    pub by_agent: BTreeMap<String, MetricValue<f64>>,
    pub top_sessions: Vec<SessionCacheRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentScorecardRow {
    pub agent: String,
    pub sessions: i64,
    pub assistant_turns: i64,
    pub total_tokens: MetricValue<i64>,
    pub list_price_cost_usd: MetricValue<f64>,
    pub unpriced_steps: i64,
    pub unpriced_tokens: i64,
    pub tokens_per_response: MetricValue<f64>,
    pub cache_hit_ratio: MetricValue<f64>,
    pub tool_calls: i64,
    pub tool_errors: i64,
    pub tool_error_rate: MetricValue<f64>,
    pub interrupts: MetricValue<i64>,
    pub subagent_sessions: i64,
    pub subagent_usage_rate: MetricValue<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpUsageRow {
    pub agent: String,
    pub server: String,
    pub tool: String,
    pub calls: i64,
    pub errors: i64,
    pub sessions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSkillUsageRow {
    pub agent: String,
    pub skill: String,
    pub calls: usize,
    pub sessions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineDayRow {
    pub day_utc: String,
    pub agent: String,
    pub source_id: String,
    pub sessions: i64,
    pub steps: i64,
    pub tokens: i64,
    pub estimated_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeatmapCell {
    pub weekday_mon0: i64,
    pub hour_utc: i64,
    pub agent: String,
    pub source_id: String,
    pub sessions: i64,
    pub steps: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentCategoryRow {
    pub category: String,
    pub raw_tool: String,
    pub tool_class: String,
    pub occurrences: i64,
    pub affected_sessions: usize,
    pub agents: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsReport {
    pub generated_at: String,
    pub pricing_note: String,
    pub total_sessions: i64,
    pub total_steps: i64,
    pub total_tool_calls: i64,
    pub tokens: TokenTotals,
    pub cost_summary: CostSummary,
    pub cache_hit: CacheHitSummary,
    pub scorecard: Vec<AgentScorecardRow>,
    pub top_skills: Vec<crate::inventory::SkillCountRow>,
    pub skill_usage_by_agent: Vec<AgentSkillUsageRow>,
    pub mcp_usage: Vec<McpUsageRow>,
    pub daily_timeline: Vec<TimelineDayRow>,
    pub hourly_heatmap: Vec<HeatmapCell>,
    pub incidents: Vec<IncidentCategoryRow>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenTotals {
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_write_tokens: i64,
    pub cache_read_tokens: i64,
}

fn con_has_step_model_ro(con: &Connection) -> bool {
    con.query_row(
        "SELECT count(*) FROM information_schema.columns WHERE table_name = 'steps' AND column_name = 'model'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .is_ok_and(|c| c > 0)
}

fn con_has_step_costs_ro(con: &Connection) -> bool {
    con.query_row(
        "SELECT count(*) FROM information_schema.columns WHERE table_name = 'steps' AND column_name = 'cost_usd'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .is_ok_and(|c| c > 0)
}

fn opt_val(s: Option<&str>) -> duckdb::types::Value {
    match s {
        Some(v) => duckdb::types::Value::Text(v.to_string()),
        None => duckdb::types::Value::Null,
    }
}

fn parse_mcp_server_and_tool(raw_tool: &str) -> (String, String) {
    let trimmed = raw_tool.trim();
    if let Some(rest) = trimmed
        .strip_prefix("mcp__")
        .or_else(|| trimmed.strip_prefix("mcp_"))
        && let Some((srv, tool)) = rest.split_once("__").or_else(|| rest.split_once('/'))
    {
        return (srv.to_string(), tool.to_string());
    }
    if let Some((srv, tool)) = trimmed.split_once("::") {
        return (srv.to_string(), tool.to_string());
    }
    if let Some((srv, tool)) = trimmed.split_once('/') {
        return (srv.to_string(), tool.to_string());
    }
    ("mcp".to_string(), trimmed.to_string())
}

fn classify_incident_category(raw_tool: &str, tool_class: &str) -> &'static str {
    let rt = raw_tool.to_ascii_lowercase();
    let tc = tool_class.to_ascii_lowercase();
    if tc == "mcp" || rt.starts_with("mcp__") || rt.contains("__") {
        return "mcp_tool_failed";
    }
    if tc == "shell"
        || matches!(
            rt.as_str(),
            "bash"
                | "powershell"
                | "run_command"
                | "exec_command"
                | "shell"
                | "terminal"
                | "execute"
                | "script"
                | "waitforscript"
        )
    {
        return "shell_command_failed";
    }
    if tc == "write"
        || tc == "edit"
        || matches!(
            rt.as_str(),
            "edit"
                | "write"
                | "apply_patch"
                | "applypatch"
                | "edit_file"
                | "write_file"
                | "multiedit"
        )
    {
        return "file_edit_failed";
    }
    if tc == "read"
        || tc == "search"
        || matches!(
            rt.as_str(),
            "read" | "read_file" | "grep" | "glob" | "find" | "view_file" | "rg"
        )
    {
        return "search_or_read_failed";
    }
    if rt.contains("web") || rt.contains("fetch") || rt.contains("http") || rt.contains("ssh") {
        return "network_or_remote_failed";
    }
    "other_tool_failure"
}

fn normalized_prompt_tokens(
    agent: &str,
    model: Option<&str>,
    input_tok: i64,
    cache_write_tok: i64,
    cache_read_tok: i64,
) -> i64 {
    if is_openai_cached_inclusive(model, agent) {
        input_tok.max(cache_read_tok) + cache_write_tok
    } else {
        input_tok + cache_write_tok + cache_read_tok
    }
}

fn normalized_total_tokens(
    agent: &str,
    model: Option<&str>,
    input_tok: i64,
    output_tok: i64,
    cache_write_tok: i64,
    cache_read_tok: i64,
) -> i64 {
    normalized_prompt_tokens(agent, model, input_tok, cache_write_tok, cache_read_tok) + output_tok
}

fn cache_ratio_from_totals(
    has_cache_signal: bool,
    prompt_denom: i64,
    cache_read_tok: i64,
) -> MetricValue<f64> {
    if !has_cache_signal {
        if prompt_denom == 0 {
            return MetricValue::na("no prompt token counts captured");
        }
        return MetricValue::na("agent did not report prompt-cache token counts");
    }
    if prompt_denom <= 0 {
        MetricValue::na("no prompt token counts captured")
    } else {
        MetricValue::val((cache_read_tok as f64 / prompt_denom as f64).clamp(0.0, 1.0))
    }
}

fn compute_cache_ratio(
    agent: &str,
    model: Option<&str>,
    input_tok: i64,
    cache_write_tok: i64,
    cache_read_tok: i64,
) -> MetricValue<f64> {
    let denom = normalized_prompt_tokens(agent, model, input_tok, cache_write_tok, cache_read_tok);
    cache_ratio_from_totals(
        cache_read_tok > 0 || cache_write_tok > 0,
        denom,
        cache_read_tok,
    )
}

/// Run comprehensive analytics over DuckDB, bounded & cleanly handling missing metrics with `n/a`.
pub fn query_full_analytics(
    db_path: &Path,
    query: &AnalyticsQuery,
) -> anyhow::Result<AnalyticsReport> {
    let generated_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let empty_report = || AnalyticsReport {
        generated_at: generated_at.clone(),
        pricing_note: PRICING_DISCLAIMER.to_string(),
        total_sessions: 0,
        total_steps: 0,
        total_tool_calls: 0,
        tokens: TokenTotals::default(),
        cost_summary: CostSummary {
            disclaimer: PRICING_DISCLAIMER.to_string(),
            ..Default::default()
        },
        cache_hit: CacheHitSummary {
            overall: MetricValue::na("no sessions in scope"),
            by_agent: BTreeMap::new(),
            top_sessions: Vec::new(),
        },
        scorecard: Vec::new(),
        top_skills: Vec::new(),
        skill_usage_by_agent: Vec::new(),
        mcp_usage: Vec::new(),
        daily_timeline: Vec::new(),
        hourly_heatmap: Vec::new(),
        incidents: Vec::new(),
    };

    if !db_path.is_file() {
        return Ok(empty_report());
    }

    let allowed_set: Option<HashSet<String>> = query
        .session_ids
        .as_ref()
        .map(|ids| ids.iter().cloned().collect());
    if let Some(ref s) = allowed_set
        && s.is_empty()
    {
        return Ok(empty_report());
    }

    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?;
    let v1 = is_schema_v1(db_path)?;
    let has_prov = con_has_provenance(&con)?;
    let has_costs = con_has_step_costs_ro(&con);
    let has_step_model = con_has_step_model_ro(&con);

    let pruned_guard = if v1 || query.include_pruned {
        "TRUE"
    } else {
        "NOT coalesce(s.source_pruned, FALSE)"
    };
    let src_expr = if has_prov {
        "coalesce(s.source_id, 'local')"
    } else {
        "'local'"
    };
    let norm_prefix = query.project_prefix.as_deref().map(path_key);

    let base_params = vec![
        opt_val(norm_prefix.as_deref()),
        opt_val(norm_prefix.as_deref()),
        opt_val(query.agent.as_deref()),
        opt_val(query.agent.as_deref()),
        opt_val(query.source_id.as_deref()),
        opt_val(query.source_id.as_deref()),
        opt_val(query.since.as_deref()),
        opt_val(query.since.as_deref()),
        opt_val(query.until.as_deref()),
        opt_val(query.until.as_deref()),
    ];

    let where_clause = format!(
        "WHERE ({pruned_guard}) \
           AND (? IS NULL OR starts_with(lower(coalesce(s.project_key, s.project, '')), ?)) \
           AND (? IS NULL OR s.agent = ?) \
           AND (? IS NULL OR {src_expr} = ?) \
           AND (? IS NULL OR coalesce(s.ended_at, s.started_at) >= TRY_CAST(? AS TIMESTAMP)) \
           AND (? IS NULL OR coalesce(s.ended_at, s.started_at) <= TRY_CAST(? AS TIMESTAMP))"
    );

    #[derive(Default)]
    struct AgentAccum {
        sessions: i64,
        subagent_sessions: i64,
        assistant_turns: i64,
        steps_with_text: i64,
        token_steps: i64,
        normalized_total_tokens: i64,
        prompt_denom: i64,
        has_cache_signal: bool,
        input_tokens: i64,
        output_tokens: i64,
        cache_write_tokens: i64,
        cache_read_tokens: i64,
        estimated_cost_usd: f64,
        priced_steps: i64,
        unpriced_steps: i64,
        unpriced_tokens: i64,
        interrupts: i64,
        tool_calls: i64,
        tool_errors: i64,
    }

    let mut total_sessions = 0_i64;
    let mut total_steps = 0_i64;
    let mut total_tool_calls = 0_i64;
    let mut totals = TokenTotals::default();
    let mut cost_summary = CostSummary {
        disclaimer: PRICING_DISCLAIMER.to_string(),
        ..Default::default()
    };
    let mut unpriced_model_map: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    let mut agent_map: BTreeMap<String, AgentAccum> = BTreeMap::new();
    let mut scoped_sessions: HashSet<String> = HashSet::new();

    // 1. Sessions summary
    let sess_sql = format!(
        "SELECT s.session_id, s.agent, s.model, coalesce(s.is_subagent, FALSE), \
                s.parent_session_id, coalesce(s.n_steps, 0)::BIGINT, coalesce(s.n_tool_calls, 0)::BIGINT \
         FROM sessions s {where_clause}"
    );
    let mut session_models: HashMap<String, Option<String>> = HashMap::new();
    {
        let mut stmt = con.prepare(&sess_sql)?;
        let mut rows = stmt.query(params_from_iter(base_params.clone()))?;
        while let Some(r) = rows.next()? {
            let sid: String = r.get(0)?;
            if let Some(ref set) = allowed_set
                && !set.contains(&sid)
            {
                continue;
            }
            scoped_sessions.insert(sid.clone());
            let agent: String = r.get(1)?;
            let model: Option<String> = r.get(2)?;
            let is_sub: bool = r.get(3)?;
            let parent_sid: Option<String> = r.get(4)?;
            let n_steps: i64 = r.get(5)?;
            let n_tools: i64 = r.get(6)?;

            session_models.insert(sid, model);
            total_sessions += 1;
            total_steps += n_steps;
            total_tool_calls += n_tools;

            let acc = agent_map.entry(agent).or_default();
            acc.sessions += 1;
            if is_sub || parent_sid.is_some() {
                acc.subagent_sessions += 1;
            }
        }
    }

    if scoped_sessions.is_empty() {
        return Ok(empty_report());
    }

    // 2. Step-level tokens, costs, assistant turns, interrupt detection, cache hit ratios
    let cost_cols_sql = if has_costs {
        "st.cost_usd, st.cost_source"
    } else {
        "NULL::DOUBLE, NULL::VARCHAR"
    };
    let tok_cols_sql = if v1 {
        "0::BIGINT, 0::BIGINT, 0::BIGINT, 0::BIGINT"
    } else {
        "coalesce(st.input_tokens, 0)::BIGINT, coalesce(st.output_tokens, 0)::BIGINT, \
         coalesce(st.cache_write_tokens, 0)::BIGINT, coalesce(st.cache_read_tokens, 0)::BIGINT"
    };
    let step_model_sql = if has_step_model {
        "coalesce(st.model, s.model)"
    } else {
        "s.model"
    };
    let step_sql = format!(
        "SELECT st.session_id, st.agent, coalesce(st.role, ''), coalesce(st.kind, ''), \
                {tok_cols_sql}, {cost_cols_sql}, \
                (st.text IS NOT NULL AND length(st.text) > 0), \
                (lower(coalesce(st.text, '')) LIKE '%request interrupted%' \
                 OR lower(coalesce(st.text, '')) LIKE '%interrupted by user%' \
                 OR lower(coalesce(st.kind, '')) LIKE '%abort%' \
                 OR lower(coalesce(st.kind, '')) LIKE '%interrupt%'), \
                coalesce(strftime(st.ts, '%Y-%m-%d'), ''), \
                extract('dow' FROM st.ts)::BIGINT, \
                extract('hour' FROM st.ts)::BIGINT, \
                {src_expr}, \
                {step_model_sql} \
         FROM steps st \
         JOIN sessions s ON s.session_id = st.session_id \
         {where_clause}"
    );

    #[derive(Default)]
    struct SessCacheAcc {
        agent: String,
        input: i64,
        cw: i64,
        cr: i64,
        cost: f64,
        priced_steps: i64,
        unpriced_steps: i64,
    }
    #[derive(Default)]
    struct DayAccum {
        sessions: HashSet<String>,
        steps: i64,
        tokens: i64,
        cost: f64,
    }
    #[derive(Default)]
    struct HeatAccum {
        sessions: HashSet<String>,
        steps: i64,
    }
    let mut sess_cache_map: HashMap<String, SessCacheAcc> = HashMap::new();
    let mut day_map: BTreeMap<(String, String, String), DayAccum> = BTreeMap::new();
    let mut heat_map: BTreeMap<(i64, i64, String, String), HeatAccum> = BTreeMap::new();

    let mut overall_prompt_denom = 0_i64;
    let mut overall_cache_read = 0_i64;
    let mut overall_has_cache_signal = false;

    {
        let mut stmt = con.prepare(&step_sql)?;
        let mut rows = stmt.query(params_from_iter(base_params.clone()))?;
        while let Some(r) = rows.next()? {
            let sid: String = r.get(0)?;
            if !scoped_sessions.contains(&sid) {
                continue;
            }
            let agent: String = r.get(1)?;
            let role: String = r.get(2)?;
            let _kind: String = r.get(3)?;
            let inp: i64 = r.get(4)?;
            let outp: i64 = r.get(5)?;
            let cw: i64 = r.get(6)?;
            let cr: i64 = r.get(7)?;
            let cost_usd: Option<f64> = r.get(8)?;
            let cost_src: Option<String> = r.get(9)?;
            let has_text: bool = r.get(10)?;
            let is_interrupt: bool = r.get(11)?;
            let day_utc: String = r.get(12)?;
            let dow_duck: Option<i64> = r.get(13)?; // DuckDB Sunday=0 .. Saturday=6
            let hour_utc: Option<i64> = r.get(14)?;
            let source_id: String = r.get(15)?;
            let row_model: Option<String> = r.get(16)?;

            totals.input_tokens += inp;
            totals.output_tokens += outp;
            totals.cache_write_tokens += cw;
            totals.cache_read_tokens += cr;

            let step_model = row_model.as_deref();
            let step_tok_sum = normalized_total_tokens(&agent, step_model, inp, outp, cw, cr);
            let step_prompt_denom = normalized_prompt_tokens(&agent, step_model, inp, cw, cr);

            overall_prompt_denom += step_prompt_denom;
            overall_cache_read += cr;
            if cr > 0 || cw > 0 {
                overall_has_cache_signal = true;
            }

            let acc = agent_map.entry(agent.clone()).or_default();
            if role == "assistant" {
                acc.assistant_turns += 1;
            }
            if has_text {
                acc.steps_with_text += 1;
            }
            if is_interrupt {
                acc.interrupts += 1;
            }
            if step_tok_sum > 0 {
                acc.token_steps += 1;
                acc.normalized_total_tokens += step_tok_sum;
                acc.prompt_denom += step_prompt_denom;
                if cr > 0 || cw > 0 {
                    acc.has_cache_signal = true;
                }
                acc.input_tokens += inp;
                acc.output_tokens += outp;
                acc.cache_write_tokens += cw;
                acc.cache_read_tokens += cr;
            }

            let sc = sess_cache_map.entry(sid.clone()).or_default();
            if sc.agent.is_empty() {
                sc.agent = agent.clone();
            }
            sc.input += inp;
            sc.cw += cw;
            sc.cr += cr;

            if step_tok_sum > 0 {
                let src_label = cost_src.clone().unwrap_or_else(|| "unpriced".to_string());
                *cost_summary
                    .by_cost_source
                    .entry(src_label.clone())
                    .or_insert(0) += 1;
                if let Some(c) = cost_usd {
                    cost_summary.estimated_cost_usd += c;
                    cost_summary.priced_steps += 1;
                    if src_label == "local_zero_rated" {
                        cost_summary.local_zero_rated_steps += 1;
                    }
                    acc.estimated_cost_usd += c;
                    acc.priced_steps += 1;
                    sc.cost += c;
                    sc.priced_steps += 1;
                } else {
                    cost_summary.unpriced_steps += 1;
                    cost_summary.unpriced_tokens += step_tok_sum;
                    acc.unpriced_steps += 1;
                    acc.unpriced_tokens += step_tok_sum;
                    sc.unpriced_steps += 1;
                    let mname = row_model
                        .clone()
                        .unwrap_or_else(|| format!("<unspecified:{agent}>"));
                    let me = unpriced_model_map.entry(mname).or_insert((0, 0));
                    me.0 += 1;
                    me.1 += step_tok_sum;
                }
            }

            if !day_utc.is_empty() {
                let d_entry = day_map
                    .entry((day_utc, agent.clone(), source_id.clone()))
                    .or_default();
                d_entry.sessions.insert(sid.clone());
                d_entry.steps += 1;
                d_entry.tokens += step_tok_sum;
                d_entry.cost += cost_usd.unwrap_or(0.0);
            }
            if let (Some(dow), Some(hr)) = (dow_duck, hour_utc)
                && (0..=6).contains(&dow)
                && (0..=23).contains(&hr)
            {
                let mon0 = (dow + 6) % 7;
                let h_entry = heat_map.entry((mon0, hr, agent, source_id)).or_default();
                h_entry.sessions.insert(sid);
                h_entry.steps += 1;
            }
        }
    }

    // 3. Tool calls: per-agent error rates, skill counts by agent, MCP usage, bounded incidents
    let tc_sql = format!(
        "SELECT tc.session_id, coalesce(tc.agent, s.agent), coalesce(tc.raw_tool, ''), \
                coalesce(tc.tool_class, ''), tc.ok, coalesce(tc.arg_preview, ''), \
                tc.ts::VARCHAR \
         FROM tool_calls tc \
         JOIN sessions s ON s.session_id = tc.session_id \
         {where_clause}"
    );
    #[derive(Default)]
    struct McpAccum {
        calls: i64,
        errors: i64,
        sessions: HashSet<String>,
    }
    #[derive(Default)]
    struct IncidentAccum {
        occurrences: i64,
        sessions: HashSet<String>,
        agents: BTreeSet<String>,
        last_seen: Option<String>,
    }
    let mut mcp_accum: HashMap<(String, String, String), McpAccum> = HashMap::new();
    let mut agent_skill_accum: HashMap<(String, String), (usize, HashSet<String>)> = HashMap::new();
    let mut incident_accum: HashMap<(&'static str, String, String), IncidentAccum> = HashMap::new();
    let mut tmp_skills = BTreeSet::new();

    {
        let mut stmt = con.prepare(&tc_sql)?;
        let mut rows = stmt.query(params_from_iter(base_params))?;
        while let Some(r) = rows.next()? {
            let sid: String = r.get(0)?;
            if !scoped_sessions.contains(&sid) {
                continue;
            }
            let agent: String = r.get(1)?;
            let raw_tool: String = r.get(2)?;
            let tool_class: String = r.get(3)?;
            let ok_opt: Option<bool> = r.get(4)?;
            let arg_preview: String = r.get(5)?;
            let ts: Option<String> = r.get(6)?;

            let acc = agent_map.entry(agent.clone()).or_default();
            acc.tool_calls += 1;
            if ok_opt == Some(false) {
                acc.tool_errors += 1;

                let cat = classify_incident_category(&raw_tool, &tool_class);
                let inc = incident_accum
                    .entry((cat, raw_tool.clone(), tool_class.clone()))
                    .or_default();
                inc.occurrences += 1;
                inc.sessions.insert(sid.clone());
                inc.agents.insert(agent.clone());
                if let Some(ref t) = ts
                    && inc.last_seen.as_ref().is_none_or(|prev| t > prev)
                {
                    inc.last_seen = Some(t.clone());
                }
            }

            if tool_class.eq_ignore_ascii_case("mcp")
                || raw_tool.to_ascii_lowercase().starts_with("mcp__")
            {
                let (srv, tool) = parse_mcp_server_and_tool(&raw_tool);
                let entry = mcp_accum.entry((agent.clone(), srv, tool)).or_default();
                entry.calls += 1;
                if ok_opt == Some(false) {
                    entry.errors += 1;
                }
                entry.sessions.insert(sid.clone());
            }

            tmp_skills.clear();
            extract_skills_from_call(&raw_tool, &tool_class, &arg_preview, &mut tmp_skills);
            for sk in &tmp_skills {
                let e = agent_skill_accum
                    .entry((agent.clone(), sk.to_ascii_lowercase()))
                    .or_default();
                e.0 += 1;
                e.1.insert(sid.clone());
            }
        }
    }

    // 4. Assemble unpriced models sorted descending by token volume
    let mut unpriced_models: Vec<UnpricedModelRow> = unpriced_model_map
        .into_iter()
        .map(|(model, (steps, tokens))| UnpricedModelRow {
            model,
            steps,
            tokens,
        })
        .collect();
    unpriced_models.sort_by(|a, b| b.tokens.cmp(&a.tokens).then_with(|| a.model.cmp(&b.model)));
    cost_summary.unpriced_models = unpriced_models;

    // 5. Assemble cache-hit ratio summary
    let mut cache_by_agent = BTreeMap::new();
    for (agent, acc) in &agent_map {
        cache_by_agent.insert(
            agent.clone(),
            cache_ratio_from_totals(
                acc.has_cache_signal,
                acc.prompt_denom,
                acc.cache_read_tokens,
            ),
        );
    }
    let overall_cache = cache_ratio_from_totals(
        overall_has_cache_signal,
        overall_prompt_denom,
        overall_cache_read,
    );
    let mut top_sessions: Vec<SessionCacheRow> = sess_cache_map
        .into_iter()
        .map(|(sid, sc)| {
            let model = session_models.get(&sid).and_then(|o| o.clone());
            let ratio = compute_cache_ratio(&sc.agent, model.as_deref(), sc.input, sc.cw, sc.cr);
            let cost_metric = if sc.priced_steps > 0 {
                MetricValue::val(sc.cost)
            } else if sc.unpriced_steps > 0 {
                MetricValue::na("model unpriced")
            } else {
                MetricValue::na("no token counts captured")
            };
            SessionCacheRow {
                session_id: sid,
                agent: sc.agent,
                model,
                cache_hit_ratio: ratio,
                cache_read_tokens: sc.cr,
                input_tokens: sc.input,
                cache_write_tokens: sc.cw,
                estimated_cost_usd: cost_metric,
            }
        })
        .collect();
    top_sessions.sort_by(|a, b| {
        b.cache_read_tokens
            .cmp(&a.cache_read_tokens)
            .then_with(|| b.input_tokens.cmp(&a.input_tokens))
    });
    top_sessions.truncate(20);

    // 6. Per-agent efficiency scorecard (honest `n/a (reason)` when unsupported, never 0)
    let mut scorecard = Vec::new();
    for (agent, acc) in agent_map {
        let tot_tok = acc.normalized_total_tokens;
        let total_tokens = if acc.token_steps > 0 {
            MetricValue::val(tot_tok)
        } else {
            MetricValue::na("agent does not emit per-turn token counts")
        };
        let list_price_cost_usd = if acc.priced_steps > 0 {
            MetricValue::val(acc.estimated_cost_usd)
        } else if acc.unpriced_steps > 0 {
            MetricValue::na("model unpriced in catalog")
        } else {
            MetricValue::na("no token counts captured")
        };
        let tokens_per_response = if acc.token_steps == 0 {
            MetricValue::na("agent does not emit per-turn token counts")
        } else if acc.assistant_turns == 0 {
            MetricValue::na("no assistant turns captured")
        } else {
            MetricValue::val(tot_tok as f64 / acc.assistant_turns as f64)
        };
        let cache_hit_ratio = cache_ratio_from_totals(
            acc.has_cache_signal,
            acc.prompt_denom,
            acc.cache_read_tokens,
        );
        let tool_error_rate = if acc.tool_calls == 0 {
            MetricValue::na("no tool calls captured for agent")
        } else {
            MetricValue::val(acc.tool_errors as f64 / acc.tool_calls as f64)
        };
        let interrupts = if acc.steps_with_text == 0 {
            MetricValue::na("no step text captured for interrupt detection")
        } else {
            MetricValue::val(acc.interrupts)
        };
        let subagent_usage_rate = if acc.sessions == 0 {
            MetricValue::na("no sessions")
        } else {
            MetricValue::val(acc.subagent_sessions as f64 / acc.sessions as f64)
        };

        scorecard.push(AgentScorecardRow {
            agent,
            sessions: acc.sessions,
            assistant_turns: acc.assistant_turns,
            total_tokens,
            list_price_cost_usd,
            unpriced_steps: acc.unpriced_steps,
            unpriced_tokens: acc.unpriced_tokens,
            tokens_per_response,
            cache_hit_ratio,
            tool_calls: acc.tool_calls,
            tool_errors: acc.tool_errors,
            tool_error_rate,
            interrupts,
            subagent_sessions: acc.subagent_sessions,
            subagent_usage_rate,
        });
    }

    // 7. Skill & MCP usage by agent
    let skill_limit = if query.skill_limit == 0 {
        25
    } else {
        query.skill_limit
    };
    let mcp_limit = if query.mcp_limit == 0 {
        25
    } else {
        query.mcp_limit
    };
    let incident_limit = if query.incident_limit == 0 {
        20
    } else {
        query.incident_limit
    };

    let scoped_vec: Vec<String> = scoped_sessions.iter().cloned().collect();
    let top_skills = query_top_skill_counts_filtered(
        db_path,
        Some(&scoped_vec),
        query.since.as_deref(),
        query.until.as_deref(),
        skill_limit,
    )
    .unwrap_or_default();

    let mut skill_usage_by_agent: Vec<AgentSkillUsageRow> = agent_skill_accum
        .into_iter()
        .map(|((agent, skill), (calls, sids))| AgentSkillUsageRow {
            agent,
            skill,
            calls,
            sessions: sids.len(),
        })
        .collect();
    skill_usage_by_agent.sort_by(|a, b| {
        b.calls
            .cmp(&a.calls)
            .then_with(|| a.agent.cmp(&b.agent))
            .then_with(|| a.skill.cmp(&b.skill))
    });
    skill_usage_by_agent.truncate(skill_limit);

    let mut mcp_usage: Vec<McpUsageRow> = mcp_accum
        .into_iter()
        .map(|((agent, server, tool), acc)| McpUsageRow {
            agent,
            server,
            tool,
            calls: acc.calls,
            errors: acc.errors,
            sessions: acc.sessions.len(),
        })
        .collect();
    mcp_usage.sort_by(|a, b| {
        b.calls
            .cmp(&a.calls)
            .then_with(|| a.server.cmp(&b.server))
            .then_with(|| a.tool.cmp(&b.tool))
    });
    mcp_usage.truncate(mcp_limit);

    // 8. Daily timeline & hourly heatmap
    let mut daily_timeline: Vec<TimelineDayRow> = day_map
        .into_iter()
        .map(|((day_utc, agent, source_id), d)| TimelineDayRow {
            day_utc,
            agent,
            source_id,
            sessions: d.sessions.len() as i64,
            steps: d.steps,
            tokens: d.tokens,
            estimated_cost_usd: d.cost,
        })
        .collect();
    daily_timeline.sort_by(|a, b| {
        b.day_utc
            .cmp(&a.day_utc)
            .then_with(|| a.agent.cmp(&b.agent))
    });

    let hourly_heatmap: Vec<HeatmapCell> = heat_map
        .into_iter()
        .map(
            |((weekday_mon0, hour_utc, agent, source_id), h)| HeatmapCell {
                weekday_mon0,
                hour_utc,
                agent,
                source_id,
                sessions: h.sessions.len() as i64,
                steps: h.steps,
            },
        )
        .collect();

    // 9. Bounded incidents (zero raw text)
    let mut incidents: Vec<IncidentCategoryRow> = incident_accum
        .into_iter()
        .map(
            |((category, raw_tool, tool_class), inc)| IncidentCategoryRow {
                category: category.to_string(),
                raw_tool,
                tool_class,
                occurrences: inc.occurrences,
                affected_sessions: inc.sessions.len(),
                agents: inc.agents.into_iter().collect(),
                last_seen: inc.last_seen,
            },
        )
        .collect();
    incidents.sort_by(|a, b| {
        b.occurrences
            .cmp(&a.occurrences)
            .then_with(|| a.category.cmp(&b.category))
    });
    incidents.truncate(incident_limit);

    Ok(AnalyticsReport {
        generated_at,
        pricing_note: PRICING_DISCLAIMER.to_string(),
        total_sessions,
        total_steps,
        total_tool_calls,
        tokens: totals,
        cost_summary,
        cache_hit: CacheHitSummary {
            overall: overall_cache,
            by_agent: cache_by_agent,
            top_sessions,
        },
        scorecard,
        top_skills,
        skill_usage_by_agent,
        mcp_usage,
        daily_timeline,
        hourly_heatmap,
        incidents,
    })
}

/// Render a vault-ready weekly Markdown digest from an [`AnalyticsReport`].
#[must_use]
pub fn render_weekly_digest_markdown(report: &AnalyticsReport, window_days: u32) -> String {
    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!("generated_at: {}\n", report.generated_at));
    out.push_str(&format!("window_days: {window_days}\n"));
    out.push_str("pricing_basis: list_price_estimate\n");
    out.push_str(&format!("total_sessions: {}\n", report.total_sessions));
    out.push_str(&format!(
        "estimated_cost_usd: {:.4}\n",
        report.cost_summary.estimated_cost_usd
    ));
    out.push_str("---\n\n");

    out.push_str(&format!(
        "# Agent-Graph Analytics Digest ({window_days}d)\n\n"
    ));
    out.push_str(&format!("> **Pricing Note:** {}\n\n", report.pricing_note));

    out.push_str("## Summary\n\n");
    out.push_str(&format!(
        "- **Sessions**: {} | **Steps**: {} | **Tool Calls**: {}\n",
        report.total_sessions, report.total_steps, report.total_tool_calls
    ));
    out.push_str(&format!(
        "- **Tokens**: input={}, output={}, cache_write={}, cache_read={}\n",
        report.tokens.input_tokens,
        report.tokens.output_tokens,
        report.tokens.cache_write_tokens,
        report.tokens.cache_read_tokens
    ));
    out.push_str(&format!(
        "- **Cache-Hit Ratio**: {}\n",
        report.cache_hit.overall.format_pct()
    ));
    out.push_str(&format!(
        "- **Estimated List-Price Cost**: ${:.4} (priced_steps={}, local_zero_rated={}, unpriced_steps={}, unpriced_tokens={})\n\n",
        report.cost_summary.estimated_cost_usd,
        report.cost_summary.priced_steps,
        report.cost_summary.local_zero_rated_steps,
        report.cost_summary.unpriced_steps,
        report.cost_summary.unpriced_tokens
    ));

    if !report.cost_summary.unpriced_models.is_empty() {
        out.push_str("### Unpriced Models (kept visibly unpriced)\n\n");
        out.push_str("| Model | Steps | Tokens |\n|---|---:|---:|\n");
        for um in report.cost_summary.unpriced_models.iter().take(10) {
            out.push_str(&format!(
                "| `{}` | {} | {} |\n",
                um.model, um.steps, um.tokens
            ));
        }
        out.push('\n');
    }

    out.push_str("## Per-Agent Efficiency Scorecard\n\n");
    if report.scorecard.is_empty() {
        out.push_str("_No sessions matched the requested window._\n\n");
    } else {
        out.push_str(
            "| Agent | Sessions | Turns | List-Price Cost (Est.) | Tokens/Resp | Cache Hit | Tool Error | Interrupts | Subagent Rate |\n\
             |---|---:|---:|---:|---:|---:|---:|---:|---:|\n",
        );
        for row in &report.scorecard {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                row.agent,
                row.sessions,
                row.assistant_turns,
                row.list_price_cost_usd.format_usd(),
                row.tokens_per_response.format_f1(),
                row.cache_hit_ratio.format_pct(),
                row.tool_error_rate.format_pct(),
                row.interrupts.format_int(),
                row.subagent_usage_rate.format_pct(),
            ));
        }
        out.push('\n');
    }

    if !report.top_skills.is_empty() {
        out.push_str(
            "## Top Skills\n\n| Skill | Calls | Sessions | Agents |\n|---|---:|---:|---|\n",
        );
        for sk in report.top_skills.iter().take(15) {
            out.push_str(&format!(
                "| `{}` | {} | {} | {} |\n",
                sk.skill,
                sk.calls,
                sk.sessions,
                sk.agents.join(", ")
            ));
        }
        out.push('\n');
    }

    if !report.mcp_usage.is_empty() {
        out.push_str("## MCP Tool Usage by Agent\n\n| Agent | Server | Tool | Calls | Errors | Sessions |\n|---|---|---|---:|---:|---:|\n");
        for m in report.mcp_usage.iter().take(15) {
            out.push_str(&format!(
                "| {} | `{}` | `{}` | {} | {} | {} |\n",
                m.agent, m.server, m.tool, m.calls, m.errors, m.sessions
            ));
        }
        out.push('\n');
    }

    if !report.daily_timeline.is_empty() {
        out.push_str("## Activity Timeline (Recent UTC Days)\n\n| Day (UTC) | Agent | Source | Sessions | Steps | Tokens | Est. List Cost |\n|---|---|---|---:|---:|---:|---:|\n");
        for d in report.daily_timeline.iter().take(21) {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | ${:.4} |\n",
                d.day_utc,
                d.agent,
                d.source_id,
                d.sessions,
                d.steps,
                d.tokens,
                d.estimated_cost_usd
            ));
        }
        out.push('\n');
    }

    if !report.incidents.is_empty() {
        out.push_str("## Recurring Failure Categories (Bounded, Metadata-Only)\n\n| Category | Tool | Class | Failures | Sessions | Agents | Last Seen |\n|---|---|---|---:|---:|---|---|\n");
        for inc in &report.incidents {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | {} | {} | {} | {} |\n",
                inc.category,
                inc.raw_tool,
                inc.tool_class,
                inc.occurrences,
                inc.affected_sessions,
                inc.agents.join(", "),
                inc.last_seen.as_deref().unwrap_or("-"),
            ));
        }
        out.push('\n');
    }

    out
}

#[cfg(test)]
mod cache_inclusive_tests {
    use super::*;

    #[test]
    fn qwen_prompt_tokens_already_include_cached_tokens() {
        assert_eq!(
            normalized_prompt_tokens("qwen", Some("qwen3-coder-plus"), 1200, 0, 800),
            1200
        );
        assert_eq!(
            normalized_prompt_tokens("gemini_cli", Some("gemini-2.5-pro"), 1200, 0, 800),
            1200
        );
        assert_eq!(
            normalized_prompt_tokens("claude_code", Some("claude-opus-4"), 1200, 0, 800),
            2000
        );
    }
}

//! Timestamp parsing matching Python's `core.parse_ts` semantics.

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

fn ts_clean_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(\.\d{3})\d+").expect("valid ts_clean regex"))
}

/// Parse an epoch number or ISO-8601 string into a UTC `NaiveDateTime`.
#[must_use]
pub fn parse_ts(value: Option<&Value>) -> Option<NaiveDateTime> {
    let value = value?;
    match value {
        Value::Number(num) => {
            let v = num.as_f64()?;
            if !v.is_finite() {
                return None;
            }
            let abs = v.abs();
            let seconds = if abs >= 1e18 {
                v / 1_000_000_000.0
            } else if abs >= 1e15 {
                v / 1_000_000.0
            } else if abs >= 1e12 {
                v / 1_000.0
            } else {
                v
            };
            let micros = (seconds * 1_000_000.0).round();
            if !micros.is_finite() || micros < (i64::MIN as f64) || micros > (i64::MAX as f64) {
                return None;
            }
            DateTime::from_timestamp_micros(micros as i64).map(|dt| dt.naive_utc())
        }
        Value::String(raw) => parse_ts_str(raw),
        _ => None,
    }
}

/// Parse a timestamp string into a UTC `NaiveDateTime`, trimming sub-millisecond digits to 3 decimals.
#[must_use]
pub fn parse_ts_str(raw: &str) -> Option<NaiveDateTime> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned = ts_clean_re()
        .replace_all(trimmed, "$1")
        .replace('Z', "+00:00");

    if let Ok(dt) = DateTime::parse_from_rfc3339(&cleaned) {
        return Some(dt.with_timezone(&Utc).naive_utc());
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%dT%H:%M:%S%:z",
        "%Y-%m-%d %H:%M:%S%:z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(&cleaned, fmt) {
            return Some(dt.with_timezone(&Utc).naive_utc());
        }
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(&cleaned, fmt) {
            return Some(ndt);
        }
    }
    if let Ok(date) = NaiveDate::parse_from_str(&cleaned, "%Y-%m-%d") {
        return date.and_hms_opt(0, 0, 0);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Timelike;
    use serde_json::json;

    #[test]
    fn parses_z_and_trims_sub_ms() {
        let dt = parse_ts(Some(&json!("2026-10-31T08:14:49.123456789Z"))).unwrap();
        assert_eq!(dt.and_utc().timestamp(), 1_793_434_489);
        assert_eq!(dt.nanosecond(), 123_000_000);
    }

    #[test]
    fn parses_epoch_seconds_and_millis() {
        let s = parse_ts(Some(&json!(1_700_000_000))).unwrap();
        let ms = parse_ts(Some(&json!(1_700_000_000_123_i64))).unwrap();
        assert_eq!(s.and_utc().timestamp(), 1_700_000_000);
        assert_eq!(ms.and_utc().timestamp_millis(), 1_700_000_000_123);
    }

    #[test]
    fn parses_epoch_seconds_millis_micros_and_nanos() {
        let sec = parse_ts(Some(&json!(1_795_794_169))).unwrap();
        let ms = parse_ts(Some(&json!(1_795_794_169_123i64))).unwrap();
        let us = parse_ts(Some(&json!(1_795_794_169_123_456i64))).unwrap();
        let ns = parse_ts(Some(&json!(1_795_794_169_123_456_789i64))).unwrap();
        assert_eq!(sec.and_utc().timestamp(), 1_795_794_169);
        assert_eq!(ms.and_utc().timestamp(), 1_795_794_169);
        assert_eq!(us.and_utc().timestamp(), 1_795_794_169);
        assert_eq!(ns.and_utc().timestamp(), 1_795_794_169);
        assert_eq!(us.nanosecond(), 123_456_000);
    }

    #[test]
    fn converts_offset_to_utc() {
        let dt = parse_ts_str("2026-10-31T04:14:49.5-04:00").unwrap();
        assert_eq!(
            dt.format("%Y-%m-%dT%H:%M:%S%.3f").to_string(),
            "2026-10-31T08:14:49.500"
        );
    }
}

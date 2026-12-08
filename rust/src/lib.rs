//! Zero-dependency Rust Stripe Dahlia 15-significant-digit decimal normalizer
//! and SplitMix64 idempotency deduplicator.

use std::collections::HashSet;

const MAX_SIG_DIGITS: usize = 15;

/// Deterministic 64-bit SplitMix64 hash over FNV-1a seed.
pub fn splitmix64(bytes: &[u8]) -> u64 {
    let mut z: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        z ^= u64::from(b);
        z = z.wrapping_mul(0x0100_0000_01b3);
    }
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Normalize a non-negative decimal string to <= 15 significant digits (ROUND_HALF_UP).
pub fn normalize_dahlia_decimal(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty decimal string".to_string());
    }
    if s.starts_with('-') {
        return Err(format!("negative meter quantity rejected: {s}"));
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    if s.eq_ignore_ascii_case("nan") || s.eq_ignore_ascii_case("inf") || s.eq_ignore_ascii_case("infinity") {
        return Err(format!("non-finite meter quantity rejected: {s}"));
    }

    let mut parts = s.split('.');
    let int_part = parts.next().unwrap_or("");
    let frac_part = parts.next();
    if parts.next().is_some() {
        return Err(format!("invalid decimal format: {s}"));
    }
    if int_part.is_empty() && frac_part.unwrap_or("").is_empty() {
        return Err(format!("invalid decimal format: {s}"));
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.unwrap_or("").bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("non-numeric meter quantity: {s}"));
    }

    let frac = frac_part.unwrap_or("");
    let frac_len = frac.len() as isize;
    let mut digits: Vec<u8> = Vec::with_capacity(int_part.len() + frac.len());
    for b in int_part.bytes().chain(frac.bytes()) {
        digits.push(b - b'0');
    }

    let first_nz = match digits.iter().position(|&d| d != 0) {
        Some(idx) => idx,
        None => return Ok("0".to_string()),
    };

    let mut sig: Vec<u8> = digits[first_nz..].to_vec();
    let mut scale = frac_len;

    if sig.len() > MAX_SIG_DIGITS {
        let drop_count = sig.len() - MAX_SIG_DIGITS;
        let round_digit = sig[MAX_SIG_DIGITS];
        sig.truncate(MAX_SIG_DIGITS);
        scale -= drop_count as isize;
        if round_digit >= 5 {
            let mut carry = 1u8;
            for d in sig.iter_mut().rev() {
                let sum = *d + carry;
                *d = sum % 10;
                carry = sum / 10;
                if carry == 0 {
                    break;
                }
            }
            if carry > 0 {
                sig.insert(0, carry);
            }
        }
    }

    render_fixed_point(&sig, scale)
}

fn render_fixed_point(sig: &[u8], scale: isize) -> Result<String, String> {
    if sig.iter().all(|&d| d == 0) {
        return Ok("0".to_string());
    }
    let mut raw = String::with_capacity(sig.len() + 16);
    if scale <= 0 {
        for &d in sig {
            raw.push((b'0' + d) as char);
        }
        for _ in 0..(-scale) {
            raw.push('0');
        }
        return Ok(raw);
    }

    let scale_u = scale as usize;
    if sig.len() <= scale_u {
        raw.push_str("0.");
        for _ in 0..(scale_u - sig.len()) {
            raw.push('0');
        }
        for &d in sig {
            raw.push((b'0' + d) as char);
        }
    } else {
        let split = sig.len() - scale_u;
        for &d in &sig[..split] {
            raw.push((b'0' + d) as char);
        }
        raw.push('.');
        for &d in &sig[split..] {
            raw.push((b'0' + d) as char);
        }
    }

    if raw.contains('.') {
        while raw.ends_with('0') {
            raw.pop();
        }
        if raw.ends_with('.') {
            raw.pop();
        }
    }
    Ok(if raw.is_empty() { "0".to_string() } else { raw })
}

/// In-memory O(1) SplitMix64 idempotency deduplicator for high-throughput meter ingestion.
#[derive(Default, Debug)]
pub struct IdempotencyDeduplicator {
    seen: HashSet<u64>,
}

impl IdempotencyDeduplicator {
    pub fn new() -> Self {
        Self {
            seen: HashSet::new(),
        }
    }

    pub fn key_hash(tenant_id: &str, event_name: &str, event_ref: &str) -> u64 {
        let canonical = format!("{tenant_id}\x1f{event_name}\x1f{event_ref}");
        splitmix64(canonical.as_bytes())
    }

    /// Returns `true` if the event is new and inserted, `false` if it is a duplicate replay.
    pub fn check_and_insert(&mut self, tenant_id: &str, event_name: &str, event_ref: &str) -> bool {
        let h = Self::key_hash(tenant_id, event_name, event_ref);
        self.seen.insert(h)
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dahlia_normalizer_cases() {
        assert_eq!(normalize_dahlia_decimal("0.30000000000000004").unwrap(), "0.3");
        assert_eq!(
            normalize_dahlia_decimal("1234567890.123456789").unwrap(),
            "1234567890.12346"
        );
        assert_eq!(
            normalize_dahlia_decimal("1234567890123456").unwrap(),
            "1234567890123460"
        );
        assert_eq!(normalize_dahlia_decimal("0.0000").unwrap(), "0");
        assert_eq!(normalize_dahlia_decimal("100.500").unwrap(), "100.5");
        assert!(normalize_dahlia_decimal("-1.5").is_err());
        assert!(normalize_dahlia_decimal("NaN").is_err());
    }

    #[test]
    fn test_splitmix64_deduplicator() {
        let mut dedup = IdempotencyDeduplicator::new();
        assert!(dedup.check_and_insert("t1", "api.tokens", "req_1"));
        assert!(!dedup.check_and_insert("t1", "api.tokens", "req_1"));
        assert!(dedup.check_and_insert("t1", "api.tokens", "req_2"));
        assert_eq!(dedup.len(), 2);
    }
}

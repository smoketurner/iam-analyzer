//! Condition operator evaluation.
//!
//! Implements all AWS IAM condition operators with support for:
//! - String operators (StringEquals, StringLike, etc.)
//! - Numeric operators (NumericEquals, NumericLessThan, etc.)
//! - Date operators (DateEquals, DateLessThan, etc.)
//! - Boolean operator (Bool)
//! - IP address operators (IpAddress, NotIpAddress)
//! - ARN operators (ArnEquals, ArnLike, etc.)
//! - Null operator (key existence check)
//! - Set operators (ForAllValues, ForAnyValue)
//! - IfExists modifier

use crate::arn::Arn;
use crate::arn::pattern::Glob;
use crate::error::{Error, Result};
use crate::policy::{BaseOperator, ConditionOperator};
use ipnet::IpNet;
use std::net::IpAddr;

/// A condition value from a policy, after policy variables are resolved.
///
/// Holds the value as text, for exact comparisons, and as a [`Glob`], for the
/// `*Like` operators. The two differ only where the policy used `${*}` or
/// `${?}`: in the text these are plain `*` and `?`, and in the glob they match
/// only a literal `*` or `?`.
///
/// A value can also be null: one that used a policy variable whose key has no
/// value in the request (see [`PolicyValue::null`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyValue {
    text: String,
    glob: Glob,
    is_null: bool,
}

impl PolicyValue {
    /// A value whose `*` and `?` are wildcards in pattern operators.
    pub fn new(text: impl Into<String>) -> Self {
        let text = text.into();
        let glob = Glob::new(&text);
        Self {
            text,
            glob,
            is_null: false,
        }
    }

    /// A null value, from a policy variable with no value in the request.
    ///
    /// AWS: positive operators such as `StringEquals` and `StringLike` do not
    /// match a null value, and negated operators such as `StringNotEquals` and
    /// `StringNotLike` do. `written` is the value as written in the policy,
    /// kept for display.
    pub fn null(written: impl Into<String>) -> Self {
        Self {
            text: written.into(),
            glob: Glob::default(),
            is_null: true,
        }
    }

    /// A value with a separately built pattern, as from
    /// [`PolicyValue::resolve`].
    pub fn with_glob(text: impl Into<String>, glob: Glob) -> Self {
        Self {
            text: text.into(),
            glob,
            is_null: false,
        }
    }

    /// True for a null value; see [`PolicyValue::null`].
    pub fn is_null(&self) -> bool {
        self.is_null
    }

    /// The value as text (for a null value, as written in the policy).
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The value as a pattern.
    pub fn glob(&self) -> &Glob {
        &self.glob
    }
}

/// Evaluate a condition block against the request context.
pub struct ConditionEvaluator;

impl ConditionEvaluator {
    const NANOS_PER_SECOND: i128 = 1_000_000_000;

    /// Evaluate a single condition.
    ///
    /// # Arguments
    /// * `operator` - The condition operator (e.g., "StringEquals", "ForAllValues:StringLike")
    /// * `context_values` - Values from the request context (may be None if key doesn't exist)
    /// * `policy_values` - Values from the policy condition
    ///
    /// # Returns
    /// * `Ok(true)` if the condition matches
    /// * `Ok(false)` if the condition does not match
    /// * `Err` if the condition cannot be evaluated (e.g., invalid operator)
    pub fn evaluate(
        operator: &str,
        context_values: Option<&Vec<String>>,
        policy_values: &[String],
    ) -> Result<bool> {
        let policy_values: Vec<PolicyValue> = policy_values
            .iter()
            .map(|v| PolicyValue::new(v.as_str()))
            .collect();
        Self::evaluate_values(operator, context_values, &policy_values)
    }

    /// Evaluate a single condition against resolved policy values.
    ///
    /// Same as [`evaluate`](Self::evaluate), but takes [`PolicyValue`]s, so a
    /// literal `*` or `?` from `${*}` or `${?}` is not read as a wildcard.
    pub fn evaluate_values(
        operator: &str,
        context_values: Option<&Vec<String>>,
        policy_values: &[PolicyValue],
    ) -> Result<bool> {
        let parsed = ConditionOperator::parse(operator);

        // Handle Null operator specially
        if parsed.kind == Some(BaseOperator::Null) {
            return Self::evaluate_null(context_values, policy_values);
        }

        // AWS: "If the key is not present, evaluate the condition element as true."
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
        // ForAnyValue is an exception, so it falls through to the next rule. AWS
        // documents "if the context key is not present in the request, the policy
        // evaluates as No match" for it, but not for the two combined. That is AWS's
        // recorded decisions: the `ForAnyValue-*IfExists*` cases in
        // `crates/iam-analyzer-conformance`.
        if parsed.if_exists && !parsed.for_any_value && context_values.is_none() {
            return Ok(true);
        }

        // Key absent, no IfExists. AWS: "If the policy condition requires that
        // the key is not matched, such as StringNotLike or ArnNotLike, and the
        // right key is not present, the condition is true." ForAllValues "also
        // returns true if there are no context keys in the request";
        // ForAnyValue returns false. Otherwise the values do not match.
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html
        let context_values = match context_values {
            Some(v) => v,
            None => {
                return Ok(if parsed.for_all_values {
                    true
                } else if parsed.for_any_value {
                    false
                } else {
                    parsed.is_negated()
                });
            }
        };

        // Not covered by the AWS documentation: a request value that is not an ARN.
        // AWS's recorded decisions (the `*-not-an-arn` cases in
        // `crates/iam-analyzer-conformance`) are that one such value makes an ARN
        // condition false, negated or not, whatever the set operator.
        if matches!(
            parsed.kind,
            Some(
                BaseOperator::ArnEquals
                    | BaseOperator::ArnLike
                    | BaseOperator::ArnNotEquals
                    | BaseOperator::ArnNotLike
            )
        ) && context_values
            .iter()
            .any(|value| Arn::parse(value).is_err())
        {
            return Ok(false);
        }

        // Handle set operators
        if parsed.for_all_values {
            Self::evaluate_for_all_values(&parsed, context_values, policy_values)
        } else if parsed.for_any_value {
            Self::evaluate_for_any_value(&parsed, context_values, policy_values)
        } else if parsed.is_negated() {
            // Negated operators use AND/NOR logic for multiple policy values
            Self::evaluate_negated_match(&parsed, context_values, policy_values)
        } else {
            // Default: any context value must match any policy value (OR logic)
            Self::evaluate_any_match(&parsed, context_values, policy_values)
        }
    }

    /// Evaluate ForAllValues: every context value must match at least one policy value.
    ///
    /// For negated operators (e.g., `StringNotEquals`), AWS defines:
    /// `ForAllValues:StringNotEquals(C, P) = NOT(ForAnyValue:StringEquals(C, P))`
    /// — the condition is true only when no context value matches any policy value via
    /// the corresponding positive operator.
    fn evaluate_for_all_values(
        operator: &ConditionOperator,
        context_values: &[String],
        policy_values: &[PolicyValue],
    ) -> Result<bool> {
        // Empty context values satisfy ForAllValues
        if context_values.is_empty() {
            return Ok(true);
        }

        // For negated operators, apply NOR semantics: return true only if no context
        // value matches any policy value via the positive counterpart operator.
        // This implements: ForAllValues:NegOp(C,P) = NOT(ForAnyValue:PosOp(C,P)).
        if let Some(positive) = operator.kind.and_then(BaseOperator::positive_counterpart) {
            for ctx_val in context_values {
                for policy_val in policy_values {
                    if Self::compare(positive, ctx_val, policy_val)? {
                        return Ok(false);
                    }
                }
            }
            return Ok(true);
        }

        for ctx_val in context_values {
            let mut found_match = false;
            for policy_val in policy_values {
                if Self::compare_single(operator, ctx_val, policy_val)? {
                    found_match = true;
                    break;
                }
            }
            if !found_match {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Evaluate ForAnyValue: at least one context value must match at least one policy value.
    ///
    /// For negated operators (e.g., `StringNotEquals`), AWS defines:
    /// `ForAnyValue:StringNotEquals(C, P) = NOT(ForAllValues:StringEquals(C, P))`
    /// — the condition is true when at least one context value differs from every
    /// policy value via the corresponding positive operator.
    fn evaluate_for_any_value(
        operator: &ConditionOperator,
        context_values: &[String],
        policy_values: &[PolicyValue],
    ) -> Result<bool> {
        // For negated operators, apply NOR semantics: true iff there exists a context
        // value that does not match ANY policy value via the positive counterpart.
        // This implements: ForAnyValue:NegOp(C,P) = NOT(ForAllValues:PosOp(C,P)).
        if let Some(positive) = operator.kind.and_then(BaseOperator::positive_counterpart) {
            for ctx_val in context_values {
                let mut matched_any = false;
                for policy_val in policy_values {
                    if Self::compare(positive, ctx_val, policy_val)? {
                        matched_any = true;
                        break;
                    }
                }
                if !matched_any {
                    return Ok(true);
                }
            }
            return Ok(false);
        }

        for ctx_val in context_values {
            for policy_val in policy_values {
                if Self::compare_single(operator, ctx_val, policy_val)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Default evaluation: at least one context value must match at least one policy value.
    fn evaluate_any_match(
        operator: &ConditionOperator,
        context_values: &[String],
        policy_values: &[PolicyValue],
    ) -> Result<bool> {
        for ctx_val in context_values {
            for policy_val in policy_values {
                if Self::compare_single(operator, ctx_val, policy_val)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Evaluate negated operators with NOR semantics:
    /// For at least one context value, ALL comparisons with policy values must return true.
    /// (i.e., the context value must be different from ALL policy values)
    ///
    /// This differs from positive operators which use OR logic (match ANY policy value).
    fn evaluate_negated_match(
        operator: &ConditionOperator,
        context_values: &[String],
        policy_values: &[PolicyValue],
    ) -> Result<bool> {
        // Special case: no policy values means nothing to compare against
        if policy_values.is_empty() {
            return Ok(true);
        }

        for ctx_val in context_values {
            let mut all_pass = true;
            for policy_val in policy_values {
                if !Self::compare_single(operator, ctx_val, policy_val)? {
                    // This context value matched a policy value it shouldn't have
                    all_pass = false;
                    break;
                }
            }
            if all_pass {
                // This context value is different from ALL policy values
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Evaluate Null operator: checks if the key exists.
    fn evaluate_null(
        context_values: Option<&Vec<String>>,
        policy_values: &[PolicyValue],
    ) -> Result<bool> {
        let expect_null = policy_values
            .first()
            .is_none_or(|v| v.text().eq_ignore_ascii_case("true"));

        let key_exists = context_values.is_some_and(|values| !values.is_empty());

        // Null: true means key should NOT exist
        // Null: false means key should exist
        Ok(if expect_null { !key_exists } else { key_exists })
    }

    /// Compare a single context value against a single policy value.
    fn compare_single(
        operator: &ConditionOperator,
        context_val: &str,
        policy: &PolicyValue,
    ) -> Result<bool> {
        // A null policy value is neither equal to nor like anything: positive
        // operators fail and negated operators pass.
        if policy.is_null() {
            return Ok(operator.is_negated());
        }
        let kind = operator
            .kind
            .ok_or_else(|| Error::UnknownOperator(operator.base.clone()))?;
        Self::compare(kind, context_val, policy)
    }

    /// Compare a single context value against a single policy value with a
    /// known base operator.
    #[expect(
        clippy::float_cmp,
        reason = "NumericEquals and NumericNotEquals compare exact values"
    )]
    fn compare(operator: BaseOperator, context_val: &str, policy: &PolicyValue) -> Result<bool> {
        use BaseOperator as Op;
        if policy.is_null() {
            return Ok(operator.is_negated());
        }
        let policy_val = policy.text();
        match operator {
            // String operators
            Op::StringEquals => Ok(context_val == policy_val),
            Op::StringNotEquals => Ok(context_val != policy_val),
            Op::StringEqualsIgnoreCase => Ok(context_val.eq_ignore_ascii_case(policy_val)),
            Op::StringNotEqualsIgnoreCase => Ok(!context_val.eq_ignore_ascii_case(policy_val)),
            Op::StringLike => Ok(policy.glob().matches(context_val)),
            Op::StringNotLike => Ok(!policy.glob().matches(context_val)),

            // Numeric operators
            Op::NumericEquals => Self::compare_numeric(context_val, policy_val, |a, b| a == b),
            Op::NumericNotEquals => Self::compare_numeric(context_val, policy_val, |a, b| a != b),
            Op::NumericLessThan => Self::compare_numeric(context_val, policy_val, |a, b| a < b),
            Op::NumericLessThanEquals => {
                Self::compare_numeric(context_val, policy_val, |a, b| a <= b)
            }
            Op::NumericGreaterThan => Self::compare_numeric(context_val, policy_val, |a, b| a > b),
            Op::NumericGreaterThanEquals => {
                Self::compare_numeric(context_val, policy_val, |a, b| a >= b)
            }

            // Date operators
            Op::DateEquals => Self::compare_date(context_val, policy_val, |a, b| a == b),
            Op::DateNotEquals => Self::compare_date(context_val, policy_val, |a, b| a != b),
            Op::DateLessThan => Self::compare_date(context_val, policy_val, |a, b| a < b),
            Op::DateLessThanEquals => Self::compare_date(context_val, policy_val, |a, b| a <= b),
            Op::DateGreaterThan => Self::compare_date(context_val, policy_val, |a, b| a > b),
            Op::DateGreaterThanEquals => Self::compare_date(context_val, policy_val, |a, b| a >= b),

            // Boolean operator
            Op::Bool => {
                let ctx_bool = Self::parse_bool(context_val)?;
                let policy_bool = Self::parse_bool(policy_val)?;
                Ok(ctx_bool == policy_bool)
            }

            // Binary operator (base64 comparison)
            Op::BinaryEquals => Ok(context_val == policy_val),

            // IP address operators
            Op::IpAddress => Self::ip_in_cidr(context_val, policy_val),
            Op::NotIpAddress => Self::ip_in_cidr(context_val, policy_val).map(|r| !r),

            // ARN operators
            // AWS: "The ArnEquals and ArnLike condition operators behave
            // identically", as do ArnNotEquals and ArnNotLike.
            // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
            Op::ArnEquals | Op::ArnLike => {
                // Match segment by segment as an ARN pattern
                match Arn::parse(context_val) {
                    Ok(arn) => Ok(policy.glob().matches_arn(&arn).unwrap_or(false)),
                    Err(_) => Ok(false),
                }
            }
            Op::ArnNotEquals | Op::ArnNotLike => match Arn::parse(context_val) {
                Ok(arn) => Ok(policy.glob().matches_arn(&arn).is_none_or(|m| !m)),
                Err(_) => Ok(false),
            },

            // Handled by `evaluate_null` before any comparison.
            Op::Null => Err(Error::UnknownOperator(operator.to_string())),
        }
    }

    /// Compare two numeric values.
    fn compare_numeric<F>(context_val: &str, policy_val: &str, cmp: F) -> Result<bool>
    where
        F: Fn(f64, f64) -> bool,
    {
        let ctx: f64 = context_val
            .parse()
            .map_err(|_| Error::InvalidConditionValue {
                operator: "Numeric".to_string(),
                message: format!("cannot parse '{}' as number", context_val),
            })?;
        let policy: f64 = policy_val
            .parse()
            .map_err(|_| Error::InvalidConditionValue {
                operator: "Numeric".to_string(),
                message: format!("cannot parse '{}' as number", policy_val),
            })?;
        Ok(cmp(ctx, policy))
    }

    /// True if `value` can be compared by a Date operator.
    pub fn is_date(value: &str) -> bool {
        Self::parse_date_to_epoch(value).is_ok()
    }

    /// Parse a Date condition value to nanoseconds since the epoch.
    ///
    /// AWS: date/time values must use "one of the W3C implementations of the ISO
    /// 8601 date formats" or epoch (UNIX) time. An integer is read as epoch
    /// seconds; anything else must be exactly one of the W3C profile's forms (see
    /// [`Self::parse_w3c_datetime`]).
    fn parse_date_to_epoch(s: &str) -> Result<i128> {
        if let Ok(epoch) = s.parse::<i64>() {
            return Ok(i128::from(epoch).saturating_mul(Self::NANOS_PER_SECOND));
        }
        Self::parse_w3c_datetime(s).ok_or_else(|| Error::InvalidConditionValue {
            operator: "Date".to_string(),
            message: format!(
                "invalid date '{}': expected epoch seconds or a W3C ISO 8601 date \
                 (YYYY-MM-DD, YYYY-MM-DDThh:mm:ssZ, ...)",
                s
            ),
        })
    }

    /// Parse a date in the W3C profile of ISO 8601
    /// (<https://www.w3.org/TR/NOTE-datetime>) to nanoseconds since the epoch.
    ///
    /// The profile allows exactly these forms, with exactly this punctuation:
    ///
    /// | Form | Example |
    /// |---|---|
    /// | `YYYY` | `1997` |
    /// | `YYYY-MM` | `1997-07` |
    /// | `YYYY-MM-DD` | `1997-07-16` |
    /// | `YYYY-MM-DDThh:mmTZD` | `1997-07-16T19:20+01:00` |
    /// | `YYYY-MM-DDThh:mm:ssTZD` | `1997-07-16T19:20:30+01:00` |
    /// | `YYYY-MM-DDThh:mm:ss.sTZD` | `1997-07-16T19:20:30.45+01:00` |
    ///
    /// `TZD` is `Z` or `+hh:mm` / `-hh:mm`; hours are 00-23, minutes and seconds
    /// 00-59, and the fraction is one or more digits. A date without a time is the
    /// start of that period in UTC. A bare `YYYY` never reaches this function,
    /// since [`Self::parse_date_to_epoch`] reads integers as epoch seconds first.
    ///
    /// A fraction of a second counts. AWS does not document this; it is AWS's
    /// recorded decisions, the `Date-fraction*` cases in
    /// `crates/iam-analyzer-conformance`. Digits past the ninth are dropped, which
    /// is an assumption.
    fn parse_w3c_datetime(s: &str) -> Option<i128> {
        let b = s.as_bytes();
        let digits = |start: usize, len: usize| -> Option<i64> {
            let field = b.get(start..)?.get(..len)?;
            field.iter().try_fold(0i64, |n, d| {
                let digit = char::from(*d).to_digit(10)?;
                n.checked_mul(10)?.checked_add(i64::from(digit))
            })
        };
        let clock = |hours: i64, minutes: i64, seconds: i64| -> Option<i64> {
            let minutes = hours.checked_mul(60)?.checked_add(minutes)?;
            minutes.checked_mul(60)?.checked_add(seconds)
        };
        let expect = |at: usize, c: u8| (b.get(at) == Some(&c)).then_some(());

        let year = digits(0, 4)?;
        let (month, day) = if b.len() == 4 {
            // Only reachable for a year that isn't a valid epoch integer, which
            // four ASCII digits always are; kept so the forms read as the spec.
            (1, 1)
        } else {
            expect(4, b'-')?;
            let month = digits(5, 2)?;
            if b.len() == 7 {
                (month, 1)
            } else {
                expect(7, b'-')?;
                (month, digits(8, 2)?)
            }
        };
        let date = jiff::civil::Date::new(
            i16::try_from(year).ok()?,
            i8::try_from(month).ok()?,
            i8::try_from(day).ok()?,
        )
        .ok()?;
        let days = date
            .since(jiff::civil::Date::constant(1970, 1, 1))
            .ok()?
            .get_days();
        let midnight = i64::from(days).checked_mul(86_400)?;
        // YYYY, YYYY-MM and YYYY-MM-DD end here; anything longer has a time
        if matches!(b.len(), 4 | 7 | 10) {
            return i128::from(midnight).checked_mul(Self::NANOS_PER_SECOND);
        }

        expect(10, b'T')?;
        let hour = digits(11, 2)?;
        expect(13, b':')?;
        let minute = digits(14, 2)?;
        let mut at = 16;
        let mut second = 0;
        let mut nanos = 0;
        if b.get(at) == Some(&b':') {
            second = digits(17, 2)?;
            at = 19;
            if b.get(at) == Some(&b'.') {
                let fraction = b.get(20..)?;
                let fraction = fraction.iter().take_while(|d| d.is_ascii_digit()).count();
                if fraction == 0 {
                    return None;
                }
                let kept = fraction.min(9);
                let dropped_zeros = 9_u32.checked_sub(u32::try_from(kept).ok()?)?;
                nanos = digits(20, kept)?.checked_mul(10_i64.checked_pow(dropped_zeros)?)?;
                at = fraction.checked_add(20)?;
            }
        }
        if hour > 23 || minute > 59 || second > 59 {
            return None;
        }

        let offset = match b.get(at..)? {
            b"Z" => 0,
            [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
                let (hours, minutes) = (
                    digits(at.checked_add(1)?, 2)?,
                    digits(at.checked_add(4)?, 2)?,
                );
                if hours > 23 || minutes > 59 {
                    return None;
                }
                let offset = clock(hours, minutes, 0)?;
                if *sign == b'-' {
                    offset.checked_neg()?
                } else {
                    offset
                }
            }
            _ => return None,
        };

        let seconds = midnight
            .checked_add(clock(hour, minute, second)?)?
            .checked_sub(offset)?;
        i128::from(seconds)
            .checked_mul(Self::NANOS_PER_SECOND)?
            .checked_add(i128::from(nanos))
    }

    /// Compare two date values.
    fn compare_date<F>(context_val: &str, policy_val: &str, cmp: F) -> Result<bool>
    where
        F: Fn(i128, i128) -> bool,
    {
        let ctx = Self::parse_date_to_epoch(context_val)?;
        let policy = Self::parse_date_to_epoch(policy_val)?;
        Ok(cmp(ctx, policy))
    }

    /// Parse a boolean value.
    fn parse_bool(s: &str) -> Result<bool> {
        match s.to_lowercase().as_str() {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            _ => Err(Error::InvalidConditionValue {
                operator: "Bool".to_string(),
                message: format!("cannot parse '{}' as boolean", s),
            }),
        }
    }

    /// Check if an IP address is within a CIDR range.
    pub fn ip_in_cidr(ip_str: &str, cidr: &str) -> Result<bool> {
        let ip: IpAddr = ip_str.parse().map_err(|_| Error::InvalidConditionValue {
            operator: "IpAddress".to_string(),
            message: format!("invalid IP address: {}", ip_str),
        })?;

        // Handle CIDR with or without prefix length
        let network: IpNet = if cidr.contains('/') {
            cidr.parse().map_err(|_| Error::InvalidConditionValue {
                operator: "IpAddress".to_string(),
                message: format!("invalid CIDR network: {}", cidr),
            })?
        } else {
            // No prefix, treat as single host (/32 for IPv4, /128 for IPv6)
            let addr: IpAddr = cidr.parse().map_err(|_| Error::InvalidConditionValue {
                operator: "IpAddress".to_string(),
                message: format!("invalid CIDR network: {}", cidr),
            })?;
            match addr {
                IpAddr::V4(v4) => IpNet::V4(ipnet::Ipv4Net::from(v4)),
                IpAddr::V6(v6) => IpNet::V6(ipnet::Ipv6Net::from(v6)),
            }
        };

        Ok(network.contains(&ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ===================
    // String operator tests
    // ===================

    #[test]
    fn test_string_equals() {
        let ctx = vec!["foo".to_string()];
        let policy = vec!["foo".to_string()];
        assert!(ConditionEvaluator::evaluate("StringEquals", Some(&ctx), &policy).unwrap());

        let policy = vec!["bar".to_string()];
        assert!(!ConditionEvaluator::evaluate("StringEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals() {
        let ctx = vec!["foo".to_string()];
        let policy = vec!["bar".to_string()];
        assert!(ConditionEvaluator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());

        let policy = vec!["foo".to_string()];
        assert!(!ConditionEvaluator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_equals_ignore_case() {
        let ctx = vec!["FOO".to_string()];
        let policy = vec!["foo".to_string()];
        assert!(
            ConditionEvaluator::evaluate("StringEqualsIgnoreCase", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_string_like() {
        let ctx = vec!["test-value".to_string()];
        let policy = vec!["test-*".to_string()];
        assert!(ConditionEvaluator::evaluate("StringLike", Some(&ctx), &policy).unwrap());

        let policy = vec!["*-value".to_string()];
        assert!(ConditionEvaluator::evaluate("StringLike", Some(&ctx), &policy).unwrap());

        let policy = vec!["other-*".to_string()];
        assert!(!ConditionEvaluator::evaluate("StringLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_like() {
        let ctx = vec!["test-value".to_string()];
        let policy = vec!["other-*".to_string()];
        assert!(ConditionEvaluator::evaluate("StringNotLike", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // Numeric operator tests
    // ===================

    #[test]
    fn test_numeric_equals() {
        let ctx = vec!["42".to_string()];
        let policy = vec!["42".to_string()];
        assert!(ConditionEvaluator::evaluate("NumericEquals", Some(&ctx), &policy).unwrap());

        let policy = vec!["43".to_string()];
        assert!(!ConditionEvaluator::evaluate("NumericEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_numeric_less_than() {
        let ctx = vec!["5".to_string()];
        let policy = vec!["10".to_string()];
        assert!(ConditionEvaluator::evaluate("NumericLessThan", Some(&ctx), &policy).unwrap());

        let ctx = vec!["15".to_string()];
        assert!(!ConditionEvaluator::evaluate("NumericLessThan", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_numeric_greater_than() {
        let ctx = vec!["10".to_string()];
        let policy = vec!["5".to_string()];
        assert!(ConditionEvaluator::evaluate("NumericGreaterThan", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_numeric_with_floats() {
        let ctx = vec!["3.14".to_string()];
        let policy = vec!["3.14".to_string()];
        assert!(ConditionEvaluator::evaluate("NumericEquals", Some(&ctx), &policy).unwrap());

        let policy = vec!["3.0".to_string()];
        assert!(ConditionEvaluator::evaluate("NumericGreaterThan", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // Date operator tests
    // ===================

    #[test]
    fn test_date_equals() {
        let ctx = vec!["2024-01-15T10:30:00Z".to_string()];
        let policy = vec!["2024-01-15T10:30:00Z".to_string()];
        assert!(ConditionEvaluator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_less_than() {
        let ctx = vec!["2024-01-01T00:00:00Z".to_string()];
        let policy = vec!["2024-12-31T23:59:59Z".to_string()];
        assert!(ConditionEvaluator::evaluate("DateLessThan", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_epoch() {
        // Epoch seconds
        let ctx = vec!["1704067200".to_string()]; // 2024-01-01 00:00:00 UTC
        let policy = vec!["1704067200".to_string()];
        assert!(ConditionEvaluator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_positive_timezone() {
        // Test with +00:00 timezone (equivalent to Z)
        let ctx = vec!["2024-01-15T10:30:00+00:00".to_string()];
        let policy = vec!["2024-01-15T10:30:00Z".to_string()];
        assert!(ConditionEvaluator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_offset_timezone() {
        // Test with +05:00 timezone (5 hours ahead of UTC)
        // 2024-01-15T15:30:00+05:00 should equal 2024-01-15T10:30:00Z
        let ctx = vec!["2024-01-15T15:30:00+05:00".to_string()];
        let policy = vec!["2024-01-15T10:30:00Z".to_string()];
        assert!(ConditionEvaluator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_negative_timezone() {
        // Test with -05:00 timezone (5 hours behind UTC)
        // 2024-01-15T05:30:00-05:00 should equal 2024-01-15T10:30:00Z
        let ctx = vec!["2024-01-15T05:30:00-05:00".to_string()];
        let policy = vec!["2024-01-15T10:30:00Z".to_string()];
        assert!(ConditionEvaluator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_fractional_seconds() {
        let ctx = vec!["2024-01-15T10:30:00.123Z".to_string()];
        let policy = vec!["2024-01-15T10:30:00Z".to_string()];
        assert!(!ConditionEvaluator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
        assert!(ConditionEvaluator::evaluate("DateGreaterThan", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_fractional_seconds_and_timezone() {
        // Both fractional seconds and timezone offset
        let ctx = vec!["2024-01-15T15:30:00.999+05:00".to_string()];
        let policy = vec!["2024-01-15T10:30:00.999Z".to_string()];
        assert!(ConditionEvaluator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // Boolean operator tests
    // ===================

    #[test]
    fn test_bool() {
        let ctx = vec!["true".to_string()];
        let policy = vec!["true".to_string()];
        assert!(ConditionEvaluator::evaluate("Bool", Some(&ctx), &policy).unwrap());

        let ctx = vec!["false".to_string()];
        assert!(!ConditionEvaluator::evaluate("Bool", Some(&ctx), &policy).unwrap());

        // Also test with "1" and "0"
        let ctx = vec!["1".to_string()];
        assert!(ConditionEvaluator::evaluate("Bool", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // IP address operator tests
    // ===================

    #[test]
    fn test_ip_address_in_cidr() {
        let ctx = vec!["192.168.1.100".to_string()];
        let policy = vec!["192.168.1.0/24".to_string()];
        assert!(ConditionEvaluator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_ip_address_not_in_cidr() {
        let ctx = vec!["10.0.0.1".to_string()];
        let policy = vec!["192.168.1.0/24".to_string()];
        assert!(!ConditionEvaluator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_not_ip_address() {
        let ctx = vec!["10.0.0.1".to_string()];
        let policy = vec!["192.168.1.0/24".to_string()];
        assert!(ConditionEvaluator::evaluate("NotIpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_ip_address_exact() {
        let ctx = vec!["192.168.1.100".to_string()];
        let policy = vec!["192.168.1.100".to_string()]; // No /prefix means /32
        assert!(ConditionEvaluator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_ip_address_ipv6() {
        let ctx = vec!["2001:db8::1".to_string()];
        let policy = vec!["2001:db8::/32".to_string()];
        assert!(ConditionEvaluator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // ARN operator tests
    // ===================

    #[test]
    fn test_arn_equals() {
        let ctx = vec!["arn:aws:s3:::my-bucket".to_string()];
        let policy = vec!["arn:aws:s3:::my-bucket".to_string()];
        assert!(ConditionEvaluator::evaluate("ArnEquals", Some(&ctx), &policy).unwrap());

        let policy = vec!["arn:aws:s3:::other-bucket".to_string()];
        assert!(!ConditionEvaluator::evaluate("ArnEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_arn_like() {
        let ctx = vec!["arn:aws:s3:::my-bucket/path/to/object".to_string()];
        let policy = vec!["arn:aws:s3:::my-bucket/*".to_string()];
        assert!(ConditionEvaluator::evaluate("ArnLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_arn_not_like() {
        let ctx = vec!["arn:aws:s3:::other-bucket/object".to_string()];
        let policy = vec!["arn:aws:s3:::my-bucket/*".to_string()];
        assert!(ConditionEvaluator::evaluate("ArnNotLike", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // Null operator tests
    // ===================

    #[test]
    fn test_null_true_key_missing() {
        let policy = vec!["true".to_string()];
        assert!(ConditionEvaluator::evaluate("Null", None, &policy).unwrap());
    }

    #[test]
    fn test_null_true_key_exists() {
        let ctx = vec!["some-value".to_string()];
        let policy = vec!["true".to_string()];
        assert!(!ConditionEvaluator::evaluate("Null", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_null_false_key_exists() {
        let ctx = vec!["some-value".to_string()];
        let policy = vec!["false".to_string()];
        assert!(ConditionEvaluator::evaluate("Null", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_null_false_key_missing() {
        let policy = vec!["false".to_string()];
        assert!(!ConditionEvaluator::evaluate("Null", None, &policy).unwrap());
    }

    // ===================
    // IfExists modifier tests
    // ===================

    #[test]
    fn test_if_exists_key_missing() {
        let policy = vec!["expected-value".to_string()];
        // With IfExists, missing key should return true
        assert!(ConditionEvaluator::evaluate("StringEqualsIfExists", None, &policy).unwrap());
    }

    #[test]
    fn test_if_exists_key_present() {
        let ctx = vec!["expected-value".to_string()];
        let policy = vec!["expected-value".to_string()];
        assert!(ConditionEvaluator::evaluate("StringEqualsIfExists", Some(&ctx), &policy).unwrap());

        let ctx = vec!["other-value".to_string()];
        assert!(
            !ConditionEvaluator::evaluate("StringEqualsIfExists", Some(&ctx), &policy).unwrap()
        );
    }

    // ===================
    // Set operator tests
    // ===================

    #[test]
    fn test_for_all_values_all_match() {
        let ctx = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let policy = vec![
            "a".to_string(),
            "b".to_string(),
            "c".to_string(),
            "d".to_string(),
        ];
        assert!(
            ConditionEvaluator::evaluate("ForAllValues:StringEquals", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_for_all_values_one_missing() {
        let ctx = vec!["a".to_string(), "b".to_string(), "x".to_string()];
        let policy = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        assert!(
            !ConditionEvaluator::evaluate("ForAllValues:StringEquals", Some(&ctx), &policy)
                .unwrap()
        );
    }

    #[test]
    fn test_for_all_values_empty_context() {
        let ctx = vec![];
        let policy = vec!["a".to_string()];
        // Empty context satisfies ForAllValues
        assert!(
            ConditionEvaluator::evaluate("ForAllValues:StringEquals", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_for_any_value_one_match() {
        let ctx = vec!["a".to_string(), "x".to_string(), "y".to_string()];
        let policy = vec!["a".to_string(), "b".to_string()];
        assert!(
            ConditionEvaluator::evaluate("ForAnyValue:StringEquals", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_for_any_value_no_match() {
        let ctx = vec!["x".to_string(), "y".to_string(), "z".to_string()];
        let policy = vec!["a".to_string(), "b".to_string()];
        assert!(
            !ConditionEvaluator::evaluate("ForAnyValue:StringEquals", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_for_any_value_with_if_exists() {
        // Combined modifiers
        let policy = vec!["a".to_string()];
        // A missing key does not match ForAnyValue, even with IfExists
        assert!(
            !ConditionEvaluator::evaluate("ForAnyValue:StringEqualsIfExists", None, &policy)
                .unwrap()
        );
    }

    // ===================
    // ForAllValues with negated operators (issue #9)
    // ===================

    #[test]
    fn test_for_all_values_string_not_equals_context_matches_policy() {
        let ctx = vec!["us-east-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "eu-west-1".to_string()];
        let result =
            ConditionEvaluator::evaluate("ForAllValues:StringNotEquals", Some(&ctx), &policy)
                .unwrap();
        assert!(!result, "Should fail when context matches policy");
    }

    #[test]
    fn test_for_all_values_string_not_equals_multiple_context_one_match() {
        let ctx = vec!["us-east-1".to_string(), "ap-south-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "eu-west-1".to_string()];
        let result =
            ConditionEvaluator::evaluate("ForAllValues:StringNotEquals", Some(&ctx), &policy)
                .unwrap();
        assert!(!result, "Should fail when any context matches any policy");
    }

    #[test]
    fn test_for_all_values_string_not_equals_no_overlap() {
        let ctx = vec!["ap-northeast-1".to_string(), "ap-south-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "eu-west-1".to_string()];
        let result =
            ConditionEvaluator::evaluate("ForAllValues:StringNotEquals", Some(&ctx), &policy)
                .unwrap();
        assert!(
            result,
            "Should pass when no context value matches any policy value"
        );
    }

    #[test]
    fn test_for_all_values_string_not_equals_empty_context() {
        let ctx: Vec<String> = vec![];
        let policy = vec!["us-east-1".to_string()];
        let result =
            ConditionEvaluator::evaluate("ForAllValues:StringNotEquals", Some(&ctx), &policy)
                .unwrap();
        assert!(result, "Empty context satisfies ForAllValues");
    }

    #[test]
    fn test_for_all_values_arn_not_like_context_matches() {
        let ctx = vec!["arn:aws:s3:::my-bucket/file.txt".to_string()];
        let policy = vec!["arn:aws:s3:::my-bucket/*".to_string()];
        let result =
            ConditionEvaluator::evaluate("ForAllValues:ArnNotLike", Some(&ctx), &policy).unwrap();
        assert!(
            !result,
            "Should fail when context ARN matches policy pattern"
        );
    }

    #[test]
    fn test_for_all_values_arn_not_like_no_match() {
        let ctx = vec!["arn:aws:s3:::other-bucket/file.txt".to_string()];
        let policy = vec!["arn:aws:s3:::my-bucket/*".to_string()];
        let result =
            ConditionEvaluator::evaluate("ForAllValues:ArnNotLike", Some(&ctx), &policy).unwrap();
        assert!(
            result,
            "Should pass when no context ARN matches any policy pattern"
        );
    }

    // ===================
    // ForAnyValue with negated operators
    // ===================

    #[test]
    fn test_for_any_value_string_not_equals_one_differs() {
        // "ap-south-1" differs from both policy values → ForAnyValue:StringNotEquals = true
        let ctx = vec!["us-east-1".to_string(), "ap-south-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "eu-west-1".to_string()];
        let result =
            ConditionEvaluator::evaluate("ForAnyValue:StringNotEquals", Some(&ctx), &policy)
                .unwrap();
        assert!(
            result,
            "Should pass because ap-south-1 is not equal to us-east-1 (satisfies StringNotEquals)"
        );
    }

    #[test]
    fn test_for_any_value_string_not_equals_ctx_matches_one_policy() {
        // ctx = ["us-east-1"], policy = ["us-east-1", "eu-west-1"]
        // Under AWS NOR semantics: ForAnyValue:StringNotEquals(C,P) = NOT(ForAllValues:StringEquals(C,P)).
        // "us-east-1" matches policy[0], so ForAllValues:StringEquals = true → ForAnyValue:NotEquals = false.
        let ctx = vec!["us-east-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "eu-west-1".to_string()];
        let result =
            ConditionEvaluator::evaluate("ForAnyValue:StringNotEquals", Some(&ctx), &policy)
                .unwrap();
        assert!(
            !result,
            "Should fail: the only context value matches a policy value, so no context value differs from ALL policy values"
        );
    }

    #[test]
    fn test_for_any_value_string_not_equals_all_match() {
        // Both context values equal a policy value; StringNotEquals never returns true for any pair
        // where ctx == policy, but each ctx val still differs from the other policy val,
        // so ForAnyValue:StringNotEquals returns true (at least one (ctx,policy) pair differs).
        // This test validates the existing ForAnyValue behavior is unchanged.
        let ctx = vec!["us-east-1".to_string()];
        let policy = vec!["us-east-1".to_string()];
        let result =
            ConditionEvaluator::evaluate("ForAnyValue:StringNotEquals", Some(&ctx), &policy)
                .unwrap();
        // StringNotEquals("us-east-1", "us-east-1") = false → ForAnyValue = false
        assert!(
            !result,
            "Should fail when the only context value equals the only policy value"
        );
    }

    // ===================
    // Multiple values tests
    // ===================

    #[test]
    fn test_multiple_context_values() {
        let ctx = vec!["foo".to_string(), "bar".to_string()];
        let policy = vec!["bar".to_string()];
        // Default behavior: any context value matching any policy value
        assert!(ConditionEvaluator::evaluate("StringEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_multiple_policy_values() {
        let ctx = vec!["bar".to_string()];
        let policy = vec!["foo".to_string(), "bar".to_string(), "baz".to_string()];
        assert!(ConditionEvaluator::evaluate("StringEquals", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // ip_in_cidr function tests
    // ===================

    #[test]
    fn test_ip_in_cidr_basic() {
        assert!(ConditionEvaluator::ip_in_cidr("192.168.1.1", "192.168.1.0/24").unwrap());
        assert!(ConditionEvaluator::ip_in_cidr("192.168.1.254", "192.168.1.0/24").unwrap());
        assert!(!ConditionEvaluator::ip_in_cidr("192.168.2.1", "192.168.1.0/24").unwrap());
    }

    #[test]
    fn test_ip_in_cidr_smaller_range() {
        assert!(ConditionEvaluator::ip_in_cidr("10.0.0.1", "10.0.0.0/30").unwrap());
        assert!(ConditionEvaluator::ip_in_cidr("10.0.0.2", "10.0.0.0/30").unwrap());
        assert!(!ConditionEvaluator::ip_in_cidr("10.0.0.4", "10.0.0.0/30").unwrap());
    }

    #[test]
    fn test_ip_in_cidr_single_host() {
        assert!(ConditionEvaluator::ip_in_cidr("192.168.1.100", "192.168.1.100/32").unwrap());
        assert!(!ConditionEvaluator::ip_in_cidr("192.168.1.101", "192.168.1.100/32").unwrap());
    }

    #[test]
    fn test_ip_in_cidr_ipv6() {
        assert!(ConditionEvaluator::ip_in_cidr("2001:db8::1", "2001:db8::/32").unwrap());
        assert!(
            ConditionEvaluator::ip_in_cidr(
                "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
                "2001:db8::/32"
            )
            .unwrap()
        );
        assert!(!ConditionEvaluator::ip_in_cidr("2001:db9::1", "2001:db8::/32").unwrap());
    }

    #[test]
    fn test_ip_in_cidr_invalid_ip() {
        assert!(ConditionEvaluator::ip_in_cidr("not-an-ip", "192.168.1.0/24").is_err());
    }

    #[test]
    fn test_ip_in_cidr_invalid_cidr() {
        assert!(ConditionEvaluator::ip_in_cidr("192.168.1.1", "not-a-cidr").is_err());
    }

    // ===================
    // Bug fix tests: Negated operators with multiple values
    // ===================

    #[test]
    fn test_string_not_equals_multiple_values_match_one() {
        // THE BUG CASE: value equals one of the policy values
        let ctx = vec!["us-east-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        // Should NOT match because "us-east-1" equals one of the values
        assert!(!ConditionEvaluator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals_multiple_values_match_none() {
        let ctx = vec!["eu-west-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        // Should match because "eu-west-1" is different from ALL values
        assert!(ConditionEvaluator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals_multiple_context_values() {
        let ctx = vec!["us-east-1".to_string(), "eu-west-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        // "eu-west-1" is different from ALL, so should match
        assert!(ConditionEvaluator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals_ignore_case_multiple_values() {
        let ctx = vec!["US-EAST-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        // Should NOT match (case-insensitive equality)
        assert!(
            !ConditionEvaluator::evaluate("StringNotEqualsIgnoreCase", Some(&ctx), &policy)
                .unwrap()
        );
    }

    #[test]
    fn test_string_not_like_multiple_values() {
        let ctx = vec!["test-value".to_string()];
        let policy = vec!["test-*".to_string(), "other-*".to_string()];
        // Should NOT match because "test-value" matches "test-*"
        assert!(!ConditionEvaluator::evaluate("StringNotLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_like_multiple_values_no_match() {
        let ctx = vec!["prod-value".to_string()];
        let policy = vec!["test-*".to_string(), "dev-*".to_string()];
        // Should match because "prod-value" matches neither pattern
        assert!(ConditionEvaluator::evaluate("StringNotLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_numeric_not_equals_multiple_values() {
        let ctx = vec!["42".to_string()];
        let policy = vec!["42".to_string(), "100".to_string()];
        // Should NOT match because 42 equals one of the values
        assert!(!ConditionEvaluator::evaluate("NumericNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_numeric_not_equals_multiple_values_no_match() {
        let ctx = vec!["50".to_string()];
        let policy = vec!["42".to_string(), "100".to_string()];
        // Should match because 50 is different from all values
        assert!(ConditionEvaluator::evaluate("NumericNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_not_equals_multiple_values() {
        let ctx = vec!["2024-01-15T10:30:00Z".to_string()];
        let policy = vec![
            "2024-01-15T10:30:00Z".to_string(),
            "2024-06-01T00:00:00Z".to_string(),
        ];
        // Should NOT match because first date equals one of the values
        assert!(!ConditionEvaluator::evaluate("DateNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_arn_not_equals_multiple_values() {
        let ctx = vec!["arn:aws:s3:::bucket-a".to_string()];
        let policy = vec![
            "arn:aws:s3:::bucket-a".to_string(),
            "arn:aws:s3:::bucket-b".to_string(),
        ];
        // Should NOT match because ARN equals one of the values
        assert!(!ConditionEvaluator::evaluate("ArnNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_arn_not_like_multiple_values() {
        let ctx = vec!["arn:aws:s3:::my-bucket/file.txt".to_string()];
        let policy = vec![
            "arn:aws:s3:::my-bucket/*".to_string(),
            "arn:aws:s3:::other-bucket/*".to_string(),
        ];
        // Should NOT match because it matches the first pattern
        assert!(!ConditionEvaluator::evaluate("ArnNotLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_arn_not_like_multiple_values_no_match() {
        let ctx = vec!["arn:aws:s3:::third-bucket/file.txt".to_string()];
        let policy = vec![
            "arn:aws:s3:::my-bucket/*".to_string(),
            "arn:aws:s3:::other-bucket/*".to_string(),
        ];
        // Should match because it doesn't match any pattern
        assert!(ConditionEvaluator::evaluate("ArnNotLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_not_ip_address_multiple_cidrs_in_range() {
        let ctx = vec!["192.168.1.100".to_string()];
        let policy = vec!["192.168.1.0/24".to_string(), "10.0.0.0/8".to_string()];
        // Should NOT match because IP is in first CIDR
        assert!(!ConditionEvaluator::evaluate("NotIpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_not_ip_address_multiple_cidrs_not_in_range() {
        let ctx = vec!["172.16.0.1".to_string()];
        let policy = vec!["192.168.1.0/24".to_string(), "10.0.0.0/8".to_string()];
        // Should match because IP is not in any CIDR
        assert!(ConditionEvaluator::evaluate("NotIpAddress", Some(&ctx), &policy).unwrap());
    }

    // Regression tests for positive operators
    #[test]
    fn test_string_equals_multiple_values_still_works() {
        let ctx = vec!["us-east-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        // Should match (OR logic - unchanged)
        assert!(ConditionEvaluator::evaluate("StringEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_ip_address_multiple_cidrs_still_works() {
        let ctx = vec!["192.168.1.100".to_string()];
        let policy = vec!["10.0.0.0/8".to_string(), "192.168.1.0/24".to_string()];
        // Should match (OR logic - unchanged)
        assert!(ConditionEvaluator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    // Edge cases
    #[test]
    fn test_negated_operator_empty_policy_values() {
        let ctx = vec!["any".to_string()];
        let policy: Vec<String> = vec![];
        // With no policy values, condition passes (vacuously true)
        assert!(ConditionEvaluator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_negated_operator_empty_context_values() {
        let ctx: Vec<String> = vec![];
        let policy = vec!["foo".to_string()];
        // No context values means no value can pass
        assert!(!ConditionEvaluator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals_if_exists_multiple_values() {
        let ctx = vec!["eu-west-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        assert!(
            ConditionEvaluator::evaluate("StringNotEqualsIfExists", Some(&ctx), &policy).unwrap()
        );

        // Missing key with IfExists returns true
        assert!(ConditionEvaluator::evaluate("StringNotEqualsIfExists", None, &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals_if_exists_match_one() {
        let ctx = vec!["us-east-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        // Should NOT match because value equals one of the policy values
        assert!(
            !ConditionEvaluator::evaluate("StringNotEqualsIfExists", Some(&ctx), &policy).unwrap()
        );
    }

    // ===================
    // AWS Behavior Accuracy Tests
    // ===================

    /// ForAnyValue with empty context should FAIL (no values to match)
    /// AWS behavior: ForAnyValue requires at least one context value to match
    #[test]
    fn test_for_any_value_empty_context_fails() {
        let ctx: Vec<String> = vec![];
        let policy = vec!["a".to_string(), "b".to_string()];
        // Empty context means no value can match any policy value
        assert!(
            !ConditionEvaluator::evaluate("ForAnyValue:StringEquals", Some(&ctx), &policy).unwrap()
        );
    }

    /// Null operator with key present but empty string value
    /// AWS behavior: Key with empty string still EXISTS (Null:true should fail)
    #[test]
    fn test_null_true_key_exists_with_empty_string() {
        let ctx = vec!["".to_string()]; // Empty string, but key exists
        let policy = vec!["true".to_string()];
        // Key exists (even if empty), so Null:true should NOT match
        assert!(!ConditionEvaluator::evaluate("Null", Some(&ctx), &policy).unwrap());
    }

    /// IfExists modifier with ArnLike operator
    #[test]
    fn test_arn_like_if_exists_key_missing() {
        let policy = vec!["arn:aws:s3:::bucket/*".to_string()];
        // Missing key with IfExists should return true
        assert!(ConditionEvaluator::evaluate("ArnLikeIfExists", None, &policy).unwrap());
    }

    /// IfExists modifier with IpAddress operator
    #[test]
    fn test_ip_address_if_exists_key_missing() {
        let policy = vec!["10.0.0.0/8".to_string()];
        // Missing key with IfExists should return true
        assert!(ConditionEvaluator::evaluate("IpAddressIfExists", None, &policy).unwrap());
    }

    /// IfExists with key present should evaluate normally
    #[test]
    fn test_string_equals_if_exists_key_present_match() {
        let ctx = vec!["us-east-1".to_string()];
        let policy = vec!["us-east-1".to_string()];
        assert!(ConditionEvaluator::evaluate("StringEqualsIfExists", Some(&ctx), &policy).unwrap());
    }

    /// IfExists with key present but non-matching value
    #[test]
    fn test_string_equals_if_exists_key_present_no_match() {
        let ctx = vec!["eu-west-1".to_string()];
        let policy = vec!["us-east-1".to_string()];
        // Key present, but value doesn't match - should fail
        assert!(
            !ConditionEvaluator::evaluate("StringEqualsIfExists", Some(&ctx), &policy).unwrap()
        );
    }

    /// NumericEquals with IfExists modifier
    #[test]
    fn test_numeric_equals_if_exists_key_missing() {
        let policy = vec!["100".to_string()];
        assert!(ConditionEvaluator::evaluate("NumericEqualsIfExists", None, &policy).unwrap());
    }

    /// DateEquals with IfExists modifier
    #[test]
    fn test_date_equals_if_exists_key_missing() {
        let policy = vec!["2024-01-01T00:00:00Z".to_string()];
        assert!(ConditionEvaluator::evaluate("DateEqualsIfExists", None, &policy).unwrap());
    }

    /// Bool operator with IfExists modifier
    #[test]
    fn test_bool_if_exists_key_missing() {
        let policy = vec!["true".to_string()];
        assert!(ConditionEvaluator::evaluate("BoolIfExists", None, &policy).unwrap());
    }

    /// Combined modifiers: ForAllValues with IfExists
    #[test]
    fn test_for_all_values_if_exists_key_missing() {
        let policy = vec!["a".to_string()];
        // Missing key with IfExists should return true
        assert!(
            ConditionEvaluator::evaluate("ForAllValues:StringEqualsIfExists", None, &policy)
                .unwrap()
        );
    }

    /// Multiple conditions on same operator should use AND logic
    /// This is handled at the statement level, but testing the operator behavior
    #[test]
    fn test_ip_address_multiple_context_values() {
        // Context has multiple IPs, policy has one CIDR
        // Should match if ANY context IP is in the CIDR
        let ctx = vec!["192.168.1.1".to_string(), "10.0.0.1".to_string()];
        let policy = vec!["192.168.1.0/24".to_string()];
        assert!(ConditionEvaluator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    /// NotIpAddress with multiple context values - all must be outside all CIDRs
    #[test]
    fn test_not_ip_address_multiple_context_values_all_outside() {
        let ctx = vec!["172.16.0.1".to_string(), "172.17.0.1".to_string()];
        let policy = vec!["192.168.1.0/24".to_string(), "10.0.0.0/8".to_string()];
        // All context IPs are outside all CIDRs - any matching context value passes
        assert!(ConditionEvaluator::evaluate("NotIpAddress", Some(&ctx), &policy).unwrap());
    }

    /// NotIpAddress with one context value inside - should pass for the other
    #[test]
    fn test_not_ip_address_multiple_context_one_inside() {
        let ctx = vec!["172.16.0.1".to_string(), "192.168.1.100".to_string()];
        let policy = vec!["192.168.1.0/24".to_string()];
        // First IP is outside CIDR, so it passes the NotIpAddress check
        // For negated operators: any context value passing means condition matches
        assert!(ConditionEvaluator::evaluate("NotIpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_policy_value_literal_glob() {
        let mut glob = Glob::new("reports/");
        glob.push_literal("*");
        let policy = vec![PolicyValue::with_glob("reports/*", glob)];
        let literal = vec!["reports/*".to_string()];
        let other = vec!["reports/2026".to_string()];

        // StringLike uses the glob: the literal '*' matches only itself
        assert!(
            ConditionEvaluator::evaluate_values("StringLike", Some(&literal), &policy).unwrap()
        );
        assert!(!ConditionEvaluator::evaluate_values("StringLike", Some(&other), &policy).unwrap());
        assert!(
            ConditionEvaluator::evaluate_values("StringNotLike", Some(&other), &policy).unwrap()
        );

        // StringEquals uses the text
        assert!(
            ConditionEvaluator::evaluate_values("StringEquals", Some(&literal), &policy).unwrap()
        );
    }

    #[test]
    fn test_policy_value_literal_glob_arn_like() {
        let mut glob = Glob::new("arn:aws:s3:::bucket/");
        glob.push_literal("*");
        let policy = vec![PolicyValue::with_glob("arn:aws:s3:::bucket/*", glob)];
        let literal = vec!["arn:aws:s3:::bucket/*".to_string()];
        let other = vec!["arn:aws:s3:::bucket/key".to_string()];
        assert!(ConditionEvaluator::evaluate_values("ArnLike", Some(&literal), &policy).unwrap());
        assert!(!ConditionEvaluator::evaluate_values("ArnLike", Some(&other), &policy).unwrap());
        assert!(ConditionEvaluator::evaluate_values("ArnNotLike", Some(&other), &policy).unwrap());
    }

    #[test]
    fn test_null_policy_value() {
        let eval = |op: &str, ctx: &[&str], policy: &[PolicyValue]| {
            let ctx: Vec<String> = ctx.iter().map(|s| s.to_string()).collect();
            ConditionEvaluator::evaluate_values(op, Some(&ctx), policy).unwrap()
        };
        let null = PolicyValue::null("${aws:PrincipalTag/team}");
        let only_null = std::slice::from_ref(&null);
        let a = PolicyValue::new("a");

        // Positive operators never match a null value, even its written form
        for op in [
            "StringEquals",
            "StringLike",
            "StringEqualsIgnoreCase",
            "ArnEquals",
            "ArnLike",
        ] {
            assert!(!eval(op, &["${aws:PrincipalTag/team}"], only_null), "{op}");
        }
        // Negated operators always match a null value
        for op in [
            "StringNotEquals",
            "StringNotLike",
            "StringNotEqualsIgnoreCase",
        ] {
            assert!(eval(op, &["${aws:PrincipalTag/team}"], only_null), "{op}");
        }
        for op in ["ArnNotEquals", "ArnNotLike"] {
            assert!(eval(op, &["arn:aws:s3:::b"], only_null), "{op}");
        }

        // Alongside other values, a null value is just one that never matches
        let both = [a.clone(), null.clone()];
        assert!(eval("StringEquals", &["a"], &both));
        assert!(!eval("StringEquals", &["b"], &both));
        assert!(eval("StringNotEquals", &["b"], &both));
        assert!(!eval("StringNotEquals", &["a"], &both));

        // Set operators
        assert!(!eval("ForAnyValue:StringEquals", &["a", "b"], only_null));
        assert!(eval("ForAllValues:StringNotEquals", &["a", "b"], only_null));
        assert!(eval("ForAnyValue:StringNotEquals", &["a", "b"], only_null));
        assert!(eval("ForAllValues:StringEquals", &["a"], &both));
        assert!(!eval("ForAllValues:StringEquals", &["a", "b"], &both));
    }

    #[test]
    fn test_parse_date_formats() {
        // Epoch seconds, and the W3C profile of ISO 8601 that AWS documents.
        let cases: &[(&str, Option<i64>)] = &[
            // Epoch seconds (an integer, so "2024" is epoch, not a year)
            ("1705314600", Some(1_705_314_600)),
            ("-5", Some(-5)),
            ("+1705314600", Some(1_705_314_600)),
            ("2024", Some(2024)),
            ("1e9", None),
            ("99999999999999999999", None),
            // YYYY-MM and YYYY-MM-DD: start of the period, UTC
            ("2024-01", Some(1_704_067_200)),
            ("2024-01-15", Some(1_705_276_800)),
            ("2024-02-29", Some(1_709_164_800)),
            ("0000-01-01", Some(-62_167_219_200)),
            // YYYY-MM-DDThh:mmTZD
            ("2024-01-15T10:30Z", Some(1_705_314_600)),
            ("1997-07-16T19:20+01:00", Some(869_077_200)),
            // YYYY-MM-DDThh:mm:ssTZD
            ("2024-01-15T10:30:00Z", Some(1_705_314_600)),
            ("2024-01-15T10:30:00+05:00", Some(1_705_296_600)),
            ("2024-01-15T10:30:00-08:00", Some(1_705_343_400)),
            ("2024-01-15T10:30:00+00:00", Some(1_705_314_600)),
            ("2024-01-15T10:30:00-00:00", Some(1_705_314_600)),
            ("2024-01-15T10:30:00+23:59", Some(1_705_228_260)),
            ("9999-12-31T23:59:59Z", Some(253_402_300_799)),
            // YYYY-MM-DDThh:mm:ss.sTZD
            ("2024-01-15T10:30:00.5Z", Some(1_705_314_600)),
            ("2024-01-15T10:30:00.9999999999Z", Some(1_705_314_600)),
            ("1997-07-16T19:20:30.45+01:00", Some(869_077_230)),
            ("1969-12-31T23:59:59.5Z", Some(-1)),
            // Not in the profile
            ("2024-01-15T10:30:00", None),       // time without TZD
            ("2024-01-15T10:30", None),          // time without TZD
            ("2024-01-15t10:30:00Z", None),      // lowercase t
            ("2024-01-15T10:30:00z", None),      // lowercase z
            ("2024-01-15 10:30:00Z", None),      // space instead of T
            ("2024-01-15T10Z", None),            // hours without minutes
            ("2024-01-15T10:30:00.Z", None),     // empty fraction
            ("2024-01-15T10:30:00,5Z", None),    // comma fraction
            ("2024-01-15T10:30:00+0500", None),  // offset without colon
            ("2024-01-15T10:30:00+05", None),    // offset without minutes
            ("2024-01-15T10:30:00+24:00", None), // offset hours over 23
            ("2024-01-15T10:30:00+05:60", None), // offset minutes over 59
            ("2024-01-15T10:30:00Z[UTC]", None), // annotation
            ("2024-01-15T24:00:00Z", None),      // hour 24
            ("2024-01-15T23:60:00Z", None),      // minute 60
            ("2024-01-15T23:59:60Z", None),      // second 60 (leap second)
            ("2024-1-5", None),                  // unpadded month and day
            ("2024-01-05T1:02:03Z", None),       // unpadded hour
            ("20240115T103000Z", None),          // basic (compact) format
            ("+002024-01-15T10:30:00Z", None),   // expanded year
            ("-0001-01-01T00:00:00Z", None),     // negative year
            ("2024-13", None),                   // month 13
            ("2024-00-10", None),                // month 0
            ("2024-01-00", None),                // day 0
            ("2024-02-30", None),                // no such day
            ("2023-02-29", None),                // not a leap year
            ("2024-W03-1", None),                // week date
            ("2024-015", None),                  // ordinal date
            (" 2024-01-15T10:30:00Z", None),     // surrounding whitespace
            ("2024-01-15T10:30:00Z ", None),
            ("Mon, 15 Jan 2024 10:30:00 GMT", None),
            ("\u{ff12}\u{ff10}\u{ff12}\u{ff14}-01-15", None), // non-ASCII digits
            ("", None),
        ];
        for (input, expected) in cases {
            // The table lists whole seconds; fractions are checked below.
            assert_eq!(
                ConditionEvaluator::parse_date_to_epoch(input)
                    .ok()
                    .map(|nanos| nanos.div_euclid(ConditionEvaluator::NANOS_PER_SECOND)),
                expected.map(i128::from),
                "{input:?}"
            );
        }
    }

    #[test]
    fn test_date_fraction_counts() {
        for (input, nanos) in [
            ("1970-01-01T00:00:01.5Z", 1_500_000_000),
            ("1970-01-01T00:00:01.500Z", 1_500_000_000),
            ("1970-01-01T00:00:01.0000000019Z", 1_000_000_001),
            ("1969-12-31T23:59:59.5Z", -500_000_000),
            ("1", 1_000_000_000),
        ] {
            assert_eq!(
                ConditionEvaluator::parse_date_to_epoch(input).unwrap(),
                nanos,
                "{input}"
            );
        }
    }

    #[test]
    fn test_generated_current_time_is_a_valid_date() {
        // ${aws:CurrentTime} and ${aws:EpochTime} without a context value are
        // generated from the clock and must parse as Date condition values
        let ctx = crate::RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .build()
            .unwrap();
        let current = ctx.resolve_variables("${aws:CurrentTime}");
        let epoch = ctx.resolve_variables("${aws:EpochTime}");
        let current = ConditionEvaluator::parse_date_to_epoch(&current).unwrap();
        let epoch = ConditionEvaluator::parse_date_to_epoch(&epoch).unwrap();
        assert!(current > 1_700_000_000);
        assert!((epoch - current).abs() <= 1);
    }
}

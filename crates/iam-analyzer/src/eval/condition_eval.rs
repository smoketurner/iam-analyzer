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

use super::operand::{Boolean, IpRange, Number, Operand, Timestamp};
use crate::arn::Arn;
use crate::arn::Glob;
use crate::error::{Error, Result};
use crate::policy::{BaseOperator, ConditionOperator, SetOperator};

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
pub(crate) struct PolicyValue {
    text: String,
    glob: Glob,
    is_null: bool,
}

impl PolicyValue {
    /// A value whose `*` and `?` are wildcards in pattern operators.
    pub(crate) fn new(text: impl Into<String>) -> Self {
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
    pub(crate) fn null(written: impl Into<String>) -> Self {
        Self {
            text: written.into(),
            glob: Glob::default(),
            is_null: true,
        }
    }

    /// A value with a separately built pattern, as from
    /// [`PolicyValue::resolve`].
    pub(crate) fn with_glob(text: impl Into<String>, glob: Glob) -> Self {
        Self {
            text: text.into(),
            glob,
            is_null: false,
        }
    }

    /// True for a null value; see [`PolicyValue::null`].
    pub(crate) fn is_null(&self) -> bool {
        self.is_null
    }

    /// The value as text (for a null value, as written in the policy).
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// The value as a pattern.
    pub(crate) fn glob(&self) -> &Glob {
        &self.glob
    }
}

impl ConditionOperator {
    /// Compare a condition key's values in the request, `None` if the key is
    /// absent, with the values in the policy.
    ///
    /// Fails if the operator is unknown or a value cannot be read, such as a
    /// `NumericEquals` value that is not a number.
    pub(crate) fn matches(
        &self,
        request_values: Option<&[String]>,
        policy_values: &[PolicyValue],
    ) -> Result<bool> {
        if self.kind == Some(BaseOperator::Null) {
            return Ok(Self::matches_null(request_values, policy_values));
        }

        // AWS: "If the key is not present, evaluate the condition element as true."
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
        // ForAnyValue is an exception, so it falls through to the next rule. AWS
        // documents "if the context key is not present in the request, the policy
        // evaluates as No match" for it, but not for the two combined. That is AWS's
        // recorded decisions: the `ForAnyValue-*IfExists*` cases in
        // `crates/iam-analyzer-conformance`.
        if self.if_exists && self.set != Some(SetOperator::ForAnyValue) && request_values.is_none()
        {
            return Ok(true);
        }

        // Key absent, no IfExists. AWS: "If the policy condition requires that
        // the key is not matched, such as StringNotLike or ArnNotLike, and the
        // right key is not present, the condition is true." ForAllValues "also
        // returns true if there are no context keys in the request";
        // ForAnyValue returns false. Otherwise the values do not match.
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html
        let Some(request_values) = request_values else {
            return Ok(match self.set {
                Some(SetOperator::ForAllValues) => true,
                Some(SetOperator::ForAnyValue) => false,
                None => self.is_negated(),
            });
        };

        // Not covered by the AWS documentation: a request value that is not an ARN.
        // AWS's recorded decisions (the `*-not-an-arn` cases in
        // `crates/iam-analyzer-conformance`) are that one such value makes an ARN
        // condition false, negated or not, whatever the set operator.
        if self.kind.is_some_and(BaseOperator::compares_arns)
            && request_values
                .iter()
                .any(|value| Arn::parse(value).is_err())
        {
            return Ok(false);
        }

        match self.set {
            Some(SetOperator::ForAllValues) => self.holds_for_all(request_values, policy_values),
            Some(SetOperator::ForAnyValue) => self.holds_for_any(request_values, policy_values),
            // A negated operator with nothing on either side has nothing to differ from.
            None if self.is_negated() && policy_values.is_empty() => Ok(true),
            None => self.holds_for_any(request_values, policy_values),
        }
    }

    /// `Null` asks whether the key is absent: `"true"` if it must be, `"false"`
    /// if it must not.
    fn matches_null(request_values: Option<&[String]>, policy_values: &[PolicyValue]) -> bool {
        let expect_absent = policy_values
            .first()
            .is_none_or(|value| value.text().eq_ignore_ascii_case("true"));
        let is_absent = request_values.is_none_or(<[String]>::is_empty);
        expect_absent == is_absent
    }

    /// True if every request value satisfies the operator.
    fn holds_for_all(
        &self,
        request_values: &[String],
        policy_values: &[PolicyValue],
    ) -> Result<bool> {
        for value in request_values {
            if !self.holds_for(value, policy_values)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// True if at least one request value satisfies the operator.
    fn holds_for_any(
        &self,
        request_values: &[String],
        policy_values: &[PolicyValue],
    ) -> Result<bool> {
        for value in request_values {
            if self.holds_for(value, policy_values)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// True if one request value satisfies the operator: it matches at least one
    /// policy value or, for a negated operator, none of them.
    ///
    /// A null policy value is neither equal to nor like anything.
    fn holds_for(&self, request_value: &str, policy_values: &[PolicyValue]) -> Result<bool> {
        for policy_value in policy_values.iter().filter(|value| !value.is_null()) {
            let kind = self
                .kind
                .ok_or_else(|| Error::UnknownOperator(self.base.clone()))?;
            if kind.finds_match(request_value, policy_value)? {
                return Ok(!self.is_negated());
            }
        }
        Ok(self.is_negated())
    }
}

impl BaseOperator {
    /// True if a request value matches a policy value. A negated operator gives
    /// the same answer as its positive counterpart: the caller negates it once
    /// all policy values are compared.
    fn finds_match(self, request_value: &str, policy_value: &PolicyValue) -> Result<bool> {
        let policy_text = policy_value.text();
        match self {
            Self::StringEquals | Self::StringNotEquals | Self::BinaryEquals => {
                Ok(request_value == policy_text)
            }
            Self::StringEqualsIgnoreCase | Self::StringNotEqualsIgnoreCase => {
                Ok(request_value.eq_ignore_ascii_case(policy_text))
            }
            Self::StringLike | Self::StringNotLike => {
                Ok(policy_value.glob().matches(request_value))
            }

            Self::NumericEquals | Self::NumericNotEquals => {
                Number::compare(request_value, policy_text, Number::eq)
            }
            Self::NumericLessThan => Number::compare(request_value, policy_text, Number::lt),
            Self::NumericLessThanEquals => Number::compare(request_value, policy_text, Number::le),
            Self::NumericGreaterThan => Number::compare(request_value, policy_text, Number::gt),
            Self::NumericGreaterThanEquals => {
                Number::compare(request_value, policy_text, Number::ge)
            }

            Self::DateEquals | Self::DateNotEquals => {
                Timestamp::compare(request_value, policy_text, Timestamp::eq)
            }
            Self::DateLessThan => Timestamp::compare(request_value, policy_text, Timestamp::lt),
            Self::DateLessThanEquals => {
                Timestamp::compare(request_value, policy_text, Timestamp::le)
            }
            Self::DateGreaterThan => Timestamp::compare(request_value, policy_text, Timestamp::gt),
            Self::DateGreaterThanEquals => {
                Timestamp::compare(request_value, policy_text, Timestamp::ge)
            }

            Self::Bool => Boolean::compare(request_value, policy_text, Boolean::eq),
            Self::IpAddress | Self::NotIpAddress => IpRange::compare(request_value, policy_text),

            // AWS: "The ArnEquals and ArnLike condition operators behave
            // identically", as do ArnNotEquals and ArnNotLike.
            // https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
            Self::ArnEquals | Self::ArnLike | Self::ArnNotEquals | Self::ArnNotLike => {
                Ok(Arn::parse(request_value)
                    .ok()
                    .and_then(|arn| policy_value.glob().matches_arn(&arn))
                    .unwrap_or(false))
            }

            // Handled by `matches_null` before any comparison.
            Self::Null => Err(Error::UnknownOperator(self.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ConditionOperator {
        /// Compare values given as text, with an operator given by name.
        fn evaluate(
            operator: &str,
            request_values: Option<&Vec<String>>,
            policy_values: &[String],
        ) -> Result<bool> {
            let policy_values: Vec<_> = policy_values.iter().map(PolicyValue::new).collect();
            Self::parse(operator).matches(request_values.map(Vec::as_slice), &policy_values)
        }

        fn evaluate_values(
            operator: &str,
            request_values: Option<&Vec<String>>,
            policy_values: &[PolicyValue],
        ) -> Result<bool> {
            Self::parse(operator).matches(request_values.map(Vec::as_slice), policy_values)
        }
    }

    // ===================
    // String operator tests
    // ===================

    #[test]
    fn test_string_equals() {
        let ctx = vec!["foo".to_string()];
        let policy = vec!["foo".to_string()];
        assert!(ConditionOperator::evaluate("StringEquals", Some(&ctx), &policy).unwrap());

        let policy = vec!["bar".to_string()];
        assert!(!ConditionOperator::evaluate("StringEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals() {
        let ctx = vec!["foo".to_string()];
        let policy = vec!["bar".to_string()];
        assert!(ConditionOperator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());

        let policy = vec!["foo".to_string()];
        assert!(!ConditionOperator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_equals_ignore_case() {
        let ctx = vec!["FOO".to_string()];
        let policy = vec!["foo".to_string()];
        assert!(
            ConditionOperator::evaluate("StringEqualsIgnoreCase", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_string_like() {
        let ctx = vec!["test-value".to_string()];
        let policy = vec!["test-*".to_string()];
        assert!(ConditionOperator::evaluate("StringLike", Some(&ctx), &policy).unwrap());

        let policy = vec!["*-value".to_string()];
        assert!(ConditionOperator::evaluate("StringLike", Some(&ctx), &policy).unwrap());

        let policy = vec!["other-*".to_string()];
        assert!(!ConditionOperator::evaluate("StringLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_like() {
        let ctx = vec!["test-value".to_string()];
        let policy = vec!["other-*".to_string()];
        assert!(ConditionOperator::evaluate("StringNotLike", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // Numeric operator tests
    // ===================

    #[test]
    fn test_numeric_equals() {
        let ctx = vec!["42".to_string()];
        let policy = vec!["42".to_string()];
        assert!(ConditionOperator::evaluate("NumericEquals", Some(&ctx), &policy).unwrap());

        let policy = vec!["43".to_string()];
        assert!(!ConditionOperator::evaluate("NumericEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_numeric_less_than() {
        let ctx = vec!["5".to_string()];
        let policy = vec!["10".to_string()];
        assert!(ConditionOperator::evaluate("NumericLessThan", Some(&ctx), &policy).unwrap());

        let ctx = vec!["15".to_string()];
        assert!(!ConditionOperator::evaluate("NumericLessThan", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_numeric_greater_than() {
        let ctx = vec!["10".to_string()];
        let policy = vec!["5".to_string()];
        assert!(ConditionOperator::evaluate("NumericGreaterThan", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_numeric_with_floats() {
        let ctx = vec!["3.14".to_string()];
        let policy = vec!["3.14".to_string()];
        assert!(ConditionOperator::evaluate("NumericEquals", Some(&ctx), &policy).unwrap());

        let policy = vec!["3.0".to_string()];
        assert!(ConditionOperator::evaluate("NumericGreaterThan", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // Date operator tests
    // ===================

    #[test]
    fn test_date_equals() {
        let ctx = vec!["2024-01-15T10:30:00Z".to_string()];
        let policy = vec!["2024-01-15T10:30:00Z".to_string()];
        assert!(ConditionOperator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_less_than() {
        let ctx = vec!["2024-01-01T00:00:00Z".to_string()];
        let policy = vec!["2024-12-31T23:59:59Z".to_string()];
        assert!(ConditionOperator::evaluate("DateLessThan", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_epoch() {
        // Epoch seconds
        let ctx = vec!["1704067200".to_string()]; // 2024-01-01 00:00:00 UTC
        let policy = vec!["1704067200".to_string()];
        assert!(ConditionOperator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_positive_timezone() {
        // Test with +00:00 timezone (equivalent to Z)
        let ctx = vec!["2024-01-15T10:30:00+00:00".to_string()];
        let policy = vec!["2024-01-15T10:30:00Z".to_string()];
        assert!(ConditionOperator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_offset_timezone() {
        // Test with +05:00 timezone (5 hours ahead of UTC)
        // 2024-01-15T15:30:00+05:00 should equal 2024-01-15T10:30:00Z
        let ctx = vec!["2024-01-15T15:30:00+05:00".to_string()];
        let policy = vec!["2024-01-15T10:30:00Z".to_string()];
        assert!(ConditionOperator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_negative_timezone() {
        // Test with -05:00 timezone (5 hours behind UTC)
        // 2024-01-15T05:30:00-05:00 should equal 2024-01-15T10:30:00Z
        let ctx = vec!["2024-01-15T05:30:00-05:00".to_string()];
        let policy = vec!["2024-01-15T10:30:00Z".to_string()];
        assert!(ConditionOperator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_fractional_seconds() {
        let ctx = vec!["2024-01-15T10:30:00.123Z".to_string()];
        let policy = vec!["2024-01-15T10:30:00Z".to_string()];
        assert!(!ConditionOperator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
        assert!(ConditionOperator::evaluate("DateGreaterThan", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_with_fractional_seconds_and_timezone() {
        // Both fractional seconds and timezone offset
        let ctx = vec!["2024-01-15T15:30:00.999+05:00".to_string()];
        let policy = vec!["2024-01-15T10:30:00.999Z".to_string()];
        assert!(ConditionOperator::evaluate("DateEquals", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // Boolean operator tests
    // ===================

    #[test]
    fn test_bool() {
        let ctx = vec!["true".to_string()];
        let policy = vec!["true".to_string()];
        assert!(ConditionOperator::evaluate("Bool", Some(&ctx), &policy).unwrap());

        let ctx = vec!["false".to_string()];
        assert!(!ConditionOperator::evaluate("Bool", Some(&ctx), &policy).unwrap());

        // Also test with "1" and "0"
        let ctx = vec!["1".to_string()];
        assert!(ConditionOperator::evaluate("Bool", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // IP address operator tests
    // ===================

    #[test]
    fn test_ip_address_in_cidr() {
        let ctx = vec!["192.168.1.100".to_string()];
        let policy = vec!["192.168.1.0/24".to_string()];
        assert!(ConditionOperator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_ip_address_not_in_cidr() {
        let ctx = vec!["10.0.0.1".to_string()];
        let policy = vec!["192.168.1.0/24".to_string()];
        assert!(!ConditionOperator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_not_ip_address() {
        let ctx = vec!["10.0.0.1".to_string()];
        let policy = vec!["192.168.1.0/24".to_string()];
        assert!(ConditionOperator::evaluate("NotIpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_ip_address_exact() {
        let ctx = vec!["192.168.1.100".to_string()];
        let policy = vec!["192.168.1.100".to_string()]; // No /prefix means /32
        assert!(ConditionOperator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_ip_address_ipv6() {
        let ctx = vec!["2001:db8::1".to_string()];
        let policy = vec!["2001:db8::/32".to_string()];
        assert!(ConditionOperator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // ARN operator tests
    // ===================

    #[test]
    fn test_arn_equals() {
        let ctx = vec!["arn:aws:s3:::my-bucket".to_string()];
        let policy = vec!["arn:aws:s3:::my-bucket".to_string()];
        assert!(ConditionOperator::evaluate("ArnEquals", Some(&ctx), &policy).unwrap());

        let policy = vec!["arn:aws:s3:::other-bucket".to_string()];
        assert!(!ConditionOperator::evaluate("ArnEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_arn_like() {
        let ctx = vec!["arn:aws:s3:::my-bucket/path/to/object".to_string()];
        let policy = vec!["arn:aws:s3:::my-bucket/*".to_string()];
        assert!(ConditionOperator::evaluate("ArnLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_arn_not_like() {
        let ctx = vec!["arn:aws:s3:::other-bucket/object".to_string()];
        let policy = vec!["arn:aws:s3:::my-bucket/*".to_string()];
        assert!(ConditionOperator::evaluate("ArnNotLike", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // Null operator tests
    // ===================

    #[test]
    fn test_null_true_key_missing() {
        let policy = vec!["true".to_string()];
        assert!(ConditionOperator::evaluate("Null", None, &policy).unwrap());
    }

    #[test]
    fn test_null_true_key_exists() {
        let ctx = vec!["some-value".to_string()];
        let policy = vec!["true".to_string()];
        assert!(!ConditionOperator::evaluate("Null", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_null_false_key_exists() {
        let ctx = vec!["some-value".to_string()];
        let policy = vec!["false".to_string()];
        assert!(ConditionOperator::evaluate("Null", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_null_false_key_missing() {
        let policy = vec!["false".to_string()];
        assert!(!ConditionOperator::evaluate("Null", None, &policy).unwrap());
    }

    // ===================
    // IfExists modifier tests
    // ===================

    #[test]
    fn test_if_exists_key_missing() {
        let policy = vec!["expected-value".to_string()];
        // With IfExists, missing key should return true
        assert!(ConditionOperator::evaluate("StringEqualsIfExists", None, &policy).unwrap());
    }

    #[test]
    fn test_if_exists_key_present() {
        let ctx = vec!["expected-value".to_string()];
        let policy = vec!["expected-value".to_string()];
        assert!(ConditionOperator::evaluate("StringEqualsIfExists", Some(&ctx), &policy).unwrap());

        let ctx = vec!["other-value".to_string()];
        assert!(!ConditionOperator::evaluate("StringEqualsIfExists", Some(&ctx), &policy).unwrap());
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
            ConditionOperator::evaluate("ForAllValues:StringEquals", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_for_all_values_one_missing() {
        let ctx = vec!["a".to_string(), "b".to_string(), "x".to_string()];
        let policy = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        assert!(
            !ConditionOperator::evaluate("ForAllValues:StringEquals", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_for_all_values_empty_context() {
        let ctx = vec![];
        let policy = vec!["a".to_string()];
        // Empty context satisfies ForAllValues
        assert!(
            ConditionOperator::evaluate("ForAllValues:StringEquals", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_for_any_value_one_match() {
        let ctx = vec!["a".to_string(), "x".to_string(), "y".to_string()];
        let policy = vec!["a".to_string(), "b".to_string()];
        assert!(
            ConditionOperator::evaluate("ForAnyValue:StringEquals", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_for_any_value_no_match() {
        let ctx = vec!["x".to_string(), "y".to_string(), "z".to_string()];
        let policy = vec!["a".to_string(), "b".to_string()];
        assert!(
            !ConditionOperator::evaluate("ForAnyValue:StringEquals", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_for_any_value_with_if_exists() {
        // Combined modifiers
        let policy = vec!["a".to_string()];
        // A missing key does not match ForAnyValue, even with IfExists
        assert!(
            !ConditionOperator::evaluate("ForAnyValue:StringEqualsIfExists", None, &policy)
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
            ConditionOperator::evaluate("ForAllValues:StringNotEquals", Some(&ctx), &policy)
                .unwrap();
        assert!(!result, "Should fail when context matches policy");
    }

    #[test]
    fn test_for_all_values_string_not_equals_multiple_context_one_match() {
        let ctx = vec!["us-east-1".to_string(), "ap-south-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "eu-west-1".to_string()];
        let result =
            ConditionOperator::evaluate("ForAllValues:StringNotEquals", Some(&ctx), &policy)
                .unwrap();
        assert!(!result, "Should fail when any context matches any policy");
    }

    #[test]
    fn test_for_all_values_string_not_equals_no_overlap() {
        let ctx = vec!["ap-northeast-1".to_string(), "ap-south-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "eu-west-1".to_string()];
        let result =
            ConditionOperator::evaluate("ForAllValues:StringNotEquals", Some(&ctx), &policy)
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
            ConditionOperator::evaluate("ForAllValues:StringNotEquals", Some(&ctx), &policy)
                .unwrap();
        assert!(result, "Empty context satisfies ForAllValues");
    }

    #[test]
    fn test_for_all_values_arn_not_like_context_matches() {
        let ctx = vec!["arn:aws:s3:::my-bucket/file.txt".to_string()];
        let policy = vec!["arn:aws:s3:::my-bucket/*".to_string()];
        let result =
            ConditionOperator::evaluate("ForAllValues:ArnNotLike", Some(&ctx), &policy).unwrap();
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
            ConditionOperator::evaluate("ForAllValues:ArnNotLike", Some(&ctx), &policy).unwrap();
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
            ConditionOperator::evaluate("ForAnyValue:StringNotEquals", Some(&ctx), &policy)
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
            ConditionOperator::evaluate("ForAnyValue:StringNotEquals", Some(&ctx), &policy)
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
            ConditionOperator::evaluate("ForAnyValue:StringNotEquals", Some(&ctx), &policy)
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
        assert!(ConditionOperator::evaluate("StringEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_multiple_policy_values() {
        let ctx = vec!["bar".to_string()];
        let policy = vec!["foo".to_string(), "bar".to_string(), "baz".to_string()];
        assert!(ConditionOperator::evaluate("StringEquals", Some(&ctx), &policy).unwrap());
    }

    // ===================
    // ip_in_cidr function tests
    // ===================

    #[test]
    fn test_ip_in_cidr_basic() {
        assert!(IpRange::compare("192.168.1.1", "192.168.1.0/24").unwrap());
        assert!(IpRange::compare("192.168.1.254", "192.168.1.0/24").unwrap());
        assert!(!IpRange::compare("192.168.2.1", "192.168.1.0/24").unwrap());
    }

    #[test]
    fn test_ip_in_cidr_smaller_range() {
        assert!(IpRange::compare("10.0.0.1", "10.0.0.0/30").unwrap());
        assert!(IpRange::compare("10.0.0.2", "10.0.0.0/30").unwrap());
        assert!(!IpRange::compare("10.0.0.4", "10.0.0.0/30").unwrap());
    }

    #[test]
    fn test_ip_in_cidr_single_host() {
        assert!(IpRange::compare("192.168.1.100", "192.168.1.100/32").unwrap());
        assert!(!IpRange::compare("192.168.1.101", "192.168.1.100/32").unwrap());
    }

    #[test]
    fn test_ip_in_cidr_ipv6() {
        assert!(IpRange::compare("2001:db8::1", "2001:db8::/32").unwrap());
        assert!(
            IpRange::compare("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db8::/32").unwrap()
        );
        assert!(!IpRange::compare("2001:db9::1", "2001:db8::/32").unwrap());
    }

    #[test]
    fn test_ip_in_cidr_invalid_ip() {
        assert!(IpRange::compare("not-an-ip", "192.168.1.0/24").is_err());
    }

    #[test]
    fn test_ip_in_cidr_invalid_cidr() {
        assert!(IpRange::compare("192.168.1.1", "not-a-cidr").is_err());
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
        assert!(!ConditionOperator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals_multiple_values_match_none() {
        let ctx = vec!["eu-west-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        // Should match because "eu-west-1" is different from ALL values
        assert!(ConditionOperator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals_multiple_context_values() {
        let ctx = vec!["us-east-1".to_string(), "eu-west-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        // "eu-west-1" is different from ALL, so should match
        assert!(ConditionOperator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals_ignore_case_multiple_values() {
        let ctx = vec!["US-EAST-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        // Should NOT match (case-insensitive equality)
        assert!(
            !ConditionOperator::evaluate("StringNotEqualsIgnoreCase", Some(&ctx), &policy).unwrap()
        );
    }

    #[test]
    fn test_string_not_like_multiple_values() {
        let ctx = vec!["test-value".to_string()];
        let policy = vec!["test-*".to_string(), "other-*".to_string()];
        // Should NOT match because "test-value" matches "test-*"
        assert!(!ConditionOperator::evaluate("StringNotLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_like_multiple_values_no_match() {
        let ctx = vec!["prod-value".to_string()];
        let policy = vec!["test-*".to_string(), "dev-*".to_string()];
        // Should match because "prod-value" matches neither pattern
        assert!(ConditionOperator::evaluate("StringNotLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_numeric_not_equals_multiple_values() {
        let ctx = vec!["42".to_string()];
        let policy = vec!["42".to_string(), "100".to_string()];
        // Should NOT match because 42 equals one of the values
        assert!(!ConditionOperator::evaluate("NumericNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_numeric_not_equals_multiple_values_no_match() {
        let ctx = vec!["50".to_string()];
        let policy = vec!["42".to_string(), "100".to_string()];
        // Should match because 50 is different from all values
        assert!(ConditionOperator::evaluate("NumericNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_date_not_equals_multiple_values() {
        let ctx = vec!["2024-01-15T10:30:00Z".to_string()];
        let policy = vec![
            "2024-01-15T10:30:00Z".to_string(),
            "2024-06-01T00:00:00Z".to_string(),
        ];
        // Should NOT match because first date equals one of the values
        assert!(!ConditionOperator::evaluate("DateNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_arn_not_equals_multiple_values() {
        let ctx = vec!["arn:aws:s3:::bucket-a".to_string()];
        let policy = vec![
            "arn:aws:s3:::bucket-a".to_string(),
            "arn:aws:s3:::bucket-b".to_string(),
        ];
        // Should NOT match because ARN equals one of the values
        assert!(!ConditionOperator::evaluate("ArnNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_arn_not_like_multiple_values() {
        let ctx = vec!["arn:aws:s3:::my-bucket/file.txt".to_string()];
        let policy = vec![
            "arn:aws:s3:::my-bucket/*".to_string(),
            "arn:aws:s3:::other-bucket/*".to_string(),
        ];
        // Should NOT match because it matches the first pattern
        assert!(!ConditionOperator::evaluate("ArnNotLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_arn_not_like_multiple_values_no_match() {
        let ctx = vec!["arn:aws:s3:::third-bucket/file.txt".to_string()];
        let policy = vec![
            "arn:aws:s3:::my-bucket/*".to_string(),
            "arn:aws:s3:::other-bucket/*".to_string(),
        ];
        // Should match because it doesn't match any pattern
        assert!(ConditionOperator::evaluate("ArnNotLike", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_not_ip_address_multiple_cidrs_in_range() {
        let ctx = vec!["192.168.1.100".to_string()];
        let policy = vec!["192.168.1.0/24".to_string(), "10.0.0.0/8".to_string()];
        // Should NOT match because IP is in first CIDR
        assert!(!ConditionOperator::evaluate("NotIpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_not_ip_address_multiple_cidrs_not_in_range() {
        let ctx = vec!["172.16.0.1".to_string()];
        let policy = vec!["192.168.1.0/24".to_string(), "10.0.0.0/8".to_string()];
        // Should match because IP is not in any CIDR
        assert!(ConditionOperator::evaluate("NotIpAddress", Some(&ctx), &policy).unwrap());
    }

    // Regression tests for positive operators
    #[test]
    fn test_string_equals_multiple_values_still_works() {
        let ctx = vec!["us-east-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        // Should match (OR logic - unchanged)
        assert!(ConditionOperator::evaluate("StringEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_ip_address_multiple_cidrs_still_works() {
        let ctx = vec!["192.168.1.100".to_string()];
        let policy = vec!["10.0.0.0/8".to_string(), "192.168.1.0/24".to_string()];
        // Should match (OR logic - unchanged)
        assert!(ConditionOperator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    // Edge cases
    #[test]
    fn test_negated_operator_empty_policy_values() {
        let ctx = vec!["any".to_string()];
        let policy: Vec<String> = vec![];
        // With no policy values, condition passes (vacuously true)
        assert!(ConditionOperator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_negated_operator_empty_context_values() {
        let ctx: Vec<String> = vec![];
        let policy = vec!["foo".to_string()];
        // No context values means no value can pass
        assert!(!ConditionOperator::evaluate("StringNotEquals", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals_if_exists_multiple_values() {
        let ctx = vec!["eu-west-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        assert!(
            ConditionOperator::evaluate("StringNotEqualsIfExists", Some(&ctx), &policy).unwrap()
        );

        // Missing key with IfExists returns true
        assert!(ConditionOperator::evaluate("StringNotEqualsIfExists", None, &policy).unwrap());
    }

    #[test]
    fn test_string_not_equals_if_exists_match_one() {
        let ctx = vec!["us-east-1".to_string()];
        let policy = vec!["us-east-1".to_string(), "us-west-1".to_string()];
        // Should NOT match because value equals one of the policy values
        assert!(
            !ConditionOperator::evaluate("StringNotEqualsIfExists", Some(&ctx), &policy).unwrap()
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
            !ConditionOperator::evaluate("ForAnyValue:StringEquals", Some(&ctx), &policy).unwrap()
        );
    }

    /// Null operator with key present but empty string value
    /// AWS behavior: Key with empty string still EXISTS (Null:true should fail)
    #[test]
    fn test_null_true_key_exists_with_empty_string() {
        let ctx = vec!["".to_string()]; // Empty string, but key exists
        let policy = vec!["true".to_string()];
        // Key exists (even if empty), so Null:true should NOT match
        assert!(!ConditionOperator::evaluate("Null", Some(&ctx), &policy).unwrap());
    }

    /// IfExists modifier with ArnLike operator
    #[test]
    fn test_arn_like_if_exists_key_missing() {
        let policy = vec!["arn:aws:s3:::bucket/*".to_string()];
        // Missing key with IfExists should return true
        assert!(ConditionOperator::evaluate("ArnLikeIfExists", None, &policy).unwrap());
    }

    /// IfExists modifier with IpAddress operator
    #[test]
    fn test_ip_address_if_exists_key_missing() {
        let policy = vec!["10.0.0.0/8".to_string()];
        // Missing key with IfExists should return true
        assert!(ConditionOperator::evaluate("IpAddressIfExists", None, &policy).unwrap());
    }

    /// IfExists with key present should evaluate normally
    #[test]
    fn test_string_equals_if_exists_key_present_match() {
        let ctx = vec!["us-east-1".to_string()];
        let policy = vec!["us-east-1".to_string()];
        assert!(ConditionOperator::evaluate("StringEqualsIfExists", Some(&ctx), &policy).unwrap());
    }

    /// IfExists with key present but non-matching value
    #[test]
    fn test_string_equals_if_exists_key_present_no_match() {
        let ctx = vec!["eu-west-1".to_string()];
        let policy = vec!["us-east-1".to_string()];
        // Key present, but value doesn't match - should fail
        assert!(!ConditionOperator::evaluate("StringEqualsIfExists", Some(&ctx), &policy).unwrap());
    }

    /// NumericEquals with IfExists modifier
    #[test]
    fn test_numeric_equals_if_exists_key_missing() {
        let policy = vec!["100".to_string()];
        assert!(ConditionOperator::evaluate("NumericEqualsIfExists", None, &policy).unwrap());
    }

    /// DateEquals with IfExists modifier
    #[test]
    fn test_date_equals_if_exists_key_missing() {
        let policy = vec!["2024-01-01T00:00:00Z".to_string()];
        assert!(ConditionOperator::evaluate("DateEqualsIfExists", None, &policy).unwrap());
    }

    /// Bool operator with IfExists modifier
    #[test]
    fn test_bool_if_exists_key_missing() {
        let policy = vec!["true".to_string()];
        assert!(ConditionOperator::evaluate("BoolIfExists", None, &policy).unwrap());
    }

    /// Combined modifiers: ForAllValues with IfExists
    #[test]
    fn test_for_all_values_if_exists_key_missing() {
        let policy = vec!["a".to_string()];
        // Missing key with IfExists should return true
        assert!(
            ConditionOperator::evaluate("ForAllValues:StringEqualsIfExists", None, &policy)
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
        assert!(ConditionOperator::evaluate("IpAddress", Some(&ctx), &policy).unwrap());
    }

    /// NotIpAddress with multiple context values - all must be outside all CIDRs
    #[test]
    fn test_not_ip_address_multiple_context_values_all_outside() {
        let ctx = vec!["172.16.0.1".to_string(), "172.17.0.1".to_string()];
        let policy = vec!["192.168.1.0/24".to_string(), "10.0.0.0/8".to_string()];
        // All context IPs are outside all CIDRs - any matching context value passes
        assert!(ConditionOperator::evaluate("NotIpAddress", Some(&ctx), &policy).unwrap());
    }

    /// NotIpAddress with one context value inside - should pass for the other
    #[test]
    fn test_not_ip_address_multiple_context_one_inside() {
        let ctx = vec!["172.16.0.1".to_string(), "192.168.1.100".to_string()];
        let policy = vec!["192.168.1.0/24".to_string()];
        // First IP is outside CIDR, so it passes the NotIpAddress check
        // For negated operators: any context value passing means condition matches
        assert!(ConditionOperator::evaluate("NotIpAddress", Some(&ctx), &policy).unwrap());
    }

    #[test]
    fn test_policy_value_literal_glob() {
        let mut glob = Glob::new("reports/");
        glob.push_literal("*");
        let policy = vec![PolicyValue::with_glob("reports/*", glob)];
        let literal = vec!["reports/*".to_string()];
        let other = vec!["reports/2026".to_string()];

        // StringLike uses the glob: the literal '*' matches only itself
        assert!(ConditionOperator::evaluate_values("StringLike", Some(&literal), &policy).unwrap());
        assert!(!ConditionOperator::evaluate_values("StringLike", Some(&other), &policy).unwrap());
        assert!(
            ConditionOperator::evaluate_values("StringNotLike", Some(&other), &policy).unwrap()
        );

        // StringEquals uses the text
        assert!(
            ConditionOperator::evaluate_values("StringEquals", Some(&literal), &policy).unwrap()
        );
    }

    #[test]
    fn test_policy_value_literal_glob_arn_like() {
        let mut glob = Glob::new("arn:aws:s3:::bucket/");
        glob.push_literal("*");
        let policy = vec![PolicyValue::with_glob("arn:aws:s3:::bucket/*", glob)];
        let literal = vec!["arn:aws:s3:::bucket/*".to_string()];
        let other = vec!["arn:aws:s3:::bucket/key".to_string()];
        assert!(ConditionOperator::evaluate_values("ArnLike", Some(&literal), &policy).unwrap());
        assert!(!ConditionOperator::evaluate_values("ArnLike", Some(&other), &policy).unwrap());
        assert!(ConditionOperator::evaluate_values("ArnNotLike", Some(&other), &policy).unwrap());
    }

    #[test]
    fn test_null_policy_value() {
        let eval = |op: &str, ctx: &[&str], policy: &[PolicyValue]| {
            let ctx: Vec<String> = ctx.iter().map(|s| s.to_string()).collect();
            ConditionOperator::evaluate_values(op, Some(&ctx), policy).unwrap()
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
}

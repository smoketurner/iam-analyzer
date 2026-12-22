//! ARN pattern matching with wildcards.
//!
//! Supports matching ARNs against patterns that contain `*` and `?` wildcards.
//! Wildcards are matched per-segment as per AWS documentation.

use crate::error::{Error, Result};
use std::fmt;

/// A pattern for matching ARNs with wildcards.
///
/// Supports `*` (match zero or more characters) and `?` (match exactly one character).
/// Wildcards are evaluated per-segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArnPattern {
    /// The partition pattern
    pub partition: String,
    /// The service pattern
    pub service: String,
    /// The region pattern
    pub region: String,
    /// The account pattern
    pub account: String,
    /// The resource pattern
    pub resource: String,
}

impl ArnPattern {
    /// Parse an ARN pattern from a policy string.
    ///
    /// # Examples
    ///
    /// ```
    /// use iam_analyzer::ArnPattern;
    ///
    /// // Match any S3 bucket
    /// let pattern = ArnPattern::parse("arn:aws:s3:::*").unwrap();
    ///
    /// // Match any object in a specific bucket
    /// let pattern = ArnPattern::parse("arn:aws:s3:::my-bucket/*").unwrap();
    ///
    /// // Match any EC2 instance in any region
    /// let pattern = ArnPattern::parse("arn:aws:ec2:*:123456789012:instance/*").unwrap();
    /// ```
    #[must_use = "parsing may fail, check the Result"]
    pub fn parse(s: &str) -> Result<Self> {
        // Special case: "*" matches everything
        if s == "*" {
            return Ok(Self {
                partition: "*".to_string(),
                service: "*".to_string(),
                region: "*".to_string(),
                account: "*".to_string(),
                resource: "*".to_string(),
            });
        }

        let parts: Vec<&str> = s.splitn(6, ':').collect();

        if parts.len() < 6 {
            return Err(Error::InvalidArn(
                s.to_string(),
                format!("expected 6 colon-separated parts, found {}", parts.len()),
            ));
        }

        if parts[0] != "arn" {
            return Err(Error::InvalidArn(
                s.to_string(),
                format!("must start with 'arn:', found '{}'", parts[0]),
            ));
        }

        Ok(Self {
            partition: parts[1].to_string(),
            service: parts[2].to_string(),
            region: parts[3].to_string(),
            account: parts[4].to_string(),
            resource: parts[5].to_string(),
        })
    }

    /// Check if an ARN matches this pattern.
    ///
    /// Each segment is matched independently using glob-style wildcards.
    ///
    /// # Examples
    ///
    /// ```
    /// use iam_analyzer::{Arn, ArnPattern};
    ///
    /// let pattern = ArnPattern::parse("arn:aws:s3:::my-bucket/*").unwrap();
    /// let arn = Arn::parse("arn:aws:s3:::my-bucket/file.txt").unwrap();
    /// assert!(pattern.matches(&arn));
    ///
    /// let other = Arn::parse("arn:aws:s3:::other-bucket/file.txt").unwrap();
    /// assert!(!pattern.matches(&other));
    /// ```
    pub fn matches(&self, arn: &super::Arn) -> bool {
        Glob::new(&self.partition).matches(&arn.partition)
            && Glob::new(&self.service).matches(&arn.service)
            && Glob::new(&self.region).matches(&arn.region)
            && Glob::new(&self.account).matches(&arn.account)
            && Glob::new(&self.resource).matches(&arn.resource)
    }

    /// Check if a string ARN matches this pattern (parses the ARN first).
    pub fn matches_str(&self, arn: &str) -> bool {
        match super::Arn::parse(arn) {
            Ok(parsed) => self.matches(&parsed),
            Err(_) => false,
        }
    }

    /// Check if this pattern is a wildcard that matches everything.
    pub fn is_wildcard(&self) -> bool {
        self.partition == "*"
            && self.service == "*"
            && self.region == "*"
            && self.account == "*"
            && self.resource == "*"
    }
}

impl fmt::Display for ArnPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_wildcard() {
            write!(f, "*")
        } else {
            write!(
                f,
                "arn:{}:{}:{}:{}:{}",
                self.partition, self.service, self.region, self.account, self.resource
            )
        }
    }
}

impl std::str::FromStr for ArnPattern {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// One element of a compiled [`Glob`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobToken {
    /// A character that must match exactly, even if it is `*` or `?`.
    Char(char),
    /// `*`: zero or more characters.
    AnyMany,
    /// `?`: exactly one character.
    AnyOne,
}

/// A compiled glob pattern that can mix wildcards with literal `*` and `?`.
///
/// Policy text compiles with [`Glob::new`], where `*` and `?` are wildcards.
/// The IAM policy variables `${*}` and `${?}` stand for a literal `*` and `?`,
/// which [`Glob::push_literal`] adds without wildcard meaning.
///
/// # Examples
///
/// ```
/// use iam_analyzer::arn::pattern::Glob;
///
/// let mut glob = Glob::new("file-");
/// glob.push_literal("*");
/// assert!(glob.matches("file-*"));
/// assert!(!glob.matches("file-abc"));
/// assert!(Glob::new("file-*").matches("file-abc"));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Glob {
    tokens: Vec<GlobToken>,
}

impl Glob {
    /// Compile pattern text, treating `*` and `?` as wildcards.
    pub fn new(pattern: &str) -> Self {
        let mut glob = Self::default();
        glob.push_pattern(pattern);
        glob
    }

    /// Append pattern text, treating `*` and `?` as wildcards.
    pub fn push_pattern(&mut self, pattern: &str) {
        self.tokens.extend(pattern.chars().map(|c| match c {
            '*' => GlobToken::AnyMany,
            '?' => GlobToken::AnyOne,
            c => GlobToken::Char(c),
        }));
    }

    /// Append text that must match exactly, including any `*` or `?`.
    pub fn push_literal(&mut self, literal: &str) {
        self.tokens.extend(literal.chars().map(GlobToken::Char));
    }

    /// The compiled tokens.
    pub fn tokens(&self) -> &[GlobToken] {
        &self.tokens
    }

    /// True if this pattern is a lone `*` wildcard, which matches anything.
    pub fn is_match_all(&self) -> bool {
        self.tokens == [GlobToken::AnyMany]
    }

    /// Check whether `text` matches this pattern.
    ///
    /// `*` matches zero or more characters and `?` exactly one. Uses an
    /// iterative two-pointer algorithm to avoid the O(2^n) blowup of naive
    /// recursive backtracking on adversarial patterns like `*a*a*a*...*X`.
    pub fn matches(&self, text: &str) -> bool {
        let text: Vec<char> = text.chars().collect();
        Self::match_tokens(&self.tokens, &text)
    }

    /// Split on literal `:` characters into at most `n` parts; the last part
    /// keeps the remainder, like [`str::splitn`].
    fn splitn_colon(&self, n: usize) -> Vec<&[GlobToken]> {
        let mut parts = Vec::with_capacity(n);
        let mut rest = self.tokens.as_slice();
        while parts.len() + 1 < n {
            match rest.iter().position(|t| *t == GlobToken::Char(':')) {
                Some(i) => {
                    parts.push(&rest[..i]);
                    rest = &rest[i + 1..];
                }
                None => break,
            }
        }
        parts.push(rest);
        parts
    }

    /// True if this is a lone `*` or has the shape of an ARN pattern: six
    /// colon-separated parts, the first being `arn`. This is when
    /// [`ArnPattern::parse`] would succeed.
    pub fn is_arn_pattern(&self) -> bool {
        if self.is_match_all() {
            return true;
        }
        let parts = self.splitn_colon(6);
        let arn_prefix = [
            GlobToken::Char('a'),
            GlobToken::Char('r'),
            GlobToken::Char('n'),
        ];
        parts.len() == 6 && parts[0] == arn_prefix
    }

    /// Match this pattern against an ARN segment by segment, as
    /// [`ArnPattern::matches`] does.
    ///
    /// Returns `None` if the pattern is not an ARN pattern (fewer than six
    /// colon-separated parts, or not starting with `arn:`), which mirrors
    /// [`ArnPattern::parse`] failing. A lone `*` matches every ARN.
    pub fn matches_arn(&self, arn: &super::Arn) -> Option<bool> {
        if self.is_match_all() {
            return Some(true);
        }
        if !self.is_arn_pattern() {
            return None;
        }
        let parts = self.splitn_colon(6);
        let fields = [
            &arn.partition,
            &arn.service,
            &arn.region,
            &arn.account,
            &arn.resource,
        ];
        Some(parts[1..].iter().zip(fields).all(|(pattern, field)| {
            let text: Vec<char> = field.chars().collect();
            Self::match_tokens(pattern, &text)
        }))
    }

    /// Complete an incomplete ARN from a `Resource` or `NotResource` element of
    /// an identity-based policy. Anything else is left as it is.
    ///
    /// AWS: "When you specify an incomplete ARN (one with fewer than the standard
    /// six fields) in an identity-based policy, AWS automatically completes the
    /// ARN by adding wildcard characters (*) to all missing fields. For example,
    /// specifying arn:aws:sqs is equivalent to arn:aws:sqs:*:*:*".
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html>
    ///
    /// AWS documents this for identity-based policies only.
    ///
    /// # Examples
    ///
    /// ```
    /// use iam_analyzer::arn::pattern::Glob;
    ///
    /// let mut glob = Glob::new("arn:aws:sqs");
    /// glob.complete_arn();
    /// assert_eq!(glob, Glob::new("arn:aws:sqs:*:*:*"));
    /// ```
    pub fn complete_arn(&mut self) {
        if !self.tokens.starts_with(Glob::new("arn:").tokens()) {
            return;
        }
        for _ in self.splitn_colon(6).len()..6 {
            self.push_pattern(":*");
        }
    }

    /// Match this pattern, taken from a `Resource` or `NotResource` element,
    /// against an ARN.
    ///
    /// AWS: "You can use wildcard characters (`*` and `?`) within the individual
    /// segments of an ARN (the parts separated by colons)" and "If the `*`
    /// wildcard is the last character of a resource ARN segment, it can expand to
    /// match beyond the colon boundaries."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html>
    ///
    /// So in the first five segments `?` and a `*` inside a segment stay within
    /// it, and a `*` that ends the segment can also match colons. The resource
    /// portion is everything after the fifth colon, and may contain colons, which
    /// its wildcards match. This differs from [`Glob::matches_arn`], for the ARN
    /// condition operators, where each component "is checked separately".
    ///
    /// # Examples
    ///
    /// ```
    /// use iam_analyzer::arn::pattern::Glob;
    ///
    /// let arn = "arn:aws:logs:us-east-1:111122223333:log-group:app";
    /// assert!(Glob::new("arn:aws:logs:*:log-group:app").matches_resource_arn(arn));
    /// assert!(!Glob::new("arn:aws:logs:*1:log-group:app").matches_resource_arn(arn));
    /// ```
    pub fn matches_resource_arn(&self, arn: &str) -> bool {
        let tokens = &self.tokens;
        // Whether the wildcard at each position can match a colon.
        let mut colons = 0;
        let crosses_colon: Vec<bool> = tokens
            .iter()
            .enumerate()
            .map(|(i, token)| {
                if *token == GlobToken::Char(':') {
                    colons += 1;
                }
                let ends_segment = matches!(tokens.get(i + 1), None | Some(GlobToken::Char(':')));
                colons >= 5 || (*token == GlobToken::AnyMany && ends_segment)
            })
            .collect();

        // `reachable[i]`: the text read so far can match the first `i` tokens.
        // Backtracking to the last `*` only, as `match_tokens` does, is not enough
        // here, because that `*` may be one that cannot cross a colon.
        let mut reachable = vec![false; tokens.len() + 1];
        reachable[0] = true;
        Self::skip_stars(tokens, &mut reachable);
        for c in arn.chars() {
            let mut next = vec![false; tokens.len() + 1];
            for (i, token) in tokens.iter().enumerate().filter(|(i, _)| reachable[*i]) {
                let wildcard_matches = c != ':' || crosses_colon[i];
                match token {
                    GlobToken::Char(expected) => next[i + 1] |= *expected == c,
                    GlobToken::AnyOne => next[i + 1] |= wildcard_matches,
                    GlobToken::AnyMany => next[i] |= wildcard_matches,
                }
            }
            Self::skip_stars(tokens, &mut next);
            reachable = next;
        }
        reachable[tokens.len()]
    }

    /// Let every reachable `*` match nothing, for [`Glob::matches_resource_arn`].
    fn skip_stars(tokens: &[GlobToken], reachable: &mut [bool]) {
        for (i, token) in tokens.iter().enumerate() {
            if reachable[i] && *token == GlobToken::AnyMany {
                reachable[i + 1] = true;
            }
        }
    }

    /// Iterative two-pointer glob matcher.
    ///
    /// Tracks the position of the last `*` in the pattern (`star_pat`) and the
    /// text position at the time that `*` was consumed (`star_txt`).  When a
    /// mismatch occurs we backtrack only to those two saved positions, advancing
    /// `star_txt` by one — equivalent to letting the last `*` absorb one more
    /// character.  This gives O(|pattern| * |text|) worst-case (two-pass) rather
    /// than O(2^n) for pathological inputs.
    fn match_tokens(pattern: &[GlobToken], text: &[char]) -> bool {
        let mut pi = 0usize; // pattern index
        let mut ti = 0usize; // text index
        let mut star_pat: Option<usize> = None; // index of last '*' in pattern
        let mut star_txt = 0usize; // text index when '*' was seen

        while ti < text.len() {
            match pattern.get(pi) {
                Some(GlobToken::AnyOne) => {
                    pi += 1;
                    ti += 1;
                }
                Some(GlobToken::Char(c)) if *c == text[ti] => {
                    pi += 1;
                    ti += 1;
                }
                Some(GlobToken::AnyMany) => {
                    // '*' can match zero or more characters; record this position and
                    // try matching zero characters first (do not advance ti yet).
                    star_pat = Some(pi);
                    star_txt = ti;
                    pi += 1;
                }
                _ => match star_pat {
                    Some(sp) => {
                        // Mismatch — backtrack: let the previously seen '*' consume one
                        // more text character and retry from just after that '*'.
                        star_txt += 1;
                        ti = star_txt;
                        pi = sp + 1;
                    }
                    None => return false,
                },
            }
        }

        // Consume any trailing '*'s in the pattern (they match the empty suffix).
        while pattern.get(pi) == Some(&GlobToken::AnyMany) {
            pi += 1;
        }

        pi == pattern.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arn::Arn;

    // ===================
    // glob_match tests
    // ===================

    #[test]
    fn test_glob_exact_match() {
        assert!(Glob::new("hello").matches("hello"));
        assert!(!Glob::new("hello").matches("world"));
        assert!(!Glob::new("hello").matches("hell"));
        assert!(!Glob::new("hell").matches("hello"));
    }

    #[test]
    fn test_glob_empty() {
        assert!(Glob::new("").matches(""));
        assert!(!Glob::new("").matches("a"));
        assert!(!Glob::new("a").matches(""));
    }

    #[test]
    fn test_glob_star_basic() {
        assert!(Glob::new("*").matches(""));
        assert!(Glob::new("*").matches("anything"));
        assert!(Glob::new("*").matches("a/b/c"));
    }

    #[test]
    fn test_glob_star_prefix() {
        assert!(Glob::new("prefix*").matches("prefix"));
        assert!(Glob::new("prefix*").matches("prefix-suffix"));
        assert!(Glob::new("prefix*").matches("prefixanything"));
        assert!(!Glob::new("prefix*").matches("notprefix"));
    }

    #[test]
    fn test_glob_star_suffix() {
        assert!(Glob::new("*suffix").matches("suffix"));
        assert!(Glob::new("*suffix").matches("prefix-suffix"));
        assert!(Glob::new("*suffix").matches("anythingsuffix"));
        assert!(!Glob::new("*suffix").matches("suffixnot"));
    }

    #[test]
    fn test_glob_star_middle() {
        assert!(Glob::new("pre*fix").matches("prefix"));
        assert!(Glob::new("pre*fix").matches("pre-middle-fix"));
        assert!(Glob::new("pre*fix").matches("preANYTHINGfix"));
        assert!(!Glob::new("pre*fix").matches("pre"));
        assert!(!Glob::new("pre*fix").matches("fix"));
    }

    #[test]
    fn test_glob_multiple_stars() {
        assert!(Glob::new("*/*").matches("a/b"));
        assert!(Glob::new("*/*").matches("anything/else"));
        assert!(Glob::new("**").matches("anything"));
        assert!(Glob::new("a*b*c").matches("abc"));
        assert!(Glob::new("a*b*c").matches("aXXbYYc"));
    }

    #[test]
    fn test_glob_question_mark() {
        assert!(Glob::new("?").matches("a"));
        assert!(Glob::new("?").matches("X"));
        assert!(!Glob::new("?").matches(""));
        assert!(!Glob::new("?").matches("ab"));
    }

    #[test]
    fn test_glob_question_mark_multiple() {
        assert!(Glob::new("???").matches("abc"));
        assert!(Glob::new("???").matches("123"));
        assert!(!Glob::new("???").matches("ab"));
        assert!(!Glob::new("???").matches("abcd"));
    }

    #[test]
    fn test_glob_question_and_star() {
        assert!(Glob::new("?*").matches("a"));
        assert!(Glob::new("?*").matches("abc"));
        assert!(!Glob::new("?*").matches(""));
        assert!(Glob::new("*?").matches("a"));
        assert!(Glob::new("*?").matches("abc"));
        assert!(!Glob::new("*?").matches(""));
    }

    #[test]
    fn test_glob_complex_patterns() {
        assert!(Glob::new("user/*").matches("user/johndoe"));
        assert!(Glob::new("user/*").matches("user/"));
        assert!(!Glob::new("user/*").matches("user"));
        assert!(Glob::new("bucket/*/file.txt").matches("bucket/any/file.txt"));
        assert!(!Glob::new("bucket/*/file.txt").matches("bucket/file.txt"));
    }

    // ===================
    // ArnPattern parse tests
    // ===================

    #[test]
    fn test_parse_wildcard_all() {
        let pattern = ArnPattern::parse("*").unwrap();
        assert!(pattern.is_wildcard());
        assert_eq!(pattern.to_string(), "*");
    }

    #[test]
    fn test_parse_s3_bucket_pattern() {
        let pattern = ArnPattern::parse("arn:aws:s3:::my-bucket").unwrap();
        assert_eq!(pattern.partition, "aws");
        assert_eq!(pattern.service, "s3");
        assert_eq!(pattern.region, "");
        assert_eq!(pattern.account, "");
        assert_eq!(pattern.resource, "my-bucket");
    }

    #[test]
    fn test_parse_s3_wildcard_pattern() {
        let pattern = ArnPattern::parse("arn:aws:s3:::my-bucket/*").unwrap();
        assert_eq!(pattern.resource, "my-bucket/*");
    }

    #[test]
    fn test_parse_ec2_wildcard_region() {
        let pattern = ArnPattern::parse("arn:aws:ec2:*:123456789012:instance/*").unwrap();
        assert_eq!(pattern.region, "*");
        assert_eq!(pattern.account, "123456789012");
        assert_eq!(pattern.resource, "instance/*");
    }

    #[test]
    fn test_parse_iam_all_users() {
        let pattern = ArnPattern::parse("arn:aws:iam::*:user/*").unwrap();
        assert_eq!(pattern.account, "*");
        assert_eq!(pattern.resource, "user/*");
    }

    #[test]
    fn test_parse_invalid_pattern() {
        assert!(ArnPattern::parse("not-an-arn").is_err());
        assert!(ArnPattern::parse("arn:aws:s3").is_err());
    }

    // ===================
    // ArnPattern matches tests
    // ===================

    #[test]
    fn test_matches_wildcard_all() {
        let pattern = ArnPattern::parse("*").unwrap();
        assert!(pattern.matches_str("arn:aws:s3:::bucket"));
        assert!(pattern.matches_str("arn:aws:ec2:us-east-1:123456789012:instance/i-123"));
        assert!(pattern.matches_str("arn:aws-cn:iam::111111111111:user/alice"));
    }

    #[test]
    fn test_matches_exact() {
        let pattern = ArnPattern::parse("arn:aws:s3:::my-bucket").unwrap();
        let arn = Arn::parse("arn:aws:s3:::my-bucket").unwrap();
        assert!(pattern.matches(&arn));

        let other = Arn::parse("arn:aws:s3:::other-bucket").unwrap();
        assert!(!pattern.matches(&other));
    }

    #[test]
    fn test_matches_resource_wildcard() {
        let pattern = ArnPattern::parse("arn:aws:s3:::my-bucket/*").unwrap();

        assert!(pattern.matches_str("arn:aws:s3:::my-bucket/file.txt"));
        assert!(pattern.matches_str("arn:aws:s3:::my-bucket/path/to/file.txt"));
        assert!(pattern.matches_str("arn:aws:s3:::my-bucket/"));
        assert!(!pattern.matches_str("arn:aws:s3:::my-bucket")); // no trailing /
        assert!(!pattern.matches_str("arn:aws:s3:::other-bucket/file.txt"));
    }

    #[test]
    fn test_matches_bucket_prefix_wildcard() {
        let pattern = ArnPattern::parse("arn:aws:s3:::prefix-*").unwrap();

        assert!(pattern.matches_str("arn:aws:s3:::prefix-bucket"));
        assert!(pattern.matches_str("arn:aws:s3:::prefix-anything"));
        assert!(pattern.matches_str("arn:aws:s3:::prefix-"));
        assert!(!pattern.matches_str("arn:aws:s3:::other-bucket"));
    }

    #[test]
    fn test_matches_region_wildcard() {
        let pattern = ArnPattern::parse("arn:aws:ec2:*:123456789012:instance/*").unwrap();

        assert!(pattern.matches_str("arn:aws:ec2:us-east-1:123456789012:instance/i-123"));
        assert!(pattern.matches_str("arn:aws:ec2:eu-west-1:123456789012:instance/i-456"));
        assert!(pattern.matches_str("arn:aws:ec2:ap-northeast-1:123456789012:instance/i-789"));
        assert!(!pattern.matches_str("arn:aws:ec2:us-east-1:999999999999:instance/i-123"));
    }

    #[test]
    fn test_matches_account_wildcard() {
        let pattern = ArnPattern::parse("arn:aws:iam::*:user/*").unwrap();

        assert!(pattern.matches_str("arn:aws:iam::111111111111:user/alice"));
        assert!(pattern.matches_str("arn:aws:iam::222222222222:user/bob"));
        assert!(!pattern.matches_str("arn:aws:iam::111111111111:role/MyRole"));
    }

    #[test]
    fn test_matches_service_wildcard() {
        let pattern = ArnPattern::parse("arn:aws:*:us-east-1:123456789012:*").unwrap();

        assert!(pattern.matches_str("arn:aws:ec2:us-east-1:123456789012:instance/i-123"));
        assert!(pattern.matches_str("arn:aws:lambda:us-east-1:123456789012:function:my-func"));
        assert!(!pattern.matches_str("arn:aws:ec2:us-west-2:123456789012:instance/i-123"));
    }

    #[test]
    fn test_matches_partition_wildcard() {
        let pattern = ArnPattern::parse("arn:*:s3:::my-bucket").unwrap();

        assert!(pattern.matches_str("arn:aws:s3:::my-bucket"));
        assert!(pattern.matches_str("arn:aws-cn:s3:::my-bucket"));
        assert!(pattern.matches_str("arn:aws-us-gov:s3:::my-bucket"));
    }

    #[test]
    fn test_matches_complex_resource_pattern() {
        let pattern = ArnPattern::parse("arn:aws:s3:::*-logs/*").unwrap();

        assert!(pattern.matches_str("arn:aws:s3:::app-logs/file.log"));
        assert!(pattern.matches_str("arn:aws:s3:::server-logs/2024/01/access.log"));
        assert!(!pattern.matches_str("arn:aws:s3:::app-data/file.txt"));
    }

    #[test]
    fn test_matches_question_mark_in_resource() {
        let pattern = ArnPattern::parse("arn:aws:s3:::bucket-?").unwrap();

        assert!(pattern.matches_str("arn:aws:s3:::bucket-a"));
        assert!(pattern.matches_str("arn:aws:s3:::bucket-1"));
        assert!(!pattern.matches_str("arn:aws:s3:::bucket-ab"));
        assert!(!pattern.matches_str("arn:aws:s3:::bucket-"));
    }

    #[test]
    fn test_glob_no_exponential_blowup() {
        // Regression test for issue #10: a pattern with many interleaved '*a*'
        // segments against a long string of 'a's (that cannot match) must
        // complete in well under 100 ms with the iterative algorithm.
        //
        // The recursive implementation took ~11 seconds on 35 characters.
        let pattern = "*a*a*a*a*a*a*a*a*a*a*a*X";
        let text = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; // 35 a's
        let start = std::time::Instant::now();
        let result = Glob::new(pattern).matches(text);
        let elapsed = start.elapsed();
        assert!(!result, "pattern should not match text without trailing X");
        assert!(
            elapsed.as_millis() < 100,
            "glob_match took {}ms — likely exponential backtracking",
            elapsed.as_millis()
        );
    }

    #[test]
    fn test_matches_lambda_with_version() {
        let pattern = ArnPattern::parse("arn:aws:lambda:*:*:function:my-func*").unwrap();

        assert!(pattern.matches_str("arn:aws:lambda:us-east-1:123456789012:function:my-func"));
        assert!(
            pattern.matches_str("arn:aws:lambda:us-west-2:123456789012:function:my-func:$LATEST")
        );
        assert!(pattern.matches_str("arn:aws:lambda:eu-west-1:123456789012:function:my-func:1"));
        assert!(!pattern.matches_str("arn:aws:lambda:us-east-1:123456789012:function:other-func"));
    }

    #[test]
    fn test_matches_empty_segments() {
        // S3 has empty region and account
        let pattern = ArnPattern::parse("arn:aws:s3:::*").unwrap();
        assert_eq!(pattern.region, "");
        assert_eq!(pattern.account, "");

        assert!(pattern.matches_str("arn:aws:s3:::any-bucket"));
        // Should not match if region is provided
        assert!(!pattern.matches_str("arn:aws:s3:us-east-1::any-bucket"));
    }

    #[test]
    fn test_from_str() {
        let pattern: ArnPattern = "arn:aws:s3:::*".parse().unwrap();
        assert_eq!(pattern.service, "s3");
        assert_eq!(pattern.resource, "*");
    }

    #[test]
    fn test_display() {
        let pattern = ArnPattern::parse("arn:aws:s3:::my-bucket/*").unwrap();
        assert_eq!(pattern.to_string(), "arn:aws:s3:::my-bucket/*");

        let wildcard = ArnPattern::parse("*").unwrap();
        assert_eq!(wildcard.to_string(), "*");
    }

    // ===================
    // Glob tests
    // ===================

    #[test]
    fn test_glob_literal_wildcards() {
        let mut glob = Glob::new("a");
        glob.push_literal("*?");
        glob.push_pattern("*");
        assert!(glob.matches("a*?"));
        assert!(glob.matches("a*?xyz"));
        assert!(!glob.matches("abc"));
        assert!(!glob.matches("a*x"));
    }

    #[test]
    fn test_glob_is_match_all() {
        assert!(Glob::new("*").is_match_all());
        assert!(!Glob::new("**").is_match_all());
        let mut literal = Glob::default();
        literal.push_literal("*");
        assert!(!literal.is_match_all());
    }

    #[test]
    fn test_glob_matches_arn_like_arn_pattern() {
        let arn = Arn::parse("arn:aws:s3:::my-bucket/a:b").unwrap();
        for pattern in [
            "*",
            "arn:aws:s3:::my-bucket/*",
            "arn:aws:s3:::my-bucket/a:b",
            "arn:*:s3:::*",
            "arn:aws:ec2:::*",
            "arn:aws:s3:::other/*",
        ] {
            let expected = ArnPattern::parse(pattern).unwrap().matches(&arn);
            assert_eq!(
                Glob::new(pattern).matches_arn(&arn),
                Some(expected),
                "{pattern}"
            );
        }
    }

    #[test]
    fn test_glob_matches_arn_rejects_non_arn_patterns() {
        let arn = Arn::parse("arn:aws:s3:::my-bucket").unwrap();
        assert_eq!(Glob::new("arn:aws:s3").matches_arn(&arn), None);
        assert_eq!(Glob::new("*:aws:s3:::my-bucket").matches_arn(&arn), None);
        assert!(!Glob::new("my-bucket").is_arn_pattern());
    }

    #[test]
    fn test_glob_matches_arn_literal_asterisk() {
        let mut glob = Glob::new("arn:aws:s3:::my-bucket/");
        glob.push_literal("*");
        let literal = Arn::parse("arn:aws:s3:::my-bucket/*").unwrap();
        let other = Arn::parse("arn:aws:s3:::my-bucket/key").unwrap();
        assert_eq!(glob.matches_arn(&literal), Some(true));
        assert_eq!(glob.matches_arn(&other), Some(false));
    }
}

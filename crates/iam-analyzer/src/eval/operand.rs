//! The typed values that condition operators compare.

use std::net::IpAddr;

use ipnet::IpNet;
use jiff::civil;

use crate::error::{Error, Result};

/// A value that a condition operator reads from text before comparing it.
pub(crate) trait Operand: PartialOrd + Sized {
    /// Read a value from a request or from a policy.
    fn parse(text: &str) -> Result<Self>;

    /// Read both values and test them.
    fn compare(request: &str, policy: &str, test: fn(&Self, &Self) -> bool) -> Result<bool> {
        let request = Self::parse(request)?;
        let policy = Self::parse(policy)?;
        Ok(test(&request, &policy))
    }
}

/// A value of the `Numeric*` operators.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub(crate) struct Number(f64);

impl Operand for Number {
    fn parse(text: &str) -> Result<Self> {
        text.parse()
            .map(Self)
            .map_err(|_| Error::InvalidConditionValue {
                operator: "Numeric".to_string(),
                message: format!("cannot parse '{text}' as number"),
            })
    }
}

/// A value of the `Bool` operator.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub(crate) struct Boolean(bool);

impl Operand for Boolean {
    fn parse(text: &str) -> Result<Self> {
        match text.to_lowercase().as_str() {
            "true" | "1" => Ok(Self(true)),
            "false" | "0" => Ok(Self(false)),
            _ => Err(Error::InvalidConditionValue {
                operator: "Bool".to_string(),
                message: format!("cannot parse '{text}' as boolean"),
            }),
        }
    }
}

/// A value of the `Date*` operators, in nanoseconds since the epoch.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub(crate) struct Timestamp(i128);

impl Operand for Timestamp {
    /// AWS: date/time values must use "one of the W3C implementations of the ISO
    /// 8601 date formats" or epoch (UNIX) time. An integer is read as epoch
    /// seconds; anything else must be exactly one of the W3C profile's forms (see
    /// [`W3cDate`]).
    fn parse(text: &str) -> Result<Self> {
        if let Ok(epoch) = text.parse::<i64>() {
            return Ok(Self(
                i128::from(epoch).saturating_mul(Self::NANOS_PER_SECOND),
            ));
        }
        W3cDate(text.as_bytes())
            .timestamp()
            .ok_or_else(|| Error::InvalidConditionValue {
                operator: "Date".to_string(),
                message: format!(
                    "invalid date '{text}': expected epoch seconds or a W3C ISO 8601 date \
                     (YYYY-MM-DD, YYYY-MM-DDThh:mm:ssZ, ...)"
                ),
            })
    }
}

impl Timestamp {
    const NANOS_PER_SECOND: i128 = 1_000_000_000;

    fn from_parts(seconds: i64, nanos: i64) -> Option<Self> {
        i128::from(seconds)
            .checked_mul(Self::NANOS_PER_SECOND)?
            .checked_add(i128::from(nanos))
            .map(Self)
    }
}

/// A date in the W3C profile of ISO 8601 (<https://www.w3.org/TR/NOTE-datetime>).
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
/// start of that period in UTC. A bare `YYYY` never gets here, since
/// [`Timestamp`] reads integers as epoch seconds first.
///
/// A fraction of a second counts. AWS does not document this; it is AWS's
/// recorded decisions, the `Date-fraction*` cases in
/// `crates/iam-analyzer-conformance`. Digits past the ninth are dropped, which
/// is an assumption.
struct W3cDate<'a>(&'a [u8]);

impl W3cDate<'_> {
    fn timestamp(&self) -> Option<Timestamp> {
        let midnight = self.midnight()?;
        // YYYY, YYYY-MM and YYYY-MM-DD end here; anything longer has a time
        if matches!(self.0.len(), 4 | 7 | 10) {
            return Timestamp::from_parts(midnight, 0);
        }

        self.expect(10, b'T')?;
        let hour = self.digits(11, 2)?;
        self.expect(13, b':')?;
        let minute = self.digits(14, 2)?;
        let mut zone_at = 16;
        let mut second = 0;
        let mut nanos = 0;
        if self.has(zone_at, b':') {
            second = self.digits(17, 2)?;
            zone_at = 19;
            if self.has(zone_at, b'.') {
                let fraction = self.0.get(20..)?;
                let fraction = fraction.iter().take_while(|d| d.is_ascii_digit()).count();
                nanos = self.nanos(fraction)?;
                zone_at = fraction.checked_add(20)?;
            }
        }
        if second > 59 {
            return None;
        }

        let seconds = midnight
            .checked_add(Self::clock(hour, minute)?)?
            .checked_add(second)?
            .checked_sub(self.offset(zone_at)?)?;
        Timestamp::from_parts(seconds, nanos)
    }

    /// The start of the day, month or year, in seconds since the epoch.
    fn midnight(&self) -> Option<i64> {
        let year = self.digits(0, 4)?;
        let mut month = 1;
        let mut day = 1;
        if self.0.len() != 4 {
            self.expect(4, b'-')?;
            month = self.digits(5, 2)?;
            if self.0.len() != 7 {
                self.expect(7, b'-')?;
                day = self.digits(8, 2)?;
            }
        }
        let date = civil::Date::new(
            i16::try_from(year).ok()?,
            i8::try_from(month).ok()?,
            i8::try_from(day).ok()?,
        )
        .ok()?;
        let days = date
            .since(civil::Date::constant(1970, 1, 1))
            .ok()?
            .get_days();
        i64::from(days).checked_mul(86_400)
    }

    /// The fraction of a second, whose `length` digits start at the 20th byte.
    fn nanos(&self, length: usize) -> Option<i64> {
        let kept = length.min(9);
        if kept == 0 {
            return None;
        }
        let dropped_zeros = 9_u32.checked_sub(u32::try_from(kept).ok()?)?;
        self.digits(20, kept)?
            .checked_mul(10_i64.checked_pow(dropped_zeros)?)
    }

    /// The time zone that starts at `at` and ends the text, in seconds.
    fn offset(&self, at: usize) -> Option<i64> {
        match self.0.get(at..)? {
            b"Z" => Some(0),
            [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
                let offset = Self::clock(
                    self.digits(at.checked_add(1)?, 2)?,
                    self.digits(at.checked_add(4)?, 2)?,
                )?;
                if *sign == b'-' {
                    offset.checked_neg()
                } else {
                    Some(offset)
                }
            }
            _ => None,
        }
    }

    /// Hours and minutes in seconds. `None` if they are not a time of day.
    fn clock(hours: i64, minutes: i64) -> Option<i64> {
        if hours > 23 || minutes > 59 {
            return None;
        }
        hours.checked_mul(60)?.checked_add(minutes)?.checked_mul(60)
    }

    fn digits(&self, start: usize, length: usize) -> Option<i64> {
        let field = self.0.get(start..)?.get(..length)?;
        field.iter().try_fold(0_i64, |number, byte| {
            let digit = char::from(*byte).to_digit(10)?;
            number.checked_mul(10)?.checked_add(i64::from(digit))
        })
    }

    fn has(&self, at: usize, byte: u8) -> bool {
        self.0.get(at) == Some(&byte)
    }

    fn expect(&self, at: usize, byte: u8) -> Option<()> {
        self.has(at, byte).then_some(())
    }
}

/// A policy value of the `IpAddress` operators: one address or a CIDR range.
#[derive(Debug, Clone, Copy)]
pub(crate) struct IpRange(IpNet);

impl IpRange {
    /// True if the address `request` is in the range `policy`.
    pub(crate) fn compare(request: &str, policy: &str) -> Result<bool> {
        let address: IpAddr = request.parse().map_err(|_| Error::InvalidConditionValue {
            operator: "IpAddress".to_string(),
            message: format!("invalid IP address: {request}"),
        })?;
        Ok(Self::parse(policy)?.0.contains(&address))
    }

    fn parse(text: &str) -> Result<Self> {
        let range = if text.contains('/') {
            text.parse().ok()
        } else {
            text.parse::<IpAddr>().ok().map(IpNet::from)
        };
        range.map(Self).ok_or_else(|| Error::InvalidConditionValue {
            operator: "IpAddress".to_string(),
            message: format!("invalid CIDR network: {text}"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RequestContext;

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
                Timestamp::parse(input)
                    .ok()
                    .map(|time| time.0.div_euclid(Timestamp::NANOS_PER_SECOND)),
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
                Timestamp::parse(input).unwrap(),
                Timestamp(nanos),
                "{input}"
            );
        }
    }

    #[test]
    fn test_generated_current_time_is_a_valid_date() {
        // aws:CurrentTime and aws:EpochTime without a context value are
        // generated from the clock and must parse as Date condition values
        let ctx = RequestContext::builder()
            .action("s3:GetObject")
            .resource("arn:aws:s3:::bucket/key")
            .build()
            .unwrap();
        let current = ctx.get_condition_value("aws:CurrentTime").unwrap();
        let epoch = ctx.get_condition_value("aws:EpochTime").unwrap();
        let current = Timestamp::parse(&current[0]).unwrap();
        let epoch = Timestamp::parse(&epoch[0]).unwrap();
        assert!(current > Timestamp(1_700_000_000 * Timestamp::NANOS_PER_SECOND));
        // The clock may reach the next second between the two.
        assert!((epoch.0 - current.0).abs() <= Timestamp::NANOS_PER_SECOND);
    }
}

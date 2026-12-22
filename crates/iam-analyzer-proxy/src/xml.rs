//! Writing XML responses.

use std::fmt::{self, Write as _};

/// Text to write as the content of an XML element, with markup escaped.
pub(crate) struct XmlText<'a>(pub(crate) &'a str);

impl fmt::Display for XmlText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for character in self.0.chars() {
            match character {
                '&' => f.write_str("&amp;")?,
                '<' => f.write_str("&lt;")?,
                '>' => f.write_str("&gt;")?,
                other => f.write_char(other)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markup_is_escaped_once() {
        assert_eq!(XmlText("a<b>&amp;é").to_string(), "a&lt;b&gt;&amp;amp;é");
        assert_eq!(XmlText("").to_string(), "");
    }
}

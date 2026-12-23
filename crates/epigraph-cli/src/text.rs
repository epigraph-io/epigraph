//! Cutting text for display.

/// The longest prefix of `s` that is at most `max_bytes` long and ends on a
/// character boundary. A plain `&s[..max_bytes]` panics when that offset falls
/// inside a multi-byte character, which stops the program on the first claim
/// whose text has one there.
#[must_use]
pub fn prefix_on_char_boundary(s: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::prefix_on_char_boundary;

    #[test]
    fn a_cut_inside_a_character_moves_back_to_its_start() {
        // `é` is two bytes, the snowman three.
        assert_eq!(prefix_on_char_boundary("aé☃b", 0), "");
        assert_eq!(prefix_on_char_boundary("aé☃b", 1), "a");
        assert_eq!(prefix_on_char_boundary("aé☃b", 2), "a");
        assert_eq!(prefix_on_char_boundary("aé☃b", 3), "aé");
        assert_eq!(prefix_on_char_boundary("aé☃b", 5), "aé");
        assert_eq!(prefix_on_char_boundary("aé☃b", 6), "aé☃");
        assert_eq!(prefix_on_char_boundary("aé☃b", 7), "aé☃b");
        assert_eq!(prefix_on_char_boundary("aé☃b", 100), "aé☃b");
        assert_eq!(prefix_on_char_boundary("☃", 2), "");
    }
}

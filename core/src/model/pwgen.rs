use crate::model::wordlist::PASSPHRASE_WORDLIST;
use rand_core::{OsRng, RngCore};

const LOWER_CHARS: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER_CHARS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGIT_CHARS: &str = "0123456789";
const SYMBOL_CHARS: &str = "!@#$%^&*()-_=+[]{};:,.<>?/";
const AMBIGUOUS: &str = "lI1O0|`'\"";

/// Unbiased uniform integer in `0..upper` using rejection sampling over OsRng.
fn random_usize(upper: usize) -> usize {
    assert!(upper > 0);
    let upper_u64 = upper as u64;
    let zone = u64::MAX - (u64::MAX % upper_u64);
    loop {
        let val = OsRng.next_u64();
        if val < zone {
            return (val % upper_u64) as usize;
        }
    }
}

fn filter_chars(pool: &str, avoid_ambiguous: bool) -> Vec<char> {
    pool.chars()
        .filter(|c| !avoid_ambiguous || !AMBIGUOUS.contains(*c))
        .collect()
}

pub fn generate_password(
    length: usize,
    use_lower: bool,
    use_upper: bool,
    use_digits: bool,
    use_symbols: bool,
    avoid_ambiguous: bool,
) -> String {
    let len = length.clamp(4, 256);
    let mut classes: Vec<Vec<char>> = Vec::new();
    if use_lower {
        classes.push(filter_chars(LOWER_CHARS, avoid_ambiguous));
    }
    if use_upper {
        classes.push(filter_chars(UPPER_CHARS, avoid_ambiguous));
    }
    if use_digits {
        classes.push(filter_chars(DIGIT_CHARS, avoid_ambiguous));
    }
    if use_symbols {
        classes.push(filter_chars(SYMBOL_CHARS, avoid_ambiguous));
    }
    classes.retain(|c| !c.is_empty());
    if classes.is_empty() {
        classes.push(filter_chars(LOWER_CHARS, avoid_ambiguous));
    }

    let alphabet: Vec<char> = classes.iter().flatten().copied().collect();
    let mut chars: Vec<char> = Vec::with_capacity(len);

    if len >= classes.len() {
        for cls in &classes {
            chars.push(cls[random_usize(cls.len())]);
        }
    }
    while chars.len() < len {
        chars.push(alphabet[random_usize(alphabet.len())]);
    }

    // Fisher-Yates shuffle
    for i in (1..chars.len()).rev() {
        let j = random_usize(i + 1);
        chars.swap(i, j);
    }

    chars.into_iter().collect()
}

pub fn generate_passphrase(
    word_count: usize,
    separator: &str,
    capitalize: bool,
    include_number: bool,
) -> String {
    let count = word_count.clamp(2, 32);
    let mut words: Vec<String> = Vec::with_capacity(count);
    for _ in 0..count {
        let raw = PASSPHRASE_WORDLIST[random_usize(PASSPHRASE_WORDLIST.len())];
        if capitalize {
            let mut chs = raw.chars();
            let cap = match chs.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chs.as_str(),
                None => String::new(),
            };
            words.push(cap);
        } else {
            words.push(raw.to_string());
        }
    }
    if include_number && !words.is_empty() {
        let idx = random_usize(words.len());
        let num = random_usize(10);
        words[idx].push_str(&num.to_string());
    }
    words.join(separator)
}

pub fn generate_pin(length: usize) -> String {
    let len = length.clamp(1, 32);
    (0..len)
        .map(|_| char::from(b'0' + (random_usize(10) as u8)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_respects_length_and_classes() {
        let pw = generate_password(24, true, true, true, false, false);
        assert_eq!(pw.len(), 24);
        assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
        assert!(!pw.chars().any(|c| SYMBOL_CHARS.contains(c)));

        let pw_sym = generate_password(32, true, true, true, true, true);
        assert_eq!(pw_sym.len(), 32);
        assert!(pw_sym.chars().any(|c| SYMBOL_CHARS.contains(c)));
        assert!(!pw_sym.chars().any(|c| AMBIGUOUS.contains(c)));
    }

    #[test]
    fn passphrase_and_pin_work() {
        let phrase = generate_passphrase(5, "-", true, true);
        let parts: Vec<&str> = phrase.split('-').collect();
        assert_eq!(parts.len(), 5);
        assert!(phrase.chars().any(|c| c.is_ascii_digit()));

        let pin = generate_pin(6);
        assert_eq!(pin.len(), 6);
        assert!(pin.chars().all(|c| c.is_ascii_digit()));
    }
}

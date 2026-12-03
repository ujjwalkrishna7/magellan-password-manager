//! Password / passphrase generation (CSPRNG, rejection sampling, no modulo bias)
//! and a conservative strength estimator.

use crate::crypto::uniform;
use crate::error::{Error, Result};
use std::collections::HashSet;
use std::sync::OnceLock;
use zeroize::Zeroizing;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/~";
const AMBIGUOUS: &str = "Il1O0o|`'\"";

static WORDLIST: &str = include_str!("eff_large_wordlist.txt");

pub fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| WORDLIST.lines().filter_map(|l| l.split_whitespace().nth(1)).collect())
}

#[derive(Clone, Debug)]
pub struct PasswordOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
    pub min_digits: usize,
    pub min_symbols: usize,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self { length: 24, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_ambiguous: false, min_digits: 2, min_symbols: 2 }
    }
}

fn pool(set: &str, avoid_ambiguous: bool) -> Vec<char> {
    set.chars().filter(|c| !(avoid_ambiguous && AMBIGUOUS.contains(*c))).collect()
}

fn pick(pool: &[char]) -> char {
    pool[uniform(pool.len())]
}

pub fn generate_password(o: &PasswordOptions) -> Result<Zeroizing<String>> {
    if !(1..=512).contains(&o.length) {
        return Err(Error::Invalid("length must be between 1 and 512".into()));
    }
    let classes: Vec<(Vec<char>, usize)> = [(o.lowercase, LOWER, 1), (o.uppercase, UPPER, 1), (o.digits, DIGITS, o.min_digits.max(1)), (o.symbols, SYMBOLS, o.min_symbols.max(1))]
        .into_iter()
        .filter(|(on, _, _)| *on)
        .map(|(_, set, min)| (pool(set, o.avoid_ambiguous), min))
        .collect();
    if classes.is_empty() {
        return Err(Error::Invalid("enable at least one character set".into()));
    }
    let required: usize = classes.iter().map(|(_, m)| *m).sum();
    // If the requested length can't satisfy every minimum, relax minimums to 1 each.
    let classes: Vec<(Vec<char>, usize)> = if required > o.length { classes.into_iter().map(|(p, _)| (p, 1)).collect() } else { classes };
    let required: usize = classes.iter().map(|(_, m)| *m).sum();
    if required > o.length {
        return Err(Error::Invalid("length too short for the selected character sets".into()));
    }
    let all: Vec<char> = classes.iter().flat_map(|(p, _)| p.iter().copied()).collect();
    let mut chars: Vec<char> = Vec::with_capacity(o.length);
    for (p, min) in &classes {
        for _ in 0..*min {
            chars.push(pick(p));
        }
    }
    while chars.len() < o.length {
        chars.push(pick(&all));
    }
    // Fisher-Yates shuffle so required characters aren't clustered at the start.
    for i in (1..chars.len()).rev() {
        chars.swap(i, uniform(i + 1));
    }
    Ok(Zeroizing::new(chars.into_iter().collect()))
}

#[derive(Clone, Debug)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self { words: 6, separator: "-".into(), capitalize: false, include_number: false }
    }
}

pub fn generate_passphrase(o: &PassphraseOptions) -> Result<Zeroizing<String>> {
    if !(3..=24).contains(&o.words) {
        return Err(Error::Invalid("passphrases need 3-24 words".into()));
    }
    let list = wordlist();
    let mut words: Vec<String> = (0..o.words)
        .map(|_| {
            let w = list[uniform(list.len())];
            if o.capitalize {
                let mut c = w.chars();
                c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
            } else {
                w.to_string()
            }
        })
        .collect();
    if o.include_number {
        let i = uniform(words.len());
        words[i].push_str(&uniform(10).to_string());
    }
    Ok(Zeroizing::new(words.join(&o.separator)))
}

/// Theoretical entropy (bits) of the configured password generator.
pub fn password_entropy_bits(o: &PasswordOptions) -> f64 {
    let n: usize = [(o.lowercase, LOWER), (o.uppercase, UPPER), (o.digits, DIGITS), (o.symbols, SYMBOLS)].into_iter().filter(|(on, _)| *on).map(|(_, s)| pool(s, o.avoid_ambiguous).len()).sum();
    if n == 0 {
        0.0
    } else {
        o.length as f64 * (n as f64).log2()
    }
}

pub fn passphrase_entropy_bits(o: &PassphraseOptions) -> f64 {
    o.words as f64 * (wordlist().len() as f64).log2() + if o.include_number { 3.3 } else { 0.0 }
}

// ---------------------------------------------------------------------------------------
// Strength estimation
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    VeryWeak = 0,
    Weak = 1,
    Fair = 2,
    Good = 3,
    Excellent = 4,
}

impl Strength {
    pub fn label(&self) -> &'static str {
        match self {
            Strength::VeryWeak => "Very weak",
            Strength::Weak => "Weak",
            Strength::Fair => "Fair",
            Strength::Good => "Good",
            Strength::Excellent => "Excellent",
        }
    }
}

const COMMON: &[&str] = &[
    "password",
    "123456",
    "123456789",
    "12345678",
    "12345",
    "1234567",
    "qwerty",
    "abc123",
    "111111",
    "123123",
    "admin",
    "letmein",
    "welcome",
    "monkey",
    "dragon",
    "football",
    "iloveyou",
    "master",
    "sunshine",
    "princess",
    "login",
    "passw0rd",
    "starwars",
    "whatever",
    "trustno1",
    "000000",
    "qwertyuiop",
    "1q2w3e4r",
    "654321",
    "superman",
    "batman",
    "shadow",
    "michael",
    "baseball",
    "freedom",
    "hello",
    "charlie",
    "donald",
    "password1",
    "qazwsx",
    "zaq12wsx",
    "changeme",
    "secret",
    "root",
    "test",
    "guest",
    "default",
    "access",
    "flower",
    "hottie",
    "loveme",
    "ashley",
    "mustang",
    "696969",
    "jordan",
    "harley",
    "ranger",
    "hunter",
    "buster",
    "soccer",
    "tigger",
    "robert",
    "thomas",
    "hockey",
    "ginger",
    "andrew",
    "joshua",
    "pepper",
    "daniel",
    "summer",
    "winter",
    "asdfgh",
    "asdfghjkl",
    "zxcvbn",
    "zxcvbnm",
    "1qaz2wsx",
    "q1w2e3r4",
    "pass",
    "pass123",
    "p@ssw0rd",
    "p@ssword",
    "welcome1",
    "abcd1234",
    "abc12345",
    "iloveyou1",
    "lovely",
    "computer",
    "internet",
    "samsung",
    "google",
    "facebook",
    "pokemon",
    "cheese",
    "killer",
    "matrix",
    "jesus",
    "monkey1",
];

const KEYBOARD_WALKS: &[&str] = &["qwerty", "asdfgh", "zxcvbn", "qazwsx", "1qaz2wsx", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "0987654321", "poiuyt", "lkjhgf", "mnbvcx"];

fn word_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| wordlist().iter().copied().collect())
}

fn leet_fold(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            '7' => 't',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// Estimated guessing entropy in bits. Deliberately pessimistic: sequences, repeats,
/// keyboard walks, dictionary words and common passwords are all discounted.
pub fn estimate_bits(pw: &str) -> f64 {
    if pw.is_empty() {
        return 0.0;
    }
    let lower = pw.to_lowercase();
    let folded = leet_fold(pw);
    let stripped: String = folded.chars().filter(|c| c.is_ascii_alphabetic()).collect();
    for c in COMMON {
        let cf = leet_fold(c);
        if lower == *c || folded == cf || stripped == cf || lower.trim_end_matches(|ch: char| ch.is_ascii_digit() || "!?.".contains(ch)) == *c {
            return 6.0;
        }
    }

    let chars: Vec<char> = pw.chars().collect();
    // Character-class pool size.
    let mut pool = 0f64;
    if chars.iter().any(|c| c.is_ascii_lowercase()) {
        pool += 26.0;
    }
    if chars.iter().any(|c| c.is_ascii_uppercase()) {
        pool += 26.0;
    }
    if chars.iter().any(|c| c.is_ascii_digit()) {
        pool += 10.0;
    }
    if chars.iter().any(|c| c.is_ascii() && !c.is_ascii_alphanumeric()) {
        pool += 33.0;
    }
    if chars.iter().any(|c| !c.is_ascii()) {
        pool += 100.0;
    }
    let per_char = pool.max(2.0).log2();

    // Count "effective" characters: repeats and +1/-1 runs contribute almost nothing.
    let mut effective = 0f64;
    let mut seen: HashSet<char> = HashSet::new();
    let mut i = 0;
    while i < chars.len() {
        // run of constant step (e.g. aaaa, abcd, 4321)
        let mut j = i + 1;
        if j < chars.len() {
            let step = chars[j] as i64 - chars[i] as i64;
            if step.abs() <= 1 {
                while j + 1 < chars.len() && chars[j + 1] as i64 - chars[j] as i64 == step {
                    j += 1;
                }
                let run = j - i + 1;
                if run >= 3 {
                    effective += 2.0; // start char + direction
                    for c in &chars[i..=j] {
                        seen.insert(*c);
                    }
                    i = j + 1;
                    continue;
                }
            }
        }
        effective += if seen.insert(chars[i]) { 1.0 } else { 0.35 };
        i += 1;
    }
    let mut bits = effective * per_char;

    // Keyboard walks.
    for walk in KEYBOARD_WALKS {
        if lower.contains(walk) {
            bits -= walk.len() as f64 * per_char * 0.8;
        }
    }

    // Dictionary words: a word costs log2(dictionary size), not its letter count.
    let mut word_bits = 0.0;
    let mut covered = 0usize;
    let mut cur = String::new();
    let flush = |cur: &mut String, word_bits: &mut f64, covered: &mut usize| {
        if cur.len() >= 3 && word_set().contains(cur.as_str()) {
            *word_bits += (word_set().len() as f64).log2();
            *covered += cur.len();
        }
        cur.clear();
    };
    for c in folded.chars() {
        if c.is_ascii_alphabetic() {
            cur.push(c);
        } else {
            flush(&mut cur, &mut word_bits, &mut covered);
        }
    }
    flush(&mut cur, &mut word_bits, &mut covered);
    if covered > 0 {
        let rest = (chars.len() - covered.min(chars.len())) as f64;
        let dict_total = word_bits + rest * per_char * 0.9;
        bits = bits.min(dict_total);
    }
    bits.max(1.0)
}

pub fn strength(pw: &str) -> Strength {
    let b = estimate_bits(pw);
    if b < 28.0 {
        Strength::VeryWeak
    } else if b < 40.0 {
        Strength::Weak
    } else if b < 60.0 {
        Strength::Fair
    } else if b < 80.0 {
        Strength::Good
    } else {
        Strength::Excellent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_is_complete() {
        let w = wordlist();
        assert_eq!(w.len(), 7776);
        assert_eq!(w[0], "abacus");
        assert!(w.iter().all(|x| !x.is_empty()));
    }

    #[test]
    fn password_has_requested_length_and_classes() {
        let o = PasswordOptions::default();
        for _ in 0..200 {
            let p = generate_password(&o).unwrap();
            assert_eq!(p.chars().count(), 24);
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().filter(|c| c.is_ascii_digit()).count() >= 2);
            assert!(p.chars().filter(|c| SYMBOLS.contains(*c)).count() >= 2);
        }
    }

    #[test]
    fn password_respects_disabled_sets() {
        let o = PasswordOptions { symbols: false, digits: false, uppercase: false, ..Default::default() };
        for _ in 0..50 {
            assert!(generate_password(&o).unwrap().chars().all(|c| c.is_ascii_lowercase()));
        }
        let o = PasswordOptions { lowercase: false, uppercase: false, symbols: false, ..Default::default() };
        assert!(generate_password(&o).unwrap().chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn password_avoids_ambiguous_characters() {
        let o = PasswordOptions { avoid_ambiguous: true, length: 200, ..Default::default() };
        for _ in 0..20 {
            assert!(!generate_password(&o).unwrap().chars().any(|c| AMBIGUOUS.contains(c)));
        }
    }

    #[test]
    fn password_validation() {
        assert!(generate_password(&PasswordOptions { length: 0, ..Default::default() }).is_err());
        assert!(generate_password(&PasswordOptions { length: 513, ..Default::default() }).is_err());
        assert!(generate_password(&PasswordOptions { lowercase: false, uppercase: false, digits: false, symbols: false, ..Default::default() }).is_err());
        // 4 classes need at least 4 characters.
        assert!(generate_password(&PasswordOptions { length: 3, ..Default::default() }).is_err());
        assert_eq!(generate_password(&PasswordOptions { length: 4, ..Default::default() }).unwrap().len(), 4);
        // Minimums larger than length are relaxed rather than failing.
        assert_eq!(generate_password(&PasswordOptions { length: 6, min_digits: 5, min_symbols: 5, ..Default::default() }).unwrap().len(), 6);
    }

    #[test]
    fn passwords_are_unique() {
        let o = PasswordOptions::default();
        let set: HashSet<String> = (0..500).map(|_| generate_password(&o).unwrap().to_string()).collect();
        assert_eq!(set.len(), 500);
    }

    #[test]
    fn character_distribution_is_roughly_uniform() {
        let o = PasswordOptions { length: 512, uppercase: false, digits: false, symbols: false, min_digits: 0, min_symbols: 0, ..Default::default() };
        let mut counts = [0usize; 26];
        for _ in 0..200 {
            for c in generate_password(&o).unwrap().chars() {
                counts[(c as u8 - b'a') as usize] += 1;
            }
        }
        let total: usize = counts.iter().sum();
        let expect = total as f64 / 26.0;
        for c in counts {
            assert!((c as f64 - expect).abs() < expect * 0.12, "biased distribution: {c} vs {expect}");
        }
    }

    #[test]
    fn passphrase_shape() {
        let p = generate_passphrase(&PassphraseOptions::default()).unwrap();
        let parts: Vec<&str> = p.split('-').collect();
        assert_eq!(parts.len(), 6);
        assert!(parts.iter().all(|w| wordlist().contains(w)));
        let o = PassphraseOptions { words: 4, separator: " ".into(), capitalize: true, include_number: true };
        let p = generate_passphrase(&o).unwrap();
        let parts: Vec<&str> = p.split(' ').collect();
        assert_eq!(parts.len(), 4);
        assert!(parts.iter().all(|w| w.chars().next().unwrap().is_uppercase()));
        assert_eq!(p.chars().filter(|c| c.is_ascii_digit()).count(), 1);
    }

    #[test]
    fn passphrase_validation() {
        assert!(generate_passphrase(&PassphraseOptions { words: 2, ..Default::default() }).is_err());
        assert!(generate_passphrase(&PassphraseOptions { words: 25, ..Default::default() }).is_err());
    }

    #[test]
    fn entropy_math() {
        let o = PasswordOptions { length: 10, uppercase: false, symbols: false, digits: false, ..Default::default() };
        assert!((password_entropy_bits(&o) - 10.0 * 26f64.log2()).abs() < 1e-9);
        let p = PassphraseOptions { words: 6, ..Default::default() };
        assert!((passphrase_entropy_bits(&p) - 77.55).abs() < 0.01);
    }

    #[test]
    fn strength_ranks_obviously_bad_passwords_low() {
        for bad in ["password", "Password1", "P@ssw0rd", "123456", "qwerty123", "aaaaaaaaaaaa", "abcdefgh", "letmein!", "admin", "iloveyou"] {
            assert!(strength(bad) <= Strength::Weak, "{bad} -> {:?} ({:.1} bits)", strength(bad), estimate_bits(bad));
        }
        assert_eq!(strength(""), Strength::VeryWeak);
    }

    #[test]
    fn strength_ranks_generated_secrets_high() {
        for _ in 0..50 {
            let p = generate_password(&PasswordOptions::default()).unwrap();
            assert_eq!(strength(&p), Strength::Excellent, "{}", estimate_bits(&p));
        }
        let pp = generate_passphrase(&PassphraseOptions::default()).unwrap();
        assert!(strength(&pp) >= Strength::Good);
    }

    #[test]
    fn dictionary_phrases_are_not_overrated() {
        // 2 dictionary words ≈ 26 bits, even though the string is long.
        assert!(strength("abacus-abdomen") <= Strength::Weak, "{}", estimate_bits("abacus-abdomen"));
    }

    #[test]
    fn longer_is_not_weaker() {
        assert!(estimate_bits("kX9#mQ2$vL7!") < estimate_bits("kX9#mQ2$vL7!zR4&"));
    }
}

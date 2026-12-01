//! Password and passphrase generation.
//!
//! Every index comes from the operating system CSPRNG. Indexes are chosen by
//! rejection sampling, so a modulus that does not divide `2^32` does not bias
//! the result. The password is then shuffled with Fisher-Yates. The passphrase
//! wordlist is the EFF large wordlist, which is in the public domain. The
//! default passphrase is 6 words, and the result includes its entropy.

use secrecy::SecretString;

use crate::crypto::{fill_random, CryptoError};

/// Shortest generated password.
pub const MIN_PASSWORD_LENGTH: usize = 12;

/// Longest generated password.
pub const MAX_PASSWORD_LENGTH: usize = 128;

/// Fewest words in a generated passphrase.
pub const MIN_PASSPHRASE_WORDS: usize = 6;

/// Most words in a generated passphrase.
pub const MAX_PASSPHRASE_WORDS: usize = 64;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{}|;:,.<>?/~";
const LOOKALIKES: &[char] = &['0', 'O', 'o', 'l', '1', 'I', '|'];

/// Which characters a generated password may use.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct PasswordOptions {
    /// Length in characters. Must be 12 through 128.
    pub length: usize,
    /// Include `a-z`.
    pub lowercase: bool,
    /// Include `A-Z`.
    pub uppercase: bool,
    /// Include `0-9`.
    pub digits: bool,
    /// Include symbols.
    pub symbols: bool,
    /// Drop `0`, `O`, `o`, `l`, `1`, `I`, and `|`.
    pub exclude_lookalikes: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_lookalikes: false,
        }
    }
}

/// How many words to draw from the EFF list, and what to put between them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct PassphraseOptions {
    /// Number of words. Must be 6 through 64. The default is 6.
    pub words: usize,
    /// Text placed between words. It is not part of the entropy.
    pub separator: String,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 6,
            separator: "-".to_string(),
        }
    }
}

/// A generated secret and an entropy estimate, in bits.
///
/// The estimate is `length * log2(pool)` for a password and
/// `words * log2(7776)` for a passphrase. It does not subtract the
/// "at least one character from each class" rule.
pub struct GeneratedSecret {
    /// The password or passphrase.
    pub value: SecretString,
    /// Estimated entropy, in bits.
    pub entropy_bits: f64,
}

/// Why generation was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GeneratorError {
    /// The length is outside 12 through 128, or shorter than the number of classes.
    #[error("the password length is not allowed")]
    Length,
    /// No character class was enabled.
    #[error("at least one character class is required")]
    NoCharacters,
    /// A requested class had no characters left after exclusions.
    #[error("a character class was empty")]
    EmptyClass,
    /// The word count is outside 6 through 64.
    #[error("the passphrase length is not allowed")]
    WordCount,
    /// The separator is longer than 16 characters or contains a control character.
    #[error("the passphrase separator is not allowed")]
    Separator,
    /// The operating system random number generator failed.
    #[error("the system random number generator failed")]
    Randomness,
}

impl From<CryptoError> for GeneratorError {
    fn from(_: CryptoError) -> Self {
        Self::Randomness
    }
}

/// Generate a password that contains at least one character from each enabled class.
///
/// # Errors
///
/// Returns an error when the length or the classes are not usable.
pub fn generate_password(options: &PasswordOptions) -> Result<GeneratedSecret, GeneratorError> {
    if !(MIN_PASSWORD_LENGTH..=MAX_PASSWORD_LENGTH).contains(&options.length) {
        return Err(GeneratorError::Length);
    }
    let classes = character_classes(options)?;
    if options.length < classes.len() {
        return Err(GeneratorError::Length);
    }
    let mut pool = Vec::new();
    for class in &classes {
        pool.extend_from_slice(class);
    }
    let mut chars = Vec::with_capacity(options.length);
    for class in &classes {
        chars.push(pick(class)?);
    }
    while chars.len() < options.length {
        chars.push(pick(&pool)?);
    }
    shuffle(&mut chars)?;
    let value = SecretString::from(chars.into_iter().collect::<String>());
    let entropy_bits = (pool.len() as f64).log2() * options.length as f64;
    Ok(GeneratedSecret {
        value,
        entropy_bits,
    })
}

/// Generate a passphrase from the EFF large wordlist.
///
/// # Errors
///
/// Returns an error when the word count or separator is not usable.
pub fn generate_passphrase(options: &PassphraseOptions) -> Result<GeneratedSecret, GeneratorError> {
    if !(MIN_PASSPHRASE_WORDS..=MAX_PASSPHRASE_WORDS).contains(&options.words) {
        return Err(GeneratorError::WordCount);
    }
    if options.separator.chars().count() > 16 || options.separator.chars().any(char::is_control) {
        return Err(GeneratorError::Separator);
    }
    let words = wordlist();
    let mut chosen = Vec::with_capacity(options.words);
    for _ in 0..options.words {
        chosen.push(words[random_index(words.len())?]);
    }
    let value = SecretString::from(chosen.join(&options.separator));
    let entropy_bits = (words.len() as f64).log2() * options.words as f64;
    Ok(GeneratedSecret {
        value,
        entropy_bits,
    })
}

fn character_classes(options: &PasswordOptions) -> Result<Vec<Vec<char>>, GeneratorError> {
    let mut classes = Vec::new();
    for (enabled, alphabet) in [
        (options.lowercase, LOWER),
        (options.uppercase, UPPER),
        (options.digits, DIGITS),
        (options.symbols, SYMBOLS),
    ] {
        if !enabled {
            continue;
        }
        let class: Vec<char> = alphabet
            .chars()
            .filter(|character| !options.exclude_lookalikes || !LOOKALIKES.contains(character))
            .collect();
        if class.is_empty() {
            return Err(GeneratorError::EmptyClass);
        }
        classes.push(class);
    }
    if classes.is_empty() {
        return Err(GeneratorError::NoCharacters);
    }
    Ok(classes)
}

fn pick(pool: &[char]) -> Result<char, GeneratorError> {
    Ok(pool[random_index(pool.len())?])
}

fn shuffle(chars: &mut [char]) -> Result<(), GeneratorError> {
    shuffle_with(chars, random_index)
}

/// Fisher-Yates. `next` returns an index in `0..len`.
fn shuffle_with(
    chars: &mut [char],
    mut next: impl FnMut(usize) -> Result<usize, GeneratorError>,
) -> Result<(), GeneratorError> {
    if chars.len() < 2 {
        return Ok(());
    }
    for index in (1..chars.len()).rev() {
        let swap = next(index + 1)?;
        chars.swap(index, swap);
    }
    Ok(())
}

/// Map one random `u32` into `0..len`, or reject it when it sits in the biased tail.
fn unbiased_index(value: u32, len: u32) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let limit = u32::MAX - (u32::MAX % len);
    if value < limit {
        Some((value % len) as usize)
    } else {
        None
    }
}

/// Unbiased index in `0..len`.
fn random_index(len: usize) -> Result<usize, GeneratorError> {
    let len = u32::try_from(len).map_err(|_| GeneratorError::Length)?;
    loop {
        let mut bytes = [0u8; 4];
        fill_random(&mut bytes)?;
        if let Some(index) = unbiased_index(u32::from_le_bytes(bytes), len) {
            return Ok(index);
        }
    }
}

fn wordlist() -> Vec<&'static str> {
    include_str!("eff_large_wordlist.txt")
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    fn sample_passwords(options: &PasswordOptions, count: usize) -> Vec<String> {
        (0..count)
            .map(|_| {
                generate_password(options)
                    .expect("password")
                    .value
                    .expose_secret()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn passwords_meet_length_class_and_exclusion_constraints() {
        let options = PasswordOptions {
            length: 12,
            exclude_lookalikes: true,
            ..PasswordOptions::default()
        };
        for password in sample_passwords(&options, 40) {
            assert_eq!(password.chars().count(), 12);
            assert!(password.chars().any(|c| c.is_ascii_lowercase()));
            assert!(password.chars().any(|c| c.is_ascii_uppercase()));
            assert!(password.chars().any(|c| c.is_ascii_digit()));
            assert!(password.chars().any(|c| SYMBOLS.contains(c)));
            assert!(password.chars().all(|c| !LOOKALIKES.contains(&c)));
        }

        let letters = PasswordOptions {
            length: 16,
            lowercase: true,
            uppercase: false,
            digits: false,
            symbols: false,
            exclude_lookalikes: false,
        };
        for password in sample_passwords(&letters, 20) {
            assert!(password.chars().all(|c| c.is_ascii_lowercase()));
        }
    }

    #[test]
    fn password_options_are_rejected_outside_the_bounds() {
        let mut options = PasswordOptions {
            length: 11,
            ..PasswordOptions::default()
        };
        assert_eq!(
            generate_password(&options).err(),
            Some(GeneratorError::Length)
        );
        options.length = 129;
        assert_eq!(
            generate_password(&options).err(),
            Some(GeneratorError::Length)
        );
        options.length = 12;
        options.lowercase = false;
        options.uppercase = false;
        options.digits = false;
        options.symbols = false;
        assert_eq!(
            generate_password(&options).err(),
            Some(GeneratorError::NoCharacters)
        );
    }

    #[test]
    fn passphrases_use_the_eff_list_and_the_separator() {
        let words = wordlist();
        assert_eq!(words.len(), 7776);
        let options = PassphraseOptions {
            words: 6,
            separator: ".".to_string(),
        };
        for _ in 0..20 {
            let generated = generate_passphrase(&options).expect("passphrase");
            let text = generated.value.expose_secret();
            let parts: Vec<_> = text.split('.').collect();
            assert_eq!(parts.len(), 6);
            assert!(parts.iter().all(|word| words.contains(word)));
            let expected = (7776_f64).log2() * 6.0;
            assert!((generated.entropy_bits - expected).abs() < 0.001);
        }
    }

    #[test]
    fn passphrase_bounds_are_enforced() {
        assert_eq!(
            generate_passphrase(&PassphraseOptions {
                words: 5,
                separator: "-".to_string(),
            })
            .err(),
            Some(GeneratorError::WordCount)
        );
        let defaults = PassphraseOptions::default();
        assert!(defaults.words >= 6);
        let generated = generate_passphrase(&defaults).expect("default passphrase");
        let expected = (7776_f64).log2() * defaults.words as f64;
        assert!((generated.entropy_bits - expected).abs() < 0.001);
        assert!(generated.entropy_bits > 70.0);
        assert_eq!(
            generate_passphrase(&PassphraseOptions {
                words: 6,
                separator: "\n".to_string(),
            })
            .err(),
            Some(GeneratorError::Separator)
        );
    }

    #[test]
    fn sampling_rejects_the_biased_tail_and_shuffle_is_fisher_yates() {
        let len = 7u32;
        let limit = u32::MAX - (u32::MAX % len);
        assert_eq!(unbiased_index(0, len), Some(0));
        assert_eq!(unbiased_index(6, len), Some(6));
        assert_eq!(
            unbiased_index(limit - 1, len),
            Some(((limit - 1) % len) as usize)
        );
        assert_eq!(unbiased_index(limit, len), None);
        assert_eq!(unbiased_index(u32::MAX, len), None);
        assert_eq!(unbiased_index(0, 0), None);

        let mut chars = ['a', 'b', 'c'];
        shuffle_with(&mut chars, |_| Ok(0)).expect("shuffle");
        assert_eq!(chars, ['b', 'c', 'a']);
    }
}

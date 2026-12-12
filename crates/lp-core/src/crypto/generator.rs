use rand::{rngs::OsRng, seq::SliceRandom, Rng};

use crate::error::{LpError, Result};
use crate::secret::SecretString;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const LOWER_NO_AMBIG: &str = "abcdefghijkmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPER_NO_AMBIG: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const DIGITS_NO_AMBIG: &str = "23456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?";

/// Curated, memorable word list for offline Diceware-style passphrases.
const WORDLIST: &[&str] = &[
    "acorn", "admiral", "albatross", "alpine", "amber", "anchor", "anemone", "apricot",
    "archway", "arctic", "aspen", "aster", "atlas", "aurora", "autumn", "avalanche",
    "badger", "bamboo", "banyan", "barley", "basalt", "beacon", "birch", "bison",
    "blossom", "boulder", "bramble", "breeze", "bridge", "brook", "cactus", "caldera",
    "camellia", "canyon", "caribou", "cascade", "cedar", "chalet", "chariot", "cinder",
    "citadel", "citrine", "cliff", "clover", "cobalt", "comet", "compass", "condor",
    "copper", "coral", "cosmos", "cougar", "crater", "crimson", "crystal", "cypress",
    "dahlia", "dawn", "delta", "desert", "dolphin", "dragon", "drift", "dune",
    "eclipse", "edelweiss", "ember", "emerald", "equinox", "estuary", "falcon", "fern",
    "fjord", "flint", "forest", "foxtrot", "frost", "galaxy", "garnet", "geyser",
    "glacier", "granite", "griffin", "grove", "harbor", "harvest", "hawk", "hazel",
    "heather", "helios", "heron", "highland", "horizon", "hummingbird", "ibex", "icicle",
    "indigo", "island", "ivory", "jacaranda", "jade", "jaguar", "jasper", "juniper",
    "kestrel", "keystone", "lagoon", "lantern", "larch", "larkspur", "laurel", "lavender",
    "leopard", "lichen", "lighthouse", "lilac", "linden", "lotus", "lunar", "lynx",
    "magnolia", "malachite", "maple", "marigold", "mariner", "meadow", "mercury", "mesa",
    "meteor", "mistral", "monarch", "monolith", "monsoon", "moose", "moss", "mountain",
    "mulberry", "narwhal", "nebula", "nectar", "nimbus", "northstar", "nutmeg", "oasis",
    "obsidian", "ocelot", "ochre", "olive", "onyx", "opal", "orchard", "orchid",
    "oriole", "orion", "osprey", "otter", "outpost", "panther", "papyrus", "paragon",
    "pebble", "pelican", "pendulum", "penguin", "peony", "peregrine", "peridot", "petal",
    "phoenix", "pinnacle", "pioneer", "pistachio", "plateau", "plover", "polar", "poplar",
    "prairie", "prism", "puma", "quartz", "quasar", "quiver", "rainbow", "rapids",
    "raven", "redwood", "reef", "ridge", "river", "robin", "rosemary", "ruby",
    "saffron", "sage", "salmon", "sandstone", "sapphire", "savanna", "scarlet", "schooner",
    "sequoia", "serpent", "shadow", "shamrock", "shelter", "sierra", "silver", "skylark",
    "slate", "snowdrop", "solstice", "sparrow", "spruce", "starlight", "summit", "sunflower",
    "sycamore", "tamarind", "tangerine", "tempest", "terrace", "thistle", "thunder", "timber",
    "topaz", "torrent", "trail", "trident", "trillium", "tundra", "turquoise", "twilight",
    "umbra", "uplands", "valley", "vanguard", "velvet", "verbena", "verdant", "vesper",
    "violet", "volcano", "voyager", "walnut", "waterfall", "whisper", "wildflower", "willow",
    "windward", "wisteria", "wolverine", "woodland", "wren", "yarrow", "zenith", "zephyr",
];

#[derive(Debug, Clone)]
pub struct PasswordOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 5,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordStrength {
    Weak,
    Fair,
    Good,
    Strong,
    Excellent,
}

impl PasswordStrength {
    pub fn from_entropy(bits: f64) -> Self {
        if bits < 36.0 {
            Self::Weak
        } else if bits < 55.0 {
            Self::Fair
        } else if bits < 75.0 {
            Self::Good
        } else if bits < 100.0 {
            Self::Strong
        } else {
            Self::Excellent
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Weak => "Weak",
            Self::Fair => "Fair",
            Self::Good => "Good",
            Self::Strong => "Strong",
            Self::Excellent => "Excellent",
        }
    }

    pub fn fraction(self) -> f64 {
        match self {
            Self::Weak => 0.2,
            Self::Fair => 0.4,
            Self::Good => 0.6,
            Self::Strong => 0.8,
            Self::Excellent => 1.0,
        }
    }
}

/// Generate a cryptographically secure random password using `OsRng`.
pub fn generate_password(opts: &PasswordOptions) -> Result<SecretString> {
    let mut pools: Vec<&[u8]> = Vec::new();
    if opts.lowercase {
        pools.push(if opts.exclude_ambiguous {
            LOWER_NO_AMBIG.as_bytes()
        } else {
            LOWER.as_bytes()
        });
    }
    if opts.uppercase {
        pools.push(if opts.exclude_ambiguous {
            UPPER_NO_AMBIG.as_bytes()
        } else {
            UPPER.as_bytes()
        });
    }
    if opts.digits {
        pools.push(if opts.exclude_ambiguous {
            DIGITS_NO_AMBIG.as_bytes()
        } else {
            DIGITS.as_bytes()
        });
    }
    if opts.symbols {
        pools.push(SYMBOLS.as_bytes());
    }

    if pools.is_empty() {
        return Err(LpError::Crypto(
            "at least one character class must be enabled".into(),
        ));
    }
    if opts.length < pools.len() {
        return Err(LpError::Crypto(format!(
            "password length ({}) must be at least the number of enabled character classes ({})",
            opts.length,
            pools.len()
        )));
    }

    let combined: Vec<u8> = pools.iter().flat_map(|p| p.iter().copied()).collect();
    let mut rng = OsRng;
    let mut chars = Vec::with_capacity(opts.length);

    // Guarantee at least one character from each enabled class.
    for pool in &pools {
        let idx = rng.gen_range(0..pool.len());
        chars.push(pool[idx] as char);
    }

    while chars.len() < opts.length {
        let idx = rng.gen_range(0..combined.len());
        chars.push(combined[idx] as char);
    }

    chars.shuffle(&mut rng);
    Ok(SecretString::new(chars.into_iter().collect::<String>()))
}

/// Generate a Diceware-style passphrase using `OsRng`.
pub fn generate_passphrase(opts: &PassphraseOptions) -> Result<SecretString> {
    if opts.words == 0 {
        return Err(LpError::Crypto("word count must be at least 1".into()));
    }
    let mut rng = OsRng;
    let num_pos = if opts.include_number {
        Some(rng.gen_range(0..opts.words))
    } else {
        None
    };

    let mut chosen = Vec::with_capacity(opts.words);
    for i in 0..opts.words {
        let word = WORDLIST[rng.gen_range(0..WORDLIST.len())];
        let mut s = if opts.capitalize {
            let mut c = word.chars();
            match c.next() {
                None => String::new(),
                Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
            }
        } else {
            word.to_string()
        };
        if num_pos == Some(i) {
            let n: u8 = rng.gen_range(0..10);
            s.push_str(&n.to_string());
        }
        chosen.push(s);
    }

    Ok(SecretString::new(chosen.join(&opts.separator)))
}

/// Estimate password entropy in bits based on observed character pool size and length.
pub fn estimate_entropy_bits(password: &str) -> f64 {
    if password.is_empty() {
        return 0.0;
    }
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut has_non_ascii = false;

    for ch in password.chars() {
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if ch.is_ascii() {
            has_symbol = true;
        } else {
            has_non_ascii = true;
        }
    }

    let mut pool = 0usize;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 32;
    }
    if has_non_ascii {
        pool += 64;
    }

    if pool == 0 {
        return 0.0;
    }
    (password.chars().count() as f64) * (pool as f64).log2()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_respects_classes_and_no_ambiguous() {
        let opts = PasswordOptions {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        };
        let pw = generate_password(&opts).unwrap();
        let s = pw.expose();
        assert_eq!(s.len(), 24);
        assert!(s.chars().any(|c| c.is_ascii_lowercase()));
        assert!(s.chars().any(|c| c.is_ascii_uppercase()));
        assert!(s.chars().any(|c| c.is_ascii_digit()));
        assert!(s.chars().any(|c| SYMBOLS.contains(c)));
        for bad in ['0', 'O', '1', 'l', 'I'] {
            assert!(!s.contains(bad), "ambiguous char {bad} found in {s}");
        }
        assert!(estimate_entropy_bits(s) > 100.0);
    }

    #[test]
    fn passphrase_word_count_and_number() {
        let opts = PassphraseOptions {
            words: 5,
            separator: "-".into(),
            capitalize: true,
            include_number: true,
        };
        let phrase = generate_passphrase(&opts).unwrap();
        let parts: Vec<&str> = phrase.expose().split('-').collect();
        assert_eq!(parts.len(), 5);
        assert!(phrase.expose().chars().any(|c| c.is_ascii_digit()));
    }
}

//! Credential-shaped literals. Only published key formats are matched, so the rules stay
//! quiet on ordinary strings; nothing here guesses at entropy.

/// Prefixes used by providers that publish their key format.
const PREFIXES: &[&str] = &[
    "rbx-",
    "sk-",
    "sk_live_",
    "ghp_",
    "gho_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "AKIA",
    "AIza",
];

/// Query parameters that carry a credential.
const PARAMETERS: &[&str] = &["api_key=", "apikey=", "access_token=", "secret="];

/// Literals shorter than this are too short to be a key.
const MIN_LENGTH: usize = 12;

/// Whether a string literal looks like a credential.
#[must_use]
pub fn looks_like_secret(text: &str) -> bool {
    if text.len() < MIN_LENGTH {
        return false;
    }

    PREFIXES.iter().any(|prefix| text.starts_with(prefix))
        || PARAMETERS.iter().any(|parameter| text.contains(parameter))
}

#[cfg(test)]
mod tests {
    use super::looks_like_secret;

    #[test]
    fn matches_a_provider_key() {
        assert!(looks_like_secret("sk_live_51H8xQ2eZvKYlo2C"));
    }

    #[test]
    fn matches_a_key_in_a_query() {
        assert!(looks_like_secret(
            "https://api.example.com/v1?api_key=abcdef123456"
        ));
    }

    #[test]
    fn ignores_an_ordinary_url() {
        assert!(!looks_like_secret("https://api.example.com/v1"));
    }

    #[test]
    fn ignores_a_short_string() {
        assert!(!looks_like_secret("sk-short"));
    }
}

//! Recipient addresses: syntax check, normalisation, and the keyed hash that is stored
//! instead of the address. The same normalisation runs on webhook recipients and on
//! `/v1/check` input, so both produce the same hash for the same mailbox.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;

type HmacSha256 = Hmac<Sha256>;

const MAX_ADDRESS_LEN: usize = 254;
const MAX_LOCAL_LEN: usize = 64;
const MAX_DOMAIN_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// A syntactically valid address: local part lowercased, domain lowercased ASCII
/// (IDNA-encoded) without a trailing dot. `Debug` never prints the local part.
#[derive(Clone, PartialEq, Eq)]
pub struct NormalizedAddress {
    local: String,
    domain: String,
}

impl NormalizedAddress {
    pub fn domain(&self) -> &str {
        &self.domain
    }

    fn canonical(&self) -> String {
        format!("{}@{}", self.local, self.domain)
    }
}

impl fmt::Debug for NormalizedAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "NormalizedAddress(<redacted>@{})", self.domain)
    }
}

/// HMAC-SHA256 of the normalised address under `INTEL_HASH_KEY`, hex encoded.
#[derive(Clone)]
pub struct AddressHasher {
    key: Vec<u8>,
}

impl AddressHasher {
    pub fn new(key: &[u8]) -> Self {
        Self { key: key.to_vec() }
    }

    pub fn hash(&self, address: &NormalizedAddress) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.key).expect("HMAC accepts keys of any length");
        mac.update(address.canonical().as_bytes());
        to_hex(&mac.finalize().into_bytes())
    }
}

impl fmt::Debug for AddressHasher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AddressHasher(<redacted>)")
    }
}

/// Parses an address typed by a person or sent by an API client. Display names
/// (`Name <a@b>`) are not accepted here.
pub fn parse_address(input: &str) -> Option<NormalizedAddress> {
    let input = input.trim();
    if input.is_empty() || input.len() > MAX_ADDRESS_LEN {
        return None;
    }

    let (local, domain) = input.rsplit_once('@')?;
    if !is_valid_local_part(local) {
        return None;
    }

    let domain = normalize_domain(domain)?;
    if local.len() + 1 + domain.len() > MAX_ADDRESS_LEN {
        return None;
    }

    Some(NormalizedAddress {
        local: local.to_ascii_lowercase(),
        domain,
    })
}

/// Parses a recipient as Resend reports it in `data.to`, which may carry a display name.
pub fn parse_recipient(input: &str) -> Option<NormalizedAddress> {
    parse_address(strip_display_name(input))
}

/// Lowercase ASCII form of a domain, or `None` when it is not a plausible mail domain.
pub fn normalize_domain(input: &str) -> Option<String> {
    let trimmed = input.trim().trim_start_matches('@').trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }

    let ascii = if trimmed.is_ascii() {
        trimmed.to_ascii_lowercase()
    } else {
        match url::Host::parse(trimmed).ok()? {
            url::Host::Domain(domain) => domain,
            _ => return None,
        }
    };

    if ascii.len() > MAX_DOMAIN_LEN {
        return None;
    }

    let labels = ascii.split('.').collect::<Vec<_>>();
    if labels.len() < 2 || !labels.iter().all(|label| is_valid_label(label)) {
        return None;
    }

    let tld = labels[labels.len() - 1];
    let tld_ok = tld.len() >= 2
        && (tld.chars().all(|character| character.is_ascii_alphabetic())
            || tld.starts_with("xn--"));
    if !tld_ok {
        return None;
    }

    Some(ascii)
}

/// The domain of something that failed validation, only when that domain normalises; otherwise
/// empty. Text taken from an address that does not parse is never logged, listed or returned.
pub fn valid_domain_part(input: &str) -> String {
    input
        .rsplit_once('@')
        .and_then(|(_, domain)| normalize_domain(domain))
        .unwrap_or_default()
}

fn strip_display_name(input: &str) -> &str {
    let trimmed = input.trim();
    match (trimmed.rfind('<'), trimmed.rfind('>')) {
        (Some(start), Some(end)) if start < end => trimmed[start + 1..end].trim(),
        _ => trimmed,
    }
}

fn is_valid_local_part(local: &str) -> bool {
    if local.is_empty() || local.len() > MAX_LOCAL_LEN {
        return false;
    }

    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }

    local.chars().all(|character| {
        character.is_ascii_alphanumeric()
            || matches!(
                character,
                '.' | '!'
                    | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '-'
                    | '/'
                    | '='
                    | '?'
                    | '^'
                    | '_'
                    | '`'
                    | '{'
                    | '|'
                    | '}'
                    | '~'
            )
    })
}

fn is_valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_LEN
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
}

pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{
        AddressHasher, normalize_domain, parse_address, parse_recipient, valid_domain_part,
    };
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    #[test]
    fn accepts_ordinary_addresses() {
        for address in [
            "someone@example.com",
            "first.last+tag@sub.example.se",
            "o'brien@example.co.uk",
            "x@xn--rksmrgs-5wao1o.se",
        ] {
            assert!(parse_address(address).is_some(), "{address}");
        }
    }

    #[test]
    fn rejects_invalid_addresses() {
        for address in [
            "",
            "plainaddress",
            "@example.com",
            "someone@",
            "someone@localhost",
            "some one@example.com",
            ".someone@example.com",
            "someone.@example.com",
            "some..one@example.com",
            "someone@exa_mple.com",
            "someone@-example.com",
            "someone@example.123",
            "someone@[192.0.2.1]",
            "Name <someone@example.com>",
            "\"quoted\"@example.com",
            "räksmörgås@example.com",
        ] {
            assert!(parse_address(address).is_none(), "{address}");
        }

        let long_local = format!("{}@example.com", "a".repeat(65));
        assert!(parse_address(&long_local).is_none());
    }

    #[test]
    fn normalises_case_whitespace_and_idna() {
        let address = parse_address("  Some.One@Example.COM. ").unwrap();
        assert_eq!(address.domain(), "example.com");
        assert_eq!(address, parse_address("some.one@example.com").unwrap());

        let idn = parse_address("x@Räksmörgås.se").unwrap();
        assert_eq!(idn.domain(), "xn--rksmrgs-5wao1o.se");
    }

    #[test]
    fn webhook_recipients_hash_like_check_input() {
        let hasher = AddressHasher::new(b"made-up-test-key-made-up-test-key");
        let from_webhook = parse_recipient("Some One <Some.One@Example.com>").unwrap();
        let from_check = parse_address("some.one@example.com").unwrap();

        assert_eq!(hasher.hash(&from_webhook), hasher.hash(&from_check));
    }

    #[test]
    fn hash_is_hmac_sha256_of_normalised_address() {
        let key = b"made-up-test-key-made-up-test-key";
        let hasher = AddressHasher::new(key);
        let address = parse_address("Someone@Example.com").unwrap();

        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(b"someone@example.com");
        let expected = super::to_hex(&mac.finalize().into_bytes());

        assert_eq!(hasher.hash(&address), expected);
        assert_eq!(expected.len(), 64);
        assert_ne!(
            AddressHasher::new(b"another-made-up-key-another-made-up").hash(&address),
            expected
        );
    }

    #[test]
    fn debug_output_never_contains_the_local_part() {
        let address = parse_address("secret.person@example.com").unwrap();
        let debug = format!("{address:?}");
        assert!(!debug.contains("secret.person"));
        assert!(debug.contains("example.com"));
    }

    #[test]
    fn domain_of_invalid_input_only_when_it_normalises() {
        assert_eq!(valid_domain_part("some one@Example.com"), "example.com");
        assert_eq!(valid_domain_part("nothing"), "");
        assert_eq!(valid_domain_part("a@secret part.example"), "");
        assert_eq!(valid_domain_part("a@b@c"), "");
        assert_eq!(
            normalize_domain("@Example.com."),
            Some("example.com".to_string())
        );
    }
}

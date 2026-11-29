//! Bundled domain lists: throwaway-mail domains (refused for strangers) and large mailbox
//! providers (never blocked by learning). Both are compiled into the binary.

use std::{collections::HashSet, sync::LazyLock};

const DISPOSABLE_UPSTREAM: &str = include_str!("data/disposable_domains.txt");
const DISPOSABLE_LOCAL: &str = include_str!("data/disposable_domains_local.txt");
const MAILBOX_PROVIDERS: &str = include_str!("data/mailbox_providers.txt");

pub struct DomainLists {
    disposable: HashSet<&'static str>,
    providers: HashSet<&'static str>,
}

static LISTS: LazyLock<DomainLists> = LazyLock::new(|| DomainLists {
    disposable: parse_list(DISPOSABLE_UPSTREAM)
        .chain(parse_list(DISPOSABLE_LOCAL))
        .collect(),
    providers: parse_list(MAILBOX_PROVIDERS).collect(),
});

pub fn lists() -> &'static DomainLists {
    &LISTS
}

impl DomainLists {
    /// True for a listed domain or any subdomain of one (`x.mailinator.com`).
    pub fn is_disposable(&self, domain: &str) -> bool {
        let mut candidate = domain;
        loop {
            if self.disposable.contains(candidate) {
                return true;
            }
            match candidate.split_once('.') {
                Some((_, parent)) if parent.contains('.') => candidate = parent,
                _ => return false,
            }
        }
    }

    /// Exact match only: subdomains of a provider are not the provider's mailboxes.
    pub fn is_provider(&self, domain: &str) -> bool {
        self.providers.contains(domain)
    }

    pub fn disposable_count(&self) -> usize {
        self.disposable.len()
    }

    pub fn provider_count(&self) -> usize {
        self.providers.len()
    }
}

fn parse_list(raw: &'static str) -> impl Iterator<Item = &'static str> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

#[cfg(test)]
mod tests {
    use super::{DISPOSABLE_LOCAL, DISPOSABLE_UPSTREAM, MAILBOX_PROVIDERS, lists, parse_list};

    #[test]
    fn lists_the_domains_that_bounced_in_production() {
        assert!(lists().is_disposable("ruutukf.com"));
        assert!(lists().is_disposable("gotypes.com"));
    }

    #[test]
    fn subdomains_of_listed_domains_are_listed() {
        assert!(lists().is_disposable("mailinator.com"));
        assert!(lists().is_disposable("inbox.mailinator.com"));
        assert!(!lists().is_disposable("example.com"));
        assert!(!lists().is_disposable("com"));
    }

    #[test]
    fn providers_are_never_disposable() {
        for provider in parse_list(MAILBOX_PROVIDERS) {
            assert!(!lists().is_disposable(provider), "{provider}");
        }
        assert!(lists().is_provider("gmail.com"));
        assert!(lists().is_provider("hotmail.se"));
        assert!(lists().is_provider("telia.com"));
        assert!(!lists().is_provider("mail.gmail.com"));
        assert!(lists().provider_count() >= 40);
    }

    #[test]
    fn list_entries_are_normalised() {
        for domain in parse_list(DISPOSABLE_UPSTREAM)
            .chain(parse_list(DISPOSABLE_LOCAL))
            .chain(parse_list(MAILBOX_PROVIDERS))
        {
            assert_eq!(domain, domain.to_ascii_lowercase(), "{domain}");
            assert!(!domain.ends_with('.'), "{domain}");
            assert!(domain.contains('.'), "{domain}");
        }
        assert!(lists().disposable_count() > 10_000);
    }
}

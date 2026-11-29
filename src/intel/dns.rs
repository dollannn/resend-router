//! Mail records of a recipient domain, behind a trait so tests use a stub.

use hickory_resolver::{
    TokioResolver,
    config::{CLOUDFLARE, ResolveHosts, ResolverConfig},
    net::{NetError, runtime::TokioRuntimeProvider},
    proto::rr::RData,
};
use std::{future::Future, pin::Pin, time::Duration};

/// Limit for all lookups of one domain together.
pub const DNS_TIME_LIMIT: Duration = Duration::from_secs(2);
/// At most this many MX hosts are resolved per domain: the first ones by preference.
pub const MAX_MX_HOSTS_RESOLVED: usize = 5;
/// At most this many MX hosts are kept in the cache row.
pub const MAX_MX_HOSTS_STORED: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailRecords {
    /// False when the domain itself does not exist (NXDOMAIN).
    pub domain_exists: bool,
    /// MX exchanges, lowercase without the trailing dot, by preference. A null MX is `"."`.
    pub mx_hosts: Vec<String>,
    pub null_mx: bool,
    /// At least one MX host has an address record.
    pub mx_resolves: bool,
    /// The domain itself has an A or AAAA record.
    pub has_address: bool,
    /// The domain's `v=spf1` TXT record, if any.
    pub spf: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsLookupError {
    /// A resolver error that is not a definite "no such records" answer.
    Failed(String),
}

impl std::fmt::Display for DnsLookupError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsLookupError::Failed(message) => write!(formatter, "dns lookup failed: {message}"),
        }
    }
}

pub type LookupFuture<'a> =
    Pin<Box<dyn Future<Output = Result<MailRecords, DnsLookupError>> + Send + 'a>>;

pub trait MailDns: Send + Sync {
    fn lookup<'a>(&'a self, domain: &'a str) -> LookupFuture<'a>;
}

/// What the records mean for a sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailAssessment {
    /// Null MX, or no MX and no address record, or no MX host resolves.
    pub cannot_receive: bool,
    /// The only MX is `mail.<domain>`, the domain has no address record, and SPF is a
    /// single `ip4` mechanism.
    pub throwaway_pattern: bool,
}

pub fn assess(domain: &str, records: &MailRecords) -> MailAssessment {
    let cannot_receive = records.null_mx
        || (records.mx_hosts.is_empty() && !records.has_address)
        || (!records.mx_hosts.is_empty() && !records.mx_resolves);

    let only_mail_subdomain = records.mx_hosts.len() == 1
        && records.mx_hosts[0].eq_ignore_ascii_case(&format!("mail.{domain}"));
    let throwaway_pattern = !records.null_mx
        && only_mail_subdomain
        && !records.has_address
        && records.spf.as_deref().is_some_and(is_single_ip4_spf);

    MailAssessment {
        cannot_receive,
        throwaway_pattern,
    }
}

/// `v=spf1 ip4:<address>[/prefix] [<qualifier>all]` and nothing else.
pub fn is_single_ip4_spf(spf: &str) -> bool {
    let mut terms = spf.split_whitespace();
    if !terms
        .next()
        .is_some_and(|version| version.eq_ignore_ascii_case("v=spf1"))
    {
        return false;
    }

    let mut ip4_terms = 0;
    for term in terms {
        let lower = term.to_ascii_lowercase();
        let mechanism = lower.trim_start_matches(['+', '-', '~', '?']);
        if let Some(value) = mechanism.strip_prefix("ip4:") {
            let address = value.split('/').next().unwrap_or_default();
            if address.parse::<std::net::Ipv4Addr>().is_err() {
                return false;
            }
            ip4_terms += 1;
        } else if mechanism != "all" {
            return false;
        }
    }

    ip4_terms == 1
}

/// Used when no resolver could be built: every lookup is unknown, never a refusal.
pub struct NoDns;

impl MailDns for NoDns {
    fn lookup<'a>(&'a self, _domain: &'a str) -> LookupFuture<'a> {
        Box::pin(async { Err(DnsLookupError::Failed("no DNS resolver".to_string())) })
    }
}

pub struct HickoryMailDns {
    resolver: TokioResolver,
}

impl HickoryMailDns {
    /// Uses the system resolver configuration, or Cloudflare's resolvers when it cannot be read.
    pub fn new() -> Result<Self, NetError> {
        let mut builder = match TokioResolver::builder_tokio() {
            Ok(builder) => builder,
            Err(error) => {
                tracing::warn!(%error, "could not read system DNS configuration; using public resolvers");
                TokioResolver::builder_with_config(
                    ResolverConfig::udp_and_tcp(&CLOUDFLARE),
                    TokioRuntimeProvider::default(),
                )
            }
        };
        let options = builder.options_mut();
        options.timeout = Duration::from_millis(900);
        options.attempts = 2;
        options.use_hosts_file = ResolveHosts::Never;

        Ok(Self {
            resolver: builder.build()?,
        })
    }

    async fn lookup_records(&self, domain: &str) -> Result<MailRecords, DnsLookupError> {
        let fqdn = format!("{domain}.");
        let (mx, address, txt) = tokio::join!(
            self.resolver.mx_lookup(fqdn.as_str()),
            self.resolver.lookup_ip(fqdn.as_str()),
            self.resolver.txt_lookup(fqdn.as_str()),
        );

        let mut domain_exists = true;
        let mut mx_records = match mx {
            Ok(lookup) => lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::MX(mx) => Some((mx.preference, name_to_host(&mx.exchange.to_ascii()))),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            Err(error) if error.is_nx_domain() => {
                domain_exists = false;
                Vec::new()
            }
            Err(error) if error.is_no_records_found() => Vec::new(),
            Err(error) => return Err(DnsLookupError::Failed(format!("MX: {error}"))),
        };
        mx_records.sort();
        let null_mx = !mx_records.is_empty() && mx_records.iter().all(|(_, host)| host == ".");
        let mx_hosts = mx_records
            .into_iter()
            .map(|(_, host)| host)
            .take(MAX_MX_HOSTS_STORED)
            .collect::<Vec<_>>();

        let has_address = match address {
            Ok(lookup) => lookup.iter().next().is_some(),
            Err(error) if error.is_no_records_found() => false,
            Err(error) => return Err(DnsLookupError::Failed(format!("A/AAAA: {error}"))),
        };

        let spf = match txt {
            Ok(lookup) => lookup
                .answers()
                .iter()
                .find_map(|record| match &record.data {
                    RData::TXT(txt) => {
                        let joined = txt
                            .txt_data
                            .iter()
                            .map(|chunk| String::from_utf8_lossy(chunk))
                            .collect::<String>();
                        let lower = joined.trim().to_ascii_lowercase();
                        (lower == "v=spf1" || lower.starts_with("v=spf1 ")).then_some(joined)
                    }
                    _ => None,
                }),
            Err(error) if error.is_no_records_found() => None,
            Err(error) => return Err(DnsLookupError::Failed(format!("TXT: {error}"))),
        };

        let mut mx_resolves = false;
        let mut host_error = None;
        if !null_mx {
            for host in hosts_to_resolve(&mx_hosts) {
                match self.resolver.lookup_ip(format!("{host}.")).await {
                    Ok(lookup) if lookup.iter().next().is_some() => {
                        mx_resolves = true;
                        break;
                    }
                    Ok(_) => {}
                    Err(error) if error.is_no_records_found() => {}
                    Err(error) => host_error = Some(error),
                }
            }
        }
        if !mx_resolves && let Some(error) = host_error {
            return Err(DnsLookupError::Failed(format!("MX host: {error}")));
        }

        Ok(MailRecords {
            domain_exists,
            mx_hosts,
            null_mx,
            mx_resolves,
            has_address,
            spf,
        })
    }
}

impl MailDns for HickoryMailDns {
    fn lookup<'a>(&'a self, domain: &'a str) -> LookupFuture<'a> {
        Box::pin(self.lookup_records(domain))
    }
}

/// The MX hosts to resolve, from hosts already sorted by preference: the first
/// `MAX_MX_HOSTS_RESOLVED` that are not the null MX.
pub fn hosts_to_resolve(mx_hosts: &[String]) -> impl Iterator<Item = &str> {
    mx_hosts
        .iter()
        .map(String::as_str)
        .filter(|host| *host != ".")
        .take(MAX_MX_HOSTS_RESOLVED)
}

fn name_to_host(name: &str) -> String {
    if name == "." {
        return ".".to_string();
    }
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{MAX_MX_HOSTS_RESOLVED, MailRecords, assess, hosts_to_resolve, is_single_ip4_spf};

    fn records(mx: &[&str], has_address: bool, spf: Option<&str>) -> MailRecords {
        MailRecords {
            domain_exists: true,
            mx_hosts: mx.iter().map(ToString::to_string).collect(),
            null_mx: !mx.is_empty() && mx.iter().all(|host| *host == "."),
            mx_resolves: !mx.is_empty(),
            has_address,
            spf: spf.map(ToString::to_string),
        }
    }

    #[test]
    fn recognises_the_throwaway_shape() {
        // Both shapes as seen on 2026-11-29 for ruutukf.com and gotypes.com.
        let ruutukf = records(
            &["mail.ruutukf.com"],
            false,
            Some("v=spf1 ip4:95.216.191.158 ~all"),
        );
        let gotypes = records(
            &["mail.gotypes.com"],
            false,
            Some("v=spf1 ip4:1.1.1.1 -all"),
        );

        assert!(assess("ruutukf.com", &ruutukf).throwaway_pattern);
        assert!(assess("gotypes.com", &gotypes).throwaway_pattern);
        assert!(!assess("ruutukf.com", &ruutukf).cannot_receive);
    }

    #[test]
    fn ordinary_domains_are_not_the_throwaway_shape() {
        let cases = [
            records(
                &["mail.example.com"],
                true,
                Some("v=spf1 ip4:192.0.2.1 -all"),
            ),
            records(
                &["mail.example.com", "mx2.example.com"],
                false,
                Some("v=spf1 ip4:192.0.2.1 -all"),
            ),
            records(
                &["mx.example.com"],
                false,
                Some("v=spf1 ip4:192.0.2.1 -all"),
            ),
            records(
                &["mail.example.com"],
                false,
                Some("v=spf1 ip4:192.0.2.1 include:_spf.example.net -all"),
            ),
            records(&["mail.example.com"], false, None),
        ];

        for case in cases {
            assert!(!assess("example.com", &case).throwaway_pattern, "{case:?}");
        }
    }

    #[test]
    fn detects_domains_that_cannot_receive_mail() {
        assert!(assess("example.com", &records(&["."], true, None)).cannot_receive);
        assert!(assess("example.com", &records(&[], false, None)).cannot_receive);
        assert!(!assess("example.com", &records(&[], true, None)).cannot_receive);

        let mut unresolvable = records(&["mx.example.com"], false, None);
        unresolvable.mx_resolves = false;
        assert!(assess("example.com", &unresolvable).cannot_receive);
    }

    #[test]
    fn resolves_at_most_five_mx_hosts_by_preference() {
        // As the lookup builds it: (preference, host) sorted, then hosts only.
        let mut records = vec![
            (50, "mx50.example.com".to_string()),
            (10, "mx10.example.com".to_string()),
            (70, "mx70.example.com".to_string()),
            (20, "mx20.example.com".to_string()),
            (60, "mx60.example.com".to_string()),
            (30, "mx30.example.com".to_string()),
            (40, "mx40.example.com".to_string()),
        ];
        records.sort();
        let hosts = records
            .into_iter()
            .map(|(_, host)| host)
            .collect::<Vec<_>>();

        let resolved = hosts_to_resolve(&hosts).collect::<Vec<_>>();
        assert_eq!(resolved.len(), MAX_MX_HOSTS_RESOLVED);
        assert_eq!(
            resolved,
            [
                "mx10.example.com",
                "mx20.example.com",
                "mx30.example.com",
                "mx40.example.com",
                "mx50.example.com"
            ]
        );
        assert_eq!(hosts_to_resolve(&[".".to_string()]).count(), 0);
    }

    #[test]
    fn parses_spf_shapes() {
        assert!(is_single_ip4_spf("v=spf1 ip4:1.1.1.1 -all"));
        assert!(is_single_ip4_spf("V=SPF1 +ip4:1.1.1.0/24 ~all"));
        assert!(is_single_ip4_spf("v=spf1 ip4:1.1.1.1"));
        assert!(!is_single_ip4_spf("v=spf1 ip4:1.1.1.1 ip4:2.2.2.2 -all"));
        assert!(!is_single_ip4_spf("v=spf1 mx -all"));
        assert!(!is_single_ip4_spf("v=spf1 ip6:2001:db8::1 -all"));
        assert!(!is_single_ip4_spf("v=spf1 redirect=_spf.google.com"));
        assert!(!is_single_ip4_spf("spf2.0/pra ip4:1.1.1.1"));
    }
}

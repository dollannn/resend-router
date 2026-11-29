//! Mail records of a recipient domain, behind a trait so tests use a stub.
//!
//! Every fact is three-valued: known true, known false, or unknown (`None`). A fact is false
//! only on an authoritative negative answer (NXDOMAIN, or NOERROR without records of that type).
//! Any other error or a timeout makes it unknown, and an unknown fact never contributes to a
//! refusal or to the throwaway shape. [`records_from_answers`] is the whole mapping from resolver
//! outcomes to facts; the resolver adapter only runs the queries.

use hickory_resolver::{
    TokioResolver,
    config::{CLOUDFLARE, ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig},
    net::{NetError, runtime::TokioRuntimeProvider},
    proto::rr::RData,
};
use std::{
    future::Future,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    time::Duration,
};
use tokio::time::Instant;

/// How long a check waits for a lookup. A lookup still running then goes on in the background
/// (see `intel::lookup`) and its result is cached for the next check.
pub const DNS_TIME_LIMIT: Duration = Duration::from_millis(900);
/// Limit for a whole lookup of one domain, MX hosts included. A lookup runs in a task of its
/// own, so it may outlive the check that started it.
pub const LOOKUP_TIME_LIMIT: Duration = Duration::from_secs(3);
/// Limit for each query of the first round (MX, A, AAAA and TXT, at the same time): long
/// enough that a slow name server still answers in the background after the check gave up
/// (the check itself waits only `DNS_TIME_LIMIT`).
pub const QUERY_TIME_LIMIT: Duration = Duration::from_millis(1_500);
/// Limit for the address queries of one MX host (within what is left of `LOOKUP_TIME_LIMIT`).
pub const HOST_QUERY_TIME_LIMIT: Duration = Duration::from_millis(1_500);
/// The resolver's own timeout per attempt, and how many times it retries. Short attempts with
/// many retries: a lost packet costs 250 ms, so a resolver that answers normally is judged
/// within the check, and the retries carry a slow one to `QUERY_TIME_LIMIT`.
pub const RESOLVER_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(250);
pub const RESOLVER_RETRIES: usize = 5;
/// Kept free at the end of `LOOKUP_TIME_LIMIT`; MX hosts not tried by then stay unknown.
const LOOKUP_MARGIN: Duration = Duration::from_millis(150);
/// At most this many MX hosts are resolved per domain: the first ones by preference.
pub const MAX_MX_HOSTS_RESOLVED: usize = 5;
/// At most this many MX names are kept per domain.
pub const MAX_MX_HOSTS_STORED: usize = 5;
/// At most this many characters of SPF text are kept per domain.
pub const MAX_SPF_STORED: usize = 512;
/// A clean positive lookup (the domain receives mail, every fact known) is reused for a day...
pub const DNS_CACHE_TTL: time::Duration = time::Duration::days(1);
/// ...one that leads to a refusal (`domain_no_mail`) or holds an unknown fact, for 15 minutes.
pub const DNS_SHORT_CACHE_TTL: time::Duration = time::Duration::minutes(15);

/// How long a lookup result may be reused.
pub fn cache_ttl(domain: &str, records: &MailRecords) -> time::Duration {
    if assess(domain, records).receives == Some(true) && !records.has_unknown() {
        DNS_CACHE_TTL
    } else {
        DNS_SHORT_CACHE_TTL
    }
}

/// The facts about a domain's mail records. `None` is "unknown".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailRecords {
    /// `Some(false)`: the domain does not exist (NXDOMAIN).
    pub domain_exists: Option<bool>,
    /// MX exchanges by preference, lowercase without the trailing dot, at most
    /// `MAX_MX_HOSTS_STORED`; a null MX is `"."`. `Some(vec![])`: the domain has no MX.
    pub mx_hosts: Option<Vec<String>>,
    /// How many MX records the domain has (it may be more than the names kept).
    pub mx_count: usize,
    pub null_mx: bool,
    /// At least one MX host has an address record. Meaningful only with real MX hosts.
    pub mx_resolves: Option<bool>,
    /// The domain itself has an A or AAAA record.
    pub has_address: Option<bool>,
    /// `Some(None)`: no SPF record. The text is whitespace-normalised and cut to
    /// `MAX_SPF_STORED` characters.
    pub spf: Option<Option<String>>,
}

impl MailRecords {
    /// Nothing at all is known (every query failed).
    pub fn unknown() -> Self {
        Self {
            domain_exists: None,
            mx_hosts: None,
            mx_count: 0,
            null_mx: false,
            mx_resolves: None,
            has_address: None,
            spf: None,
        }
    }

    fn has_real_mx_hosts(&self) -> bool {
        self.mx_hosts
            .as_ref()
            .is_some_and(|hosts| !hosts.is_empty() && !self.null_mx)
    }

    /// True when nothing at all is known: the lookup failed entirely. Such a result is not
    /// cached.
    pub fn is_entirely_unknown(&self) -> bool {
        self.domain_exists.is_none()
            && self.mx_hosts.is_none()
            && self.has_address.is_none()
            && self.spf.is_none()
    }

    /// True when any fact that matters is unknown.
    pub fn has_unknown(&self) -> bool {
        self.domain_exists.is_none()
            || self.mx_hosts.is_none()
            || (self.has_real_mx_hosts() && self.mx_resolves.is_none())
            || self.has_address.is_none()
            || self.spf.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsLookupError {
    /// Nothing could be looked up at all.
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

/// What the records mean for a sender. `None` is "unknown".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailAssessment {
    /// `Some(false)`: the domain cannot receive mail (a null MX; or no MX and no address
    /// record; or MX hosts none of which resolves).
    pub receives: Option<bool>,
    /// `Some(true)`: the only MX is `mail.<domain>`, the domain has no address record, and SPF
    /// is a single `ip4` mechanism.
    pub throwaway: Option<bool>,
}

pub fn assess(domain: &str, records: &MailRecords) -> MailAssessment {
    let receives = match &records.mx_hosts {
        None => None,
        Some(_) if records.null_mx => Some(false),
        Some(hosts) if hosts.is_empty() => records.has_address,
        Some(_) => records.mx_resolves,
    };

    let mx_shape = records.mx_hosts.as_ref().map(|hosts| {
        !records.null_mx
            && records.mx_count == 1
            && hosts.len() == 1
            && hosts[0].eq_ignore_ascii_case(&format!("mail.{domain}"))
    });
    let no_address = records.has_address.map(|has| !has);
    let spf_shape = records
        .spf
        .as_ref()
        .map(|spf| spf.as_deref().is_some_and(is_single_ip4_spf));

    MailAssessment {
        receives,
        throwaway: all_of(&[mx_shape, no_address, spf_shape]),
    }
}

/// Three-valued AND: false if any is known false, true if all are known true, else unknown.
fn all_of(facts: &[Option<bool>]) -> Option<bool> {
    if facts.contains(&Some(false)) {
        Some(false)
    } else if facts.iter().all(|fact| *fact == Some(true)) {
        Some(true)
    } else {
        None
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
            if address.parse::<Ipv4Addr>().is_err() {
                return false;
            }
            ip4_terms += 1;
        } else if mechanism != "all" {
            return false;
        }
    }

    ip4_terms == 1
}

/// The outcome of one DNS query, as far as facts are concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer<T> {
    Records(Vec<T>),
    /// NOERROR without records of the type (an authoritative "no").
    NoRecords,
    /// NXDOMAIN (an authoritative "no such domain").
    NoDomain,
    /// Any other error, or a timeout.
    Failed,
}

impl<T> Answer<T> {
    /// Some(true) with records, Some(false) on an authoritative negative, None otherwise.
    fn has_records(&self) -> Option<bool> {
        match self {
            Answer::Records(records) => Some(!records.is_empty()),
            Answer::NoRecords | Answer::NoDomain => Some(false),
            Answer::Failed => None,
        }
    }
}

/// A or AAAA: "no address" only when both are authoritative negatives.
pub fn address_fact(a: &Answer<Ipv4Addr>, aaaa: &Answer<Ipv6Addr>) -> Option<bool> {
    match (a.has_records(), aaaa.has_records()) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

/// Whether the MX hosts resolve, from the facts for the hosts tried (the first by preference)
/// and the number of real hosts the domain has. More hosts than were tried, none of which
/// resolved, is unknown, not "does not resolve".
pub fn mx_resolution(tried: &[Option<bool>], real_hosts: usize) -> Option<bool> {
    if tried.contains(&Some(true)) {
        Some(true)
    } else if real_hosts > tried.len() {
        None
    } else if tried.iter().all(|fact| *fact == Some(false)) {
        Some(false)
    } else {
        None
    }
}

/// Raw answers for one domain. `mx_host_addresses` holds one fact per MX host tried, in
/// preference order (see [`hosts_to_resolve`]).
#[derive(Debug, Clone)]
pub struct Answers {
    pub mx: Answer<(u16, String)>,
    pub a: Answer<Ipv4Addr>,
    pub aaaa: Answer<Ipv6Addr>,
    pub txt: Answer<String>,
    pub mx_host_addresses: Vec<Option<bool>>,
}

/// MX exchanges sorted by preference (then name), as the lookup and [`records_from_answers`]
/// order them.
pub fn sorted_mx_hosts(mx: &Answer<(u16, String)>) -> Option<Vec<String>> {
    match mx {
        Answer::Records(records) => {
            let mut records = records.clone();
            records.sort();
            Some(records.into_iter().map(|(_, host)| host).collect())
        }
        Answer::NoRecords | Answer::NoDomain => Some(Vec::new()),
        Answer::Failed => None,
    }
}

/// The MX hosts to resolve: the first `MAX_MX_HOSTS_RESOLVED` that are not the null MX.
pub fn hosts_to_resolve(mx_hosts: &[String]) -> impl Iterator<Item = &str> {
    mx_hosts
        .iter()
        .map(String::as_str)
        .filter(|host| *host != ".")
        .take(MAX_MX_HOSTS_RESOLVED)
}

/// The whole mapping from resolver outcomes to facts.
pub fn records_from_answers(answers: &Answers) -> MailRecords {
    let all_hosts = sorted_mx_hosts(&answers.mx);
    let null_mx = all_hosts
        .as_ref()
        .is_some_and(|hosts| !hosts.is_empty() && hosts.iter().all(|host| host == "."));
    let real_hosts = all_hosts
        .as_ref()
        .map_or(0, |hosts| hosts.iter().filter(|host| *host != ".").count());

    let domain_exists = match (&answers.mx, &answers.a, &answers.aaaa) {
        (Answer::NoDomain, _, _) | (_, Answer::NoDomain, _) | (_, _, Answer::NoDomain) => {
            Some(false)
        }
        (Answer::Failed, Answer::Failed, Answer::Failed) => None,
        _ => Some(true),
    };

    let mx_resolves = match &all_hosts {
        None => None,
        Some(_) if null_mx || real_hosts == 0 => Some(false),
        Some(_) => mx_resolution(&answers.mx_host_addresses, real_hosts),
    };

    let spf = match &answers.txt {
        Answer::Records(texts) => Some(
            texts
                .iter()
                .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
                .find(|text| {
                    let lower = text.to_ascii_lowercase();
                    lower == "v=spf1" || lower.starts_with("v=spf1 ")
                })
                .map(|text| text.chars().take(MAX_SPF_STORED).collect()),
        ),
        Answer::NoRecords | Answer::NoDomain => Some(None),
        Answer::Failed => None,
    };

    MailRecords {
        domain_exists,
        mx_count: all_hosts.as_ref().map_or(0, Vec::len),
        mx_hosts: all_hosts.map(|hosts| hosts.into_iter().take(MAX_MX_HOSTS_STORED).collect()),
        null_mx,
        mx_resolves,
        has_address: address_fact(&answers.a, &answers.aaaa),
        spf,
    }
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

fn a_record(data: &RData) -> Option<Ipv4Addr> {
    match data {
        RData::A(a) => Some(a.0),
        _ => None,
    }
}

fn aaaa_record(data: &RData) -> Option<Ipv6Addr> {
    match data {
        RData::AAAA(aaaa) => Some(aaaa.0),
        _ => None,
    }
}

fn mx_record(data: &RData) -> Option<(u16, String)> {
    match data {
        RData::MX(mx) => Some((mx.preference, name_to_host(&mx.exchange.to_ascii()))),
        _ => None,
    }
}

fn txt_record(data: &RData) -> Option<String> {
    match data {
        RData::TXT(txt) => Some(
            txt.txt_data
                .iter()
                .map(|chunk| String::from_utf8_lossy(chunk))
                .collect::<String>(),
        ),
        _ => None,
    }
}

impl HickoryMailDns {
    /// Uses the system resolver configuration, or Cloudflare's resolvers when it cannot be read.
    pub fn new() -> Result<Self, NetError> {
        let builder = match TokioResolver::builder_tokio() {
            Ok(builder) => builder,
            Err(error) => {
                tracing::warn!(%error, "could not read system DNS configuration; using public resolvers");
                TokioResolver::builder_with_config(
                    ResolverConfig::udp_and_tcp(&CLOUDFLARE),
                    TokioRuntimeProvider::default(),
                )
            }
        };
        Self::with_builder(builder)
    }

    /// Uses one name server over UDP (tests use a local one).
    pub fn with_name_server(address: SocketAddr) -> Result<Self, NetError> {
        let mut connection = ConnectionConfig::udp();
        connection.port = address.port();
        let config = ResolverConfig::from_parts(
            None,
            vec![],
            vec![NameServerConfig::new(address.ip(), true, vec![connection])],
        );
        Self::with_builder(TokioResolver::builder_with_config(
            config,
            TokioRuntimeProvider::default(),
        ))
    }

    fn with_builder(
        mut builder: hickory_resolver::ResolverBuilder<TokioRuntimeProvider>,
    ) -> Result<Self, NetError> {
        let options = builder.options_mut();
        options.timeout = RESOLVER_ATTEMPT_TIMEOUT;
        options.attempts = RESOLVER_RETRIES;
        options.use_hosts_file = ResolveHosts::Never;

        Ok(Self {
            resolver: builder.build()?,
        })
    }

    async fn lookup_records(&self, domain: &str) -> Result<MailRecords, DnsLookupError> {
        let started = Instant::now();
        let fqdn = format!("{domain}.");
        let (mx, a, aaaa, txt) = tokio::join!(
            query(
                self.resolver.mx_lookup(fqdn.as_str()),
                QUERY_TIME_LIMIT,
                mx_record
            ),
            query(
                self.resolver.ipv4_lookup(fqdn.as_str()),
                QUERY_TIME_LIMIT,
                a_record
            ),
            query(
                self.resolver.ipv6_lookup(fqdn.as_str()),
                QUERY_TIME_LIMIT,
                aaaa_record
            ),
            query(
                self.resolver.txt_lookup(fqdn.as_str()),
                QUERY_TIME_LIMIT,
                txt_record
            ),
        );

        // A lookup that failed entirely is an error, so that it leaves no cache row.
        if mx == Answer::Failed
            && a == Answer::Failed
            && aaaa == Answer::Failed
            && txt == Answer::Failed
        {
            return Err(DnsLookupError::Failed("every query failed".to_string()));
        }

        let mut mx_host_addresses = Vec::new();
        if let Some(hosts) = sorted_mx_hosts(&mx) {
            for host in hosts_to_resolve(&hosts) {
                // Hosts not tried within LOOKUP_TIME_LIMIT leave the fact unknown.
                let remaining = LOOKUP_TIME_LIMIT
                    .saturating_sub(started.elapsed())
                    .saturating_sub(LOOKUP_MARGIN);
                if remaining.is_zero() {
                    break;
                }
                let limit = remaining.min(HOST_QUERY_TIME_LIMIT);
                let host_fqdn = format!("{host}.");
                let (host_a, host_aaaa) = tokio::join!(
                    query(
                        self.resolver.ipv4_lookup(host_fqdn.as_str()),
                        limit,
                        a_record
                    ),
                    query(
                        self.resolver.ipv6_lookup(host_fqdn.as_str()),
                        limit,
                        aaaa_record
                    ),
                );
                let fact = address_fact(&host_a, &host_aaaa);
                mx_host_addresses.push(fact);
                if fact == Some(true) {
                    break;
                }
            }
        }

        Ok(records_from_answers(&Answers {
            mx,
            a,
            aaaa,
            txt,
            mx_host_addresses,
        }))
    }
}

/// Runs one query and maps its outcome; a timeout or any error other than an authoritative
/// negative is `Failed`.
async fn query<F, T>(lookup: F, limit: Duration, extract: fn(&RData) -> Option<T>) -> Answer<T>
where
    F: Future<Output = Result<hickory_resolver::lookup::Lookup, NetError>>,
{
    match tokio::time::timeout(limit, lookup).await {
        Err(_) => Answer::Failed,
        Ok(Ok(lookup)) => Answer::Records(
            lookup
                .answers()
                .iter()
                .filter_map(|record| extract(&record.data))
                .collect(),
        ),
        Ok(Err(error)) if error.is_nx_domain() => Answer::NoDomain,
        Ok(Err(error)) if error.is_no_records_found() => Answer::NoRecords,
        Ok(Err(_)) => Answer::Failed,
    }
}

impl MailDns for HickoryMailDns {
    fn lookup<'a>(&'a self, domain: &'a str) -> LookupFuture<'a> {
        Box::pin(self.lookup_records(domain))
    }
}

fn name_to_host(name: &str) -> String {
    if name == "." {
        return ".".to_string();
    }
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{
        Answer, Answers, DNS_TIME_LIMIT, HOST_QUERY_TIME_LIMIT, LOOKUP_TIME_LIMIT,
        MAX_MX_HOSTS_RESOLVED, MAX_SPF_STORED, MailAssessment, MailRecords, QUERY_TIME_LIMIT,
        RESOLVER_ATTEMPT_TIMEOUT, RESOLVER_RETRIES, address_fact, assess, hosts_to_resolve,
        is_single_ip4_spf, mx_resolution, records_from_answers, sorted_mx_hosts,
    };
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        time::Duration,
    };

    #[test]
    fn a_normal_lookup_fits_in_what_the_check_waits() {
        // A resolver that answers normally, even with one lost packet in the first round, is
        // judged within the check: two attempts, then the first MX host's first attempt.
        assert!(
            RESOLVER_ATTEMPT_TIMEOUT * 3 + Duration::from_millis(50) <= DNS_TIME_LIMIT,
            "a lost packet ({RESOLVER_ATTEMPT_TIMEOUT:?}) and the first host must fit in {DNS_TIME_LIMIT:?}"
        );
        assert!(DNS_TIME_LIMIT <= Duration::from_millis(900));
    }

    #[test]
    fn a_slow_first_round_can_finish_in_the_background() {
        // Round 6, S1: the retries carry a query to about 1.5 s, past what the check waits...
        assert_eq!(
            RESOLVER_ATTEMPT_TIMEOUT * (1 + RESOLVER_RETRIES as u32),
            QUERY_TIME_LIMIT,
            "the attempts fill the query's limit"
        );
        assert!(QUERY_TIME_LIMIT >= Duration::from_millis(1_500));
        assert!(QUERY_TIME_LIMIT > DNS_TIME_LIMIT);
        // ...and a whole lookup leaves room for MX hosts after it.
        assert!(LOOKUP_TIME_LIMIT >= QUERY_TIME_LIMIT + Duration::from_secs(1));
        assert!(HOST_QUERY_TIME_LIMIT >= Duration::from_secs(1));
    }

    const V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

    fn answers(mx: &[(u16, &str)], has_address: bool, spf: Option<&str>) -> Answers {
        Answers {
            mx: if mx.is_empty() {
                Answer::NoRecords
            } else {
                Answer::Records(
                    mx.iter()
                        .map(|(preference, host)| (*preference, host.to_string()))
                        .collect(),
                )
            },
            a: if has_address {
                Answer::Records(vec![V4])
            } else {
                Answer::NoRecords
            },
            aaaa: Answer::NoRecords,
            txt: match spf {
                Some(spf) => Answer::Records(vec!["site-verification=made-up".into(), spf.into()]),
                None => Answer::NoRecords,
            },
            mx_host_addresses: if mx.iter().any(|(_, host)| *host != ".") {
                vec![Some(true)]
            } else {
                vec![]
            },
        }
    }

    fn assessed(domain: &str, answers: &Answers) -> MailAssessment {
        assess(domain, &records_from_answers(answers))
    }

    #[test]
    fn address_needs_two_authoritative_negatives() {
        use Answer::*;
        assert_eq!(address_fact(&Records(vec![V4]), &Failed), Some(true));
        assert_eq!(address_fact(&Failed, &Records(vec![V6])), Some(true));
        assert_eq!(address_fact(&NoRecords, &NoRecords), Some(false));
        assert_eq!(address_fact(&NoDomain, &NoDomain), Some(false));
        assert_eq!(address_fact(&Records(vec![]), &NoRecords), Some(false));
        // The reviewer's case: A failed (SERVFAIL), AAAA said "no data". Unknown, not "none".
        assert_eq!(address_fact(&Failed, &NoRecords), None);
        assert_eq!(address_fact(&NoRecords, &Failed), None);
        assert_eq!(address_fact(&Failed, &Failed), None);
    }

    #[test]
    fn an_unknown_address_never_refuses_or_makes_the_throwaway_shape() {
        // Only MX is mail.<domain>, SPF a single ip4, but A failed and AAAA had no data.
        let mut shaped = answers(
            &[(10, "mail.shaped.example")],
            false,
            Some("v=spf1 ip4:192.0.2.1 -all"),
        );
        shaped.a = Answer::Failed;
        let assessment = assessed("shaped.example", &shaped);
        assert_eq!(assessment.throwaway, None);
        assert_eq!(assessment.receives, Some(true));

        // No MX and the address unknown: whether mail can be received is unknown.
        let mut no_mx = answers(&[], false, None);
        no_mx.a = Answer::Failed;
        assert_eq!(assessed("no-mx.example", &no_mx).receives, None);

        // With both negatives it is a real "cannot receive".
        assert_eq!(
            assessed("no-mx.example", &answers(&[], false, None)).receives,
            Some(false)
        );
    }

    #[test]
    fn mx_host_resolution_is_three_valued() {
        assert_eq!(mx_resolution(&[Some(false), Some(true)], 2), Some(true));
        assert_eq!(mx_resolution(&[Some(false), Some(false)], 2), Some(false));
        assert_eq!(mx_resolution(&[Some(false), None], 2), None);
        // More than five hosts and the first five do not resolve: unknown.
        assert_eq!(mx_resolution(&[Some(false); 5], 7), None);
        assert_eq!(mx_resolution(&[Some(false); 5], 5), Some(false));
        // Ran out of time before trying every host.
        assert_eq!(mx_resolution(&[Some(false)], 3), None);
    }

    #[test]
    fn failed_queries_are_unknown_facts() {
        let failed = Answers {
            mx: Answer::Failed,
            a: Answer::Failed,
            aaaa: Answer::Failed,
            txt: Answer::Failed,
            mx_host_addresses: vec![],
        };
        let records = records_from_answers(&failed);
        assert_eq!(records, MailRecords::unknown());
        assert!(records.has_unknown());
        assert_eq!(
            assess("x.example", &records),
            MailAssessment {
                receives: None,
                throwaway: None
            }
        );

        let nxdomain = Answers {
            mx: Answer::NoDomain,
            a: Answer::NoDomain,
            aaaa: Answer::NoDomain,
            txt: Answer::NoDomain,
            mx_host_addresses: vec![],
        };
        let records = records_from_answers(&nxdomain);
        assert_eq!(records.domain_exists, Some(false));
        assert!(!records.has_unknown());
        assert_eq!(assess("x.example", &records).receives, Some(false));
    }

    #[test]
    fn recognises_the_throwaway_shape() {
        // Both shapes as seen on 2026-11-29 for ruutukf.com and gotypes.com.
        let ruutukf = answers(
            &[(10, "mail.ruutukf.com")],
            false,
            Some("v=spf1 ip4:95.216.191.158 ~all"),
        );
        let gotypes = answers(
            &[(10, "mail.gotypes.com")],
            false,
            Some("v=spf1 ip4:1.1.1.1 -all"),
        );

        assert_eq!(assessed("ruutukf.com", &ruutukf).throwaway, Some(true));
        assert_eq!(assessed("gotypes.com", &gotypes).throwaway, Some(true));
        assert_eq!(assessed("ruutukf.com", &ruutukf).receives, Some(true));
    }

    #[test]
    fn ordinary_domains_are_not_the_throwaway_shape() {
        let cases = [
            answers(
                &[(10, "mail.example.com")],
                true,
                Some("v=spf1 ip4:192.0.2.1 -all"),
            ),
            answers(
                &[(10, "mail.example.com"), (20, "mx2.example.com")],
                false,
                Some("v=spf1 ip4:192.0.2.1 -all"),
            ),
            answers(
                &[(10, "mx.example.com")],
                false,
                Some("v=spf1 ip4:192.0.2.1 -all"),
            ),
            answers(
                &[(10, "mail.example.com")],
                false,
                Some("v=spf1 ip4:192.0.2.1 include:_spf.example.net -all"),
            ),
            answers(&[(10, "mail.example.com")], false, None),
        ];

        for case in cases {
            assert_eq!(
                assessed("example.com", &case).throwaway,
                Some(false),
                "{case:?}"
            );
        }
    }

    #[test]
    fn detects_domains_that_cannot_receive_mail() {
        assert_eq!(
            assessed("example.com", &answers(&[(0, ".")], true, None)).receives,
            Some(false)
        );
        assert_eq!(
            assessed("example.com", &answers(&[], false, None)).receives,
            Some(false)
        );
        assert_eq!(
            assessed("example.com", &answers(&[], true, None)).receives,
            Some(true)
        );

        let mut unresolvable = answers(&[(10, "mx.example.com")], false, None);
        unresolvable.mx_host_addresses = vec![Some(false)];
        assert_eq!(assessed("example.com", &unresolvable).receives, Some(false));
        unresolvable.mx_host_addresses = vec![None];
        assert_eq!(assessed("example.com", &unresolvable).receives, None);
    }

    #[test]
    fn resolves_and_stores_at_most_five_mx_hosts_by_preference() {
        let mx = Answer::Records(
            [50, 10, 70, 20, 60, 30, 40]
                .iter()
                .map(|preference| (*preference, format!("mx{preference}.example.com")))
                .collect(),
        );
        let hosts = sorted_mx_hosts(&mx).unwrap();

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

        let records = records_from_answers(&Answers {
            mx,
            a: Answer::NoRecords,
            aaaa: Answer::NoRecords,
            txt: Answer::NoRecords,
            mx_host_addresses: vec![Some(false); 5],
        });
        assert_eq!(records.mx_hosts.as_ref().unwrap().len(), 5);
        assert_eq!(records.mx_count, 7);
        assert_eq!(records.mx_resolves, None, "two hosts were never tried");
    }

    #[test]
    fn spf_text_is_normalised_and_capped() {
        let long = format!("v=spf1   {} -all", "include:a.example ".repeat(60));
        let records = records_from_answers(&answers(&[(10, "mx.example.com")], true, Some(&long)));
        let spf = records.spf.unwrap().unwrap();
        assert_eq!(spf.chars().count(), MAX_SPF_STORED);
        assert!(spf.starts_with("v=spf1 include:a.example include"));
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

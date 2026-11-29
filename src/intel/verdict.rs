//! From evidence to reasons, and from reasons and purpose to a verdict.

use super::{
    dns::MailAssessment,
    learning::{DomainState, ManualAction},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    AddressInvalid,
    AddressHardBounced,
    AddressComplained,
    DomainDisposable,
    DomainBlocked,
    DomainSuspect,
    DomainNoMail,
    DomainThrowawayPattern,
    DomainUnknown,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::AddressInvalid => "address_invalid",
            Reason::AddressHardBounced => "address_hard_bounced",
            Reason::AddressComplained => "address_complained",
            Reason::DomainDisposable => "domain_disposable",
            Reason::DomainBlocked => "domain_blocked",
            Reason::DomainSuspect => "domain_suspect",
            Reason::DomainNoMail => "domain_no_mail",
            Reason::DomainThrowawayPattern => "domain_throwaway_pattern",
            Reason::DomainUnknown => "domain_unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Risky,
    Refuse,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Risky => "risky",
            Verdict::Refuse => "refuse",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// A stranger asks us to mail an address.
    Signup,
    /// A customer asks us to mail an address they typed.
    UserSent,
    /// Mail we owe an existing account.
    System,
}

impl Purpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Purpose::Signup => "signup",
            Purpose::UserSent => "user_sent",
            Purpose::System => "system",
        }
    }
}

/// Outcome of the domain's mail-record lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsOutcome {
    /// Not looked up (the domain is allowed by hand).
    Skipped,
    Known(MailAssessment),
    /// Lookup failed or timed out. Never a refusal.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evidence {
    pub address_bounced: bool,
    pub address_complained: bool,
    pub manual: Option<ManualAction>,
    pub listed: bool,
    pub learned_state: DomainState,
    pub dns: DnsOutcome,
}

/// Reasons for a valid address, sorted and without duplicates.
pub fn reasons(evidence: &Evidence) -> Vec<Reason> {
    let mut reasons = Vec::new();

    if evidence.address_bounced {
        reasons.push(Reason::AddressHardBounced);
    }
    if evidence.address_complained {
        reasons.push(Reason::AddressComplained);
    }

    match evidence.manual {
        Some(ManualAction::Allow) => {}
        Some(ManualAction::Block) => reasons.push(Reason::DomainBlocked),
        None => {
            if evidence.listed {
                reasons.push(Reason::DomainDisposable);
            }
            match evidence.learned_state {
                DomainState::Blocked => reasons.push(Reason::DomainBlocked),
                DomainState::Suspect => reasons.push(Reason::DomainSuspect),
                DomainState::Ok => {}
            }
        }
    }

    if evidence.manual != Some(ManualAction::Allow) {
        match evidence.dns {
            DnsOutcome::Skipped => {}
            DnsOutcome::Unknown => reasons.push(Reason::DomainUnknown),
            DnsOutcome::Known(assessment) => {
                // Only known facts refuse or mark the shape; an unknown one says so.
                if assessment.receives == Some(false) {
                    reasons.push(Reason::DomainNoMail);
                }
                if assessment.throwaway == Some(true) {
                    reasons.push(Reason::DomainThrowawayPattern);
                }
                if assessment.receives.is_none() || assessment.throwaway.is_none() {
                    reasons.push(Reason::DomainUnknown);
                }
            }
        }
    }

    reasons.sort();
    reasons.dedup();
    reasons
}

pub fn decide(purpose: Purpose, reasons: &[Reason]) -> Verdict {
    let refused_by = |reason: &Reason| match purpose {
        Purpose::Signup | Purpose::UserSent => matches!(
            reason,
            Reason::AddressInvalid
                | Reason::AddressHardBounced
                | Reason::AddressComplained
                | Reason::DomainDisposable
                | Reason::DomainBlocked
                | Reason::DomainNoMail
        ),
        Purpose::System => matches!(
            reason,
            Reason::AddressHardBounced | Reason::AddressComplained
        ),
    };
    let risky_by = |reason: &Reason| match purpose {
        Purpose::Signup | Purpose::UserSent => matches!(
            reason,
            Reason::DomainSuspect | Reason::DomainThrowawayPattern
        ),
        Purpose::System => false,
    };

    if reasons.iter().any(refused_by) {
        Verdict::Refuse
    } else if reasons.iter().any(risky_by) {
        Verdict::Risky
    } else {
        Verdict::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::{DnsOutcome, Evidence, Purpose, Reason, Verdict, decide, reasons};
    use crate::intel::{
        dns::MailAssessment,
        learning::{DomainState, ManualAction},
    };

    const CLEAN: Evidence = Evidence {
        address_bounced: false,
        address_complained: false,
        manual: None,
        listed: false,
        learned_state: DomainState::Ok,
        dns: DnsOutcome::Known(MailAssessment {
            receives: Some(true),
            throwaway: Some(false),
        }),
    };

    #[test]
    fn verdicts_by_reason_and_purpose() {
        use Reason::*;
        use Verdict::*;

        let table = [
            (AddressInvalid, Refuse, Allow),
            (AddressHardBounced, Refuse, Refuse),
            (AddressComplained, Refuse, Refuse),
            (DomainDisposable, Refuse, Allow),
            (DomainBlocked, Refuse, Allow),
            (DomainNoMail, Refuse, Allow),
            (DomainSuspect, Risky, Allow),
            (DomainThrowawayPattern, Risky, Allow),
            (DomainUnknown, Allow, Allow),
        ];

        for (reason, stranger, system) in table {
            assert_eq!(decide(Purpose::Signup, &[reason]), stranger, "{reason:?}");
            assert_eq!(decide(Purpose::UserSent, &[reason]), stranger, "{reason:?}");
            assert_eq!(decide(Purpose::System, &[reason]), system, "{reason:?}");
        }
        assert_eq!(decide(Purpose::Signup, &[]), Allow);
        assert_eq!(
            decide(Purpose::Signup, &[DomainSuspect, DomainNoMail]),
            Refuse
        );
    }

    #[test]
    fn clean_evidence_has_no_reasons() {
        assert!(reasons(&CLEAN).is_empty());
    }

    #[test]
    fn collects_reasons_from_evidence() {
        let evidence = Evidence {
            address_bounced: true,
            listed: true,
            learned_state: DomainState::Suspect,
            dns: DnsOutcome::Known(MailAssessment {
                receives: Some(true),
                throwaway: Some(true),
            }),
            ..CLEAN
        };

        assert_eq!(
            reasons(&evidence),
            vec![
                Reason::AddressHardBounced,
                Reason::DomainDisposable,
                Reason::DomainSuspect,
                Reason::DomainThrowawayPattern
            ]
        );
    }

    #[test]
    fn manual_allow_silences_domain_reasons_but_not_address_reasons() {
        let evidence = Evidence {
            address_complained: true,
            manual: Some(ManualAction::Allow),
            listed: true,
            learned_state: DomainState::Blocked,
            dns: DnsOutcome::Unknown,
            ..CLEAN
        };

        assert_eq!(reasons(&evidence), vec![Reason::AddressComplained]);
    }

    #[test]
    fn manual_block_is_domain_blocked() {
        let evidence = Evidence {
            manual: Some(ManualAction::Block),
            ..CLEAN
        };

        assert_eq!(reasons(&evidence), vec![Reason::DomainBlocked]);
    }

    #[test]
    fn dns_failure_is_unknown_and_never_a_refusal() {
        let evidence = Evidence {
            dns: DnsOutcome::Unknown,
            ..CLEAN
        };
        let found = reasons(&evidence);

        assert_eq!(found, vec![Reason::DomainUnknown]);
        assert_eq!(decide(Purpose::Signup, &found), Verdict::Allow);
    }
}

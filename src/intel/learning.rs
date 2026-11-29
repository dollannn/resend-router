//! Per-address and per-domain counters and the states learned from them. Pure functions:
//! the store loads a row, applies one signal here, and writes the row back in the same
//! transaction that recorded the fact.

use super::event::Signal;
use time::OffsetDateTime;

/// Only hard bounces of this many recent days count for learning, and a learned state ends at
/// the latest this long after the last one counted.
pub const LEARNING_WINDOW_DAYS: i64 = 30;
/// A recipient domain with hard bounces to this many distinct addresses within the window, and
/// no delivery ever, becomes `suspect` (verdict `risky`).
pub const SUSPECT_AFTER_HARD_BOUNCED_ADDRESSES: i64 = 2;
/// With this many it becomes `blocked`, but only if its mail records also show the throwaway
/// shape. Bounces alone never refuse: anyone can type made-up addresses at a real domain.
pub const BLOCK_AFTER_HARD_BOUNCED_ADDRESSES: i64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressState {
    Ok,
    Bounced,
    Complained,
}

impl AddressState {
    pub fn as_str(self) -> &'static str {
        match self {
            AddressState::Ok => "ok",
            AddressState::Bounced => "bounced",
            AddressState::Complained => "complained",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "bounced" => AddressState::Bounced,
            "complained" => AddressState::Complained,
            _ => AddressState::Ok,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainState {
    Ok,
    Suspect,
    Blocked,
}

impl DomainState {
    pub fn as_str(self) -> &'static str {
        match self {
            DomainState::Ok => "ok",
            DomainState::Suspect => "suspect",
            DomainState::Blocked => "blocked",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "suspect" => DomainState::Suspect,
            "blocked" => DomainState::Blocked,
            _ => DomainState::Ok,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateSource {
    Learned,
    List,
    Manual,
}

impl StateSource {
    pub fn as_str(self) -> &'static str {
        match self {
            StateSource::Learned => "learned",
            StateSource::List => "list",
            StateSource::Manual => "manual",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManualAction {
    Block,
    Allow,
}

impl ManualAction {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "block" => Some(ManualAction::Block),
            "allow" => Some(ManualAction::Allow),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRecord {
    pub delivered: i64,
    pub hard_bounces: i64,
    pub soft_bounces: i64,
    pub complaints: i64,
    pub first_seen_at: OffsetDateTime,
    pub last_event_at: OffsetDateTime,
    pub last_delivered_at: Option<OffsetDateTime>,
    pub last_hard_bounce_at: Option<OffsetDateTime>,
    pub last_complaint_at: Option<OffsetDateTime>,
    /// `email.suppressed` events: Resend refused to send because the address is on the
    /// account's suppression list. Address state only; never a sender or domain counter.
    pub suppressions: i64,
    pub last_suppressed_at: Option<OffsetDateTime>,
    pub state: AddressState,
}

impl AddressRecord {
    pub fn new(at: OffsetDateTime) -> Self {
        Self {
            delivered: 0,
            hard_bounces: 0,
            soft_bounces: 0,
            complaints: 0,
            first_seen_at: at,
            last_event_at: at,
            last_delivered_at: None,
            last_hard_bounce_at: None,
            last_complaint_at: None,
            suppressions: 0,
            last_suppressed_at: None,
            state: AddressState::Ok,
        }
    }

    /// Applies one signal.
    ///
    /// States: a complaint is permanent. A hard bounce or a suppression makes an `ok` address
    /// `bounced`, unless it is older than the address's last delivery. A delivery that happened
    /// after the last hard bounce and the last suppression makes a `bounced` address `ok`
    /// again (someone removed it from Resend's suppression list and it worked). The result does
    /// not depend on the order in which the events arrive.
    pub fn apply(&mut self, signal: Signal, at: OffsetDateTime) {
        self.first_seen_at = self.first_seen_at.min(at);
        self.last_event_at = self.last_event_at.max(at);

        match signal {
            Signal::Delivered => {
                self.delivered += 1;
                self.last_delivered_at = max_time(self.last_delivered_at, at);
                let bounced_at = self.last_hard_bounce_at.max(self.last_suppressed_at);
                if self.state == AddressState::Bounced
                    && bounced_at.is_some_and(|bounced| at > bounced)
                {
                    self.state = AddressState::Ok;
                }
            }
            Signal::HardBounce => {
                self.hard_bounces += 1;
                self.last_hard_bounce_at = max_time(self.last_hard_bounce_at, at);
                if self.state == AddressState::Ok && !self.delivered_after(at) {
                    self.state = AddressState::Bounced;
                }
            }
            Signal::SoftBounce => self.soft_bounces += 1,
            Signal::Complaint => {
                self.complaints += 1;
                self.last_complaint_at = max_time(self.last_complaint_at, at);
                self.state = AddressState::Complained;
            }
            Signal::Suppressed => {
                self.suppressions += 1;
                self.last_suppressed_at = max_time(self.last_suppressed_at, at);
                if self.state == AddressState::Ok && !self.delivered_after(at) {
                    self.state = AddressState::Bounced;
                }
            }
            Signal::Sent => {}
        }
    }

    /// Forgets the hard bounces and suppressions that happened in `range` (an operator's
    /// `forget-bounces`): `hard_bounces` and `suppressions` of them are known from facts.
    /// `remaining_hard_bounce_at` / `remaining_suppressed_at` are the latest ones outside the
    /// range that facts still show. When the last one of a kind was in the range, at least one
    /// is forgotten even without a fact (the facts are kept 35 days, the address 395), and the
    /// last time becomes the latest remaining one, or none: a bounce older than the facts can no
    /// longer be dated, and is not used to keep refusing the address. Then the state is what
    /// the remaining events give: `bounced` if a remaining hard bounce or suppression is not
    /// followed by a delivery; a complaint stays.
    pub fn forget_bounces(
        &mut self,
        range: &std::ops::Range<OffsetDateTime>,
        hard_bounces: i64,
        suppressions: i64,
        remaining_hard_bounce_at: Option<OffsetDateTime>,
        remaining_suppressed_at: Option<OffsetDateTime>,
    ) {
        let in_range = |at: Option<OffsetDateTime>| at.is_some_and(|at| range.contains(&at));

        let (mut hard_bounces, mut suppressions) = (hard_bounces.max(0), suppressions.max(0));
        if in_range(self.last_hard_bounce_at) {
            hard_bounces = hard_bounces.max(1);
            self.last_hard_bounce_at = remaining_hard_bounce_at;
        }
        if in_range(self.last_suppressed_at) {
            suppressions = suppressions.max(1);
            self.last_suppressed_at = remaining_suppressed_at;
        }
        self.hard_bounces = (self.hard_bounces - hard_bounces).max(0);
        self.suppressions = (self.suppressions - suppressions).max(0);

        if self.state != AddressState::Complained {
            let bounced_at = self.last_hard_bounce_at.max(self.last_suppressed_at);
            self.state = match bounced_at {
                Some(bounced_at) if !self.delivered_after(bounced_at) => AddressState::Bounced,
                _ => AddressState::Ok,
            };
        }
    }

    fn delivered_after(&self, at: OffsetDateTime) -> bool {
        self.last_delivered_at
            .is_some_and(|delivered| delivered > at)
    }
}

/// Counters for a recipient domain. The learned state is not derived from these alone; see
/// [`learn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRecord {
    pub addresses: i64,
    pub delivered: i64,
    pub hard_bounces: i64,
    pub soft_bounces: i64,
    pub complaints: i64,
    pub first_seen_at: OffsetDateTime,
    pub last_event_at: OffsetDateTime,
    pub last_hard_bounce_at: Option<OffsetDateTime>,
}

impl DomainRecord {
    pub fn new(at: OffsetDateTime) -> Self {
        Self {
            addresses: 0,
            delivered: 0,
            hard_bounces: 0,
            soft_bounces: 0,
            complaints: 0,
            first_seen_at: at,
            last_event_at: at,
            last_hard_bounce_at: None,
        }
    }

    pub fn apply(&mut self, signal: Signal, at: OffsetDateTime, new_address: bool) {
        self.first_seen_at = self.first_seen_at.min(at);
        self.last_event_at = self.last_event_at.max(at);
        if new_address {
            self.addresses += 1;
        }

        match signal {
            Signal::Delivered => self.delivered += 1,
            Signal::HardBounce => {
                self.hard_bounces += 1;
                self.last_hard_bounce_at = max_time(self.last_hard_bounce_at, at);
            }
            Signal::SoftBounce => self.soft_bounces += 1,
            Signal::Complaint => self.complaints += 1,
            // Suppression is address state only: it must not feed the learning rule.
            Signal::Sent | Signal::Suppressed => {}
        }
    }
}

/// What the learning rule looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LearningInput {
    /// Distinct addresses of the domain whose last hard bounce is within the window.
    pub recent_hard_bounced_addresses: i64,
    pub delivered_ever: bool,
    pub provider: bool,
    /// Whether the domain's mail records show the throwaway shape; `None` when unknown.
    pub throwaway: Option<bool>,
    /// The state last settled (stored).
    pub stored: DomainState,
}

/// The learning rule's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Learned {
    /// The state the verdict uses.
    pub state: DomainState,
    /// The state to store, or `None` when it depends on an unknown mail-record shape (then
    /// the stored state is left alone, and the verdict uses it if it is `blocked`, else
    /// `suspect`).
    pub settled: Option<DomainState>,
}

/// The learning rule. A delivery ever, or being a large provider, keeps a domain `ok`. Hard
/// bounces alone make it at most `suspect`; `blocked` also needs the throwaway shape.
///
/// When the shape is unknown now (no fresh cached lookup; a check that refuses for other
/// reasons does not look up), a domain that was blocked with a known shape stays blocked: the
/// shape was seen, and nothing since says it changed. Only a known shape moves it.
pub fn learn(input: LearningInput) -> Learned {
    let settled = |state| Learned {
        state,
        settled: Some(state),
    };

    if input.provider || input.delivered_ever {
        settled(DomainState::Ok)
    } else if input.recent_hard_bounced_addresses >= BLOCK_AFTER_HARD_BOUNCED_ADDRESSES {
        match input.throwaway {
            Some(true) => settled(DomainState::Blocked),
            Some(false) => settled(DomainState::Suspect),
            None => Learned {
                state: if input.stored == DomainState::Blocked {
                    DomainState::Blocked
                } else {
                    DomainState::Suspect
                },
                settled: None,
            },
        }
    } else if input.recent_hard_bounced_addresses >= SUSPECT_AFTER_HARD_BOUNCED_ADDRESSES {
        settled(DomainState::Suspect)
    } else {
        settled(DomainState::Ok)
    }
}

/// Manual entries override the throwaway list, which overrides learning.
pub fn effective_domain_state(
    manual: Option<ManualAction>,
    listed: bool,
    learned: DomainState,
) -> (DomainState, StateSource) {
    match manual {
        Some(ManualAction::Block) => (DomainState::Blocked, StateSource::Manual),
        Some(ManualAction::Allow) => (DomainState::Ok, StateSource::Manual),
        None if listed => (DomainState::Blocked, StateSource::List),
        None => (learned, StateSource::Learned),
    }
}

fn max_time(current: Option<OffsetDateTime>, at: OffsetDateTime) -> Option<OffsetDateTime> {
    Some(current.map_or(at, |current| current.max(at)))
}

#[cfg(test)]
mod tests {
    use super::{
        AddressRecord, AddressState, DomainRecord, DomainState, Learned, LearningInput,
        ManualAction, StateSource, effective_domain_state, learn,
    };
    use crate::intel::event::Signal;
    use time::{Duration, OffsetDateTime};

    fn t(minutes: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap() + Duration::minutes(minutes)
    }

    #[test]
    fn hard_bounce_marks_address_bounced_once() {
        let mut address = AddressRecord::new(t(0));

        address.apply(Signal::HardBounce, t(1));
        address.apply(Signal::HardBounce, t(2));
        assert_eq!(address.state, AddressState::Bounced);
        assert_eq!(address.hard_bounces, 2);
        assert_eq!(address.last_hard_bounce_at, Some(t(2)));
    }

    #[test]
    fn later_delivery_clears_bounce_but_not_complaint() {
        let mut address = AddressRecord::new(t(0));
        address.apply(Signal::HardBounce, t(5));
        address.apply(Signal::Delivered, t(4));
        assert_eq!(address.state, AddressState::Bounced, "older delivery");
        address.apply(Signal::Delivered, t(6));
        assert_eq!(address.state, AddressState::Ok);

        address.apply(Signal::Complaint, t(7));
        address.apply(Signal::Delivered, t(8));
        address.apply(Signal::HardBounce, t(9));
        assert_eq!(address.state, AddressState::Complained);
    }

    #[test]
    fn suppression_marks_address_bounced_until_a_later_delivery() {
        let mut address = AddressRecord::new(t(0));

        address.apply(Signal::Suppressed, t(1));
        assert_eq!(address.state, AddressState::Bounced);
        assert_eq!(address.hard_bounces, 0);
        assert_eq!(address.suppressions, 1);

        address.apply(Signal::Delivered, t(0));
        assert_eq!(address.state, AddressState::Bounced, "older delivery");
        address.apply(Signal::Delivered, t(2));
        assert_eq!(address.state, AddressState::Ok);

        address.apply(Signal::Complaint, t(3));
        address.apply(Signal::Suppressed, t(4));
        assert_eq!(address.state, AddressState::Complained);
    }

    #[test]
    fn suppression_does_not_feed_domain_learning() {
        let mut domain = DomainRecord::new(t(0));
        let mut address = AddressRecord::new(t(0));
        for minute in 1..=5 {
            domain.apply(Signal::Suppressed, t(minute), true);
            address.apply(Signal::Suppressed, t(minute));
        }

        // Neither the domain counter nor the address's last hard bounce, which is what the
        // learning rule counts, moves.
        assert_eq!(domain.hard_bounces, 0);
        assert_eq!(address.last_hard_bounce_at, None);
    }

    #[test]
    fn a_bounce_older_than_the_last_delivery_does_not_mark_the_address() {
        for signal in [Signal::HardBounce, Signal::Suppressed] {
            // Delivery first, then an older bounce arrives late.
            let mut late_bounce = AddressRecord::new(t(0));
            late_bounce.apply(Signal::Delivered, t(5));
            late_bounce.apply(signal, t(3));
            assert_eq!(
                late_bounce.state,
                AddressState::Ok,
                "{signal:?} arriving late"
            );

            // The bounce first, then the newer delivery.
            let mut in_order = AddressRecord::new(t(0));
            in_order.apply(signal, t(3));
            assert_eq!(in_order.state, AddressState::Bounced);
            in_order.apply(Signal::Delivered, t(5));
            assert_eq!(in_order.state, AddressState::Ok, "{signal:?} in order");

            // A bounce newer than the delivery marks it, in either order.
            let mut newer_last = AddressRecord::new(t(0));
            newer_last.apply(Signal::Delivered, t(3));
            newer_last.apply(signal, t(5));
            assert_eq!(newer_last.state, AddressState::Bounced);
            let mut newer_first = AddressRecord::new(t(0));
            newer_first.apply(signal, t(5));
            newer_first.apply(Signal::Delivered, t(3));
            assert_eq!(newer_first.state, AddressState::Bounced);
        }
    }

    #[test]
    fn forgetting_bounces_in_a_range() {
        let range = t(10)..t(20);

        // Bounced only inside the range: ok again, nothing left.
        let mut address = AddressRecord::new(t(0));
        address.apply(Signal::HardBounce, t(12));
        address.apply(Signal::Suppressed, t(15));
        address.forget_bounces(&range, 1, 1, None, None);
        assert_eq!(address.state, AddressState::Ok);
        assert_eq!((address.hard_bounces, address.suppressions), (0, 0));
        assert_eq!(address.last_hard_bounce_at, None);
        assert_eq!(address.last_suppressed_at, None);

        // An earlier bounce outside the range, never followed by a delivery: still bounced.
        let mut address = AddressRecord::new(t(0));
        address.apply(Signal::HardBounce, t(5));
        address.apply(Signal::HardBounce, t(12));
        address.forget_bounces(&range, 1, 0, Some(t(5)), None);
        assert_eq!(address.state, AddressState::Bounced);
        assert_eq!(address.hard_bounces, 1);
        assert_eq!(address.last_hard_bounce_at, Some(t(5)));

        // ...followed by a delivery before the range: ok.
        let mut address = AddressRecord::new(t(0));
        address.apply(Signal::HardBounce, t(5));
        address.apply(Signal::Delivered, t(7));
        address.apply(Signal::HardBounce, t(12));
        address.forget_bounces(&range, 1, 0, Some(t(5)), None);
        assert_eq!(address.state, AddressState::Ok);

        // A later bounce after the range stays, and so does its state.
        let mut address = AddressRecord::new(t(0));
        address.apply(Signal::HardBounce, t(12));
        address.apply(Signal::HardBounce, t(25));
        address.forget_bounces(&range, 1, 0, Some(t(25)), None);
        assert_eq!(address.state, AddressState::Bounced);
        assert_eq!(address.last_hard_bounce_at, Some(t(25)));
        assert_eq!(address.hard_bounces, 1);

        // The facts are gone (older than their retention) but the last bounce was in range.
        let mut address = AddressRecord::new(t(0));
        address.apply(Signal::HardBounce, t(12));
        address.forget_bounces(&range, 0, 0, None, None);
        assert_eq!(address.state, AddressState::Ok);
        assert_eq!(address.hard_bounces, 0);

        // A complaint is not a bounce: it stays.
        let mut address = AddressRecord::new(t(0));
        address.apply(Signal::HardBounce, t(12));
        address.apply(Signal::Complaint, t(13));
        address.forget_bounces(&range, 1, 0, None, None);
        assert_eq!(address.state, AddressState::Complained);

        // Counters never go below zero; forgetting nothing changes nothing.
        let mut address = AddressRecord::new(t(0));
        address.apply(Signal::HardBounce, t(5));
        let before = address.clone();
        address.forget_bounces(&range, 0, 0, Some(t(5)), None);
        assert_eq!(address, before);
        address.forget_bounces(&range, 9, 9, Some(t(5)), None);
        assert_eq!((address.hard_bounces, address.suppressions), (0, 0));
    }

    #[test]
    fn soft_bounces_only_count() {
        let mut address = AddressRecord::new(t(0));
        address.apply(Signal::SoftBounce, t(1));
        assert_eq!(address.state, AddressState::Ok);
        assert_eq!(address.soft_bounces, 1);
    }

    #[test]
    fn learning_alone_is_at_most_suspect() {
        let input = |recent, delivered_ever, provider, throwaway| LearningInput {
            recent_hard_bounced_addresses: recent,
            delivered_ever,
            provider,
            throwaway,
            stored: DomainState::Ok,
        };
        let settled = |state| Learned {
            state,
            settled: Some(state),
        };

        assert_eq!(
            learn(input(1, false, false, Some(true))),
            settled(DomainState::Ok)
        );
        assert_eq!(
            learn(input(2, false, false, Some(false))),
            settled(DomainState::Suspect)
        );
        // Three made-up addresses at a real domain: suspect, never blocked.
        assert_eq!(
            learn(input(3, false, false, Some(false))),
            settled(DomainState::Suspect)
        );
        assert_eq!(
            learn(input(9, false, false, Some(false))),
            settled(DomainState::Suspect)
        );
        // Blocked needs the throwaway shape as well.
        assert_eq!(
            learn(input(3, false, false, Some(true))),
            settled(DomainState::Blocked)
        );
        // Unknown shape: suspect for the verdict, nothing stored.
        assert_eq!(
            learn(input(3, false, false, None)),
            Learned {
                state: DomainState::Suspect,
                settled: None
            }
        );
        // Unknown shape, but blocked before with a known shape: stays blocked, nothing stored.
        for stored in [DomainState::Ok, DomainState::Suspect, DomainState::Blocked] {
            let expected = if stored == DomainState::Blocked {
                DomainState::Blocked
            } else {
                DomainState::Suspect
            };
            assert_eq!(
                learn(LearningInput {
                    stored,
                    ..input(3, false, false, None)
                }),
                Learned {
                    state: expected,
                    settled: None
                },
                "{stored:?}"
            );
        }
        // A known shape moves a blocked domain; so does a delivery or the window.
        let blocked = |recent, delivered_ever, throwaway| LearningInput {
            stored: DomainState::Blocked,
            ..input(recent, delivered_ever, false, throwaway)
        };
        assert_eq!(
            learn(blocked(3, false, Some(false))),
            settled(DomainState::Suspect)
        );
        assert_eq!(learn(blocked(3, true, None)), settled(DomainState::Ok));
        assert_eq!(learn(blocked(1, false, None)), settled(DomainState::Ok));
        // One delivery ever, or a provider: ok.
        assert_eq!(
            learn(input(5, true, false, Some(true))),
            settled(DomainState::Ok)
        );
        assert_eq!(
            learn(input(5, false, true, Some(true))),
            settled(DomainState::Ok)
        );
    }

    #[test]
    fn domain_counters() {
        let mut domain = DomainRecord::new(t(0));
        domain.apply(Signal::HardBounce, t(1), true);
        domain.apply(Signal::HardBounce, t(2), false);
        domain.apply(Signal::Delivered, t(3), true);

        assert_eq!(domain.addresses, 2);
        assert_eq!(domain.hard_bounces, 2);
        assert_eq!(domain.delivered, 1);
        assert_eq!(domain.last_hard_bounce_at, Some(t(2)));
    }

    #[test]
    fn manual_overrides_list_overrides_learning() {
        assert_eq!(
            effective_domain_state(Some(ManualAction::Allow), true, DomainState::Blocked),
            (DomainState::Ok, StateSource::Manual)
        );
        assert_eq!(
            effective_domain_state(Some(ManualAction::Block), false, DomainState::Ok),
            (DomainState::Blocked, StateSource::Manual)
        );
        assert_eq!(
            effective_domain_state(None, true, DomainState::Ok),
            (DomainState::Blocked, StateSource::List)
        );
        assert_eq!(
            effective_domain_state(None, false, DomainState::Suspect),
            (DomainState::Suspect, StateSource::Learned)
        );
    }
}

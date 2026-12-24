//! Connection lifecycle (spec §4): draft → validating → restricted_test →
//! active → suspended/revoked → retired. Health is a separate overlay and
//! never widens authorization.
//!
//! The transition table is a proposal derived from that sentence; the spec
//! does not list every edge (e.g. whether `suspended` may return to `active`).

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Draft,
    Validating,
    RestrictedTest,
    Active,
    Suspended,
    Revoked,
    Retired,
}

impl ConnectionState {
    /// Only an active connection serves requests.
    pub fn accepts_requests(self) -> bool {
        self == Self::Active
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        use ConnectionState::*;
        matches!(
            (self, next),
            (Draft, Validating)
                | (Validating, RestrictedTest | Draft)
                | (RestrictedTest, Active | Draft)
                | (Active, Suspended | Revoked)
                | (Suspended, Active | Revoked | Retired)
                | (Revoked, Retired)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::ConnectionState::*;

    #[test]
    fn only_active_serves() {
        for s in [
            Draft,
            Validating,
            RestrictedTest,
            Suspended,
            Revoked,
            Retired,
        ] {
            assert!(!s.accepts_requests(), "{s:?}");
        }
        assert!(Active.accepts_requests());
    }

    #[test]
    fn happy_path_and_dead_ends() {
        assert!(Draft.can_transition_to(Validating));
        assert!(Validating.can_transition_to(RestrictedTest));
        assert!(RestrictedTest.can_transition_to(Active));
        assert!(Active.can_transition_to(Suspended));
        assert!(Suspended.can_transition_to(Retired));
        // cannot skip testing, and nothing leaves retired or revoked-to-active
        assert!(!Draft.can_transition_to(Active));
        assert!(!Validating.can_transition_to(Active));
        assert!(!Revoked.can_transition_to(Active));
        for s in [
            Draft,
            Validating,
            RestrictedTest,
            Active,
            Suspended,
            Revoked,
            Retired,
        ] {
            assert!(!Retired.can_transition_to(s));
        }
    }
}

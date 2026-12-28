// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Issuer
// SPDX-License-Identifier: Apache-2.0

//! Chain8:Issuer funding and redemption decision core plus service runtime.
pub mod admin_ui;
pub mod auth;
pub mod bank;
pub mod config;
pub mod handlers;
pub mod openapi;
pub mod policy;
pub mod registration;
pub mod server;

#[allow(dead_code)]
static OPENAPI_DUMP: fn() -> serde_json::Value = || {
    use utoipa::OpenApi as _;
    serde_json::to_value(openapi::IssuerOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
};

use chrono::NaiveDate;
use std::collections::BTreeMap;

/// Immutable rail instruction. The reference is scoped by tenant and asset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub environment: u64,
    pub asset: u64,
    pub reference: u64,
    pub source: u64,
    pub beneficiary: u64,
    pub currency: [u8; 3],
    pub minor: u64,
}

/// Authenticated owner outcome for a credit or payout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Unknown,
    ConfirmedUnpaid(Instruction),
    Settled {
        instruction: Instruction,
        posting: u64,
    },
}

impl Instruction {
    fn valid(&self) -> bool {
        ![
            self.environment,
            self.asset,
            self.reference,
            self.source,
            self.beneficiary,
            self.minor,
        ]
        .contains(&0)
            && self.source != self.beneficiary
            && self.currency.iter().all(u8::is_ascii_uppercase)
    }

    /// Require a settled posting matching every expected field, including the payer.
    pub fn matched_posting(&self, outcome: &Outcome) -> Option<u64> {
        match outcome {
            Outcome::Settled {
                instruction,
                posting,
            } if *posting != 0 && self.valid() && self == instruction => Some(*posting),
            _ => None,
        }
    }
}

/// A worker may dispatch only on the transition into Reconciling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Requested,
    Ready,
    Reconciling,
    Settled(u64),
}

/// Original payout terms and deadline survive every retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    payout: Instruction,
    due: NaiveDate,
    burn: Option<u64>,
    phase: Phase,
}

impl Claim {
    /// Intake requires a supported route and complete authoritative calendar coverage.
    ///
    /// The `window` is the number of eligible business days the asset's rule
    /// allows for redemption; it is configuration, not a protocol constant.
    pub fn request(
        payout: Instruction,
        route_currency: [u8; 3],
        requested: NaiveDate,
        calendar: &BTreeMap<NaiveDate, bool>,
        window: u32,
    ) -> Option<Self> {
        if window == 0 || !payout.valid() || payout.currency != route_currency {
            return None;
        }
        let mut due = requested;
        let mut remaining = window;
        while remaining > 0 {
            due = due.succ_opt()?;
            if *calendar.get(&due)? {
                remaining -= 1;
            }
        }
        Some(Self {
            payout,
            due,
            burn: None,
            phase: Phase::Requested,
        })
    }

    /// Apply a finalized burn once. Replayed events cannot reopen dispatch.
    pub fn burned(&mut self, height: u64, terms: &Instruction) -> bool {
        if height == 0 || terms != &self.payout {
            return false;
        }
        if let Some(existing) = self.burn {
            return existing == height;
        }
        self.burn = Some(height);
        self.phase = Phase::Ready;
        true
    }

    /// Persist the returned transition before sending the instruction to the rail.
    pub fn dispatch(&mut self) -> Option<&Instruction> {
        if self.phase != Phase::Ready {
            return None;
        }
        self.phase = Phase::Reconciling;
        Some(&self.payout)
    }

    /// Look up uncertain outcomes by the original immutable instruction.
    pub fn lookup(&self) -> Option<&Instruction> {
        (self.phase == Phase::Reconciling).then_some(&self.payout)
    }

    /// Process the current authoritative lookup, never a timeout as a rejection.
    pub fn reconcile(&mut self, outcome: &Outcome) -> Phase {
        if self.phase == Phase::Reconciling {
            if let Some(posting) = self.payout.matched_posting(outcome) {
                self.phase = Phase::Settled(posting);
            } else if matches!(outcome, Outcome::ConfirmedUnpaid(terms) if terms == &self.payout) {
                self.phase = Phase::Ready;
            }
        }
        self.phase
    }

    /// Escalation is independent of the rail state and never cancels the obligation.
    pub fn escalate(&self, today: NaiveDate) -> bool {
        today >= self.due && !matches!(self.phase, Phase::Settled(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terms() -> Instruction {
        Instruction {
            environment: 1,
            asset: 2,
            reference: 3,
            source: 4,
            beneficiary: 5,
            currency: *b"CAD",
            minor: 1,
        }
    }

    #[test]
    fn funding_must_match_and_be_settled() {
        let credit = Outcome::Settled {
            instruction: terms(),
            posting: 7,
        };
        assert_eq!(terms().matched_posting(&credit), Some(7));
        assert_eq!(terms().matched_posting(&Outcome::Unknown), None);
        for wrong in [
            Instruction {
                minor: 2,
                ..terms()
            },
            Instruction {
                source: 7,
                ..terms()
            },
            Instruction {
                environment: 2,
                ..terms()
            },
            Instruction {
                currency: *b"EUR",
                ..terms()
            },
        ] {
            assert_eq!(wrong.matched_posting(&credit), None);
        }
    }

    #[test]
    fn lost_response_requires_lookup_and_deadline_survives_retry() {
        let day = |number| NaiveDate::from_num_days_from_ce_opt(number).unwrap();
        let calendar = BTreeMap::from([
            (day(2), true),
            (day(3), false),
            (day(4), true),
            (day(5), true),
        ]);
        assert!(Claim::request(terms(), *b"EUR", day(1), &calendar, 3).is_none());
        assert!(Claim::request(terms(), *b"CAD", day(1), &BTreeMap::new(), 3).is_none());
        let mut claim = Claim::request(terms(), *b"CAD", day(1), &calendar, 3).unwrap();
        assert!(Claim::request(terms(), *b"CAD", day(1), &calendar, 0).is_none());
        assert!(claim.dispatch().is_none());
        assert!(claim.burned(9, &terms()));
        assert_eq!(claim.dispatch(), Some(&terms()));
        assert!(claim.burned(9, &terms()));
        assert_eq!(claim.reconcile(&Outcome::Unknown), Phase::Reconciling);
        assert!(claim.dispatch().is_none());
        assert_eq!(claim.lookup(), Some(&terms()));
        assert!(!claim.escalate(day(4)));
        assert!(claim.escalate(day(5)));
        assert_eq!(
            claim.reconcile(&Outcome::ConfirmedUnpaid(terms())),
            Phase::Ready
        );
        assert_eq!(claim.dispatch(), Some(&terms()));
        let settled = Outcome::Settled {
            instruction: terms(),
            posting: 8,
        };
        assert_eq!(claim.reconcile(&settled), Phase::Settled(8));
        assert_eq!(claim.reconcile(&Outcome::Unknown), Phase::Settled(8));
        assert!(!claim.escalate(day(9)));
    }
}

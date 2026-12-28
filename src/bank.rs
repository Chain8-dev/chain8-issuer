// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Issuer
// SPDX-License-Identifier: Apache-2.0

//! Owner wire evidence. See DESIGN.md, Bank8 owner contract.
use super::Instruction;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Configured payout rail, selected by the asset owner.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    Domestic,
    SepaCt,
    SepaInstant,
    CrossBorder,
}

/// Validated transfer body. Bank payee IDs and ledger account IDs are distinct.
#[derive(Serialize)]
pub struct Transfer {
    payee_id: Uuid,
    from_account_id: Uuid,
    #[serde(with = "rust_decimal::serde::str")]
    amount: Decimal,
    currency: String,
    scheme: Scheme,
    idempotency_key: String,
}

/// Response to creating or retrieving a transfer.
#[derive(Deserialize)]
pub struct Response {
    pub id: Uuid,
    pub payee_id: Uuid,
    pub from_account_id: Uuid,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    pub currency: String,
    pub scheme: Scheme,
    pub status: String,
    pub posting_id: Option<Uuid>,
}

/// Expected funding or clearing leg, resolved from approved account mappings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leg {
    pub debit: Uuid,
    pub credit: Uuid,
    pub amount: Decimal,
    pub currency: String,
}

/// Header from the owner posting endpoint.
#[derive(Deserialize)]
pub struct Posting {
    pub id: Uuid,
    pub batch_id: String,
    pub status: String,
    pub instruction_count: u64,
    pub completed_at: Option<String>,
}

/// An individual instruction returned for the same posting ID and tenant.
#[derive(Deserialize)]
pub struct Line {
    pub id: Uuid,
    pub debit_account: Uuid,
    pub credit_account: Uuid,
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    pub denomination: String,
    pub status: String,
}

impl Leg {
    /// Confirm an exact single-instruction credit. Never accept a partial batch.
    pub fn confirmed(&self, id: Uuid, posting: &Posting, lines: &[Line]) -> bool {
        let [line] = lines else {
            return false;
        };
        !id.is_nil()
            && posting.id == id
            && posting.instruction_count == 1
            && posting.status == "accepted"
            && posting
                .completed_at
                .as_deref()
                .is_some_and(|timestamp| chrono::DateTime::parse_from_rfc3339(timestamp).is_ok())
            && !line.id.is_nil()
            && line.status == "accepted"
            && !self.debit.is_nil()
            && !self.credit.is_nil()
            && self.debit != self.credit
            && line.debit_account == self.debit
            && line.credit_account == self.credit
            && self.amount > Decimal::ZERO
            && line.amount == self.amount
            && self.currency.len() == 3
            && self.currency.as_bytes().iter().all(u8::is_ascii_uppercase)
            && line.denomination == self.currency
    }
}

impl Transfer {
    /// Use the original verified claim identity even after an uncertain response.
    pub fn new(
        terms: &Instruction,
        env: Uuid,
        payer: Uuid,
        payee: Uuid,
        scheme: Scheme,
        scale: u32,
    ) -> Option<Self> {
        if !terms.valid()
            || [env, payer, payee].iter().any(Uuid::is_nil)
            || scale > Decimal::MAX_SCALE
        {
            return None;
        }
        Some(Self {
            payee_id: payee,
            from_account_id: payer,
            amount: Decimal::from_i128_with_scale(i128::from(terms.minor), scale),
            currency: String::from_utf8(terms.currency.to_vec()).ok()?,
            scheme,
            idempotency_key: format!(
                "chain8:redeem:{env}:{}:{}:{}",
                terms.environment, terms.asset, terms.reference
            ),
        })
    }

    /// Return a matched clearing posting only. Beneficiary settlement is a separate fact.
    pub fn clearing_posting(
        &self,
        response: &Response,
        clearing: Uuid,
        posting: &Posting,
        lines: &[Line],
    ) -> Option<Uuid> {
        let id = response.posting_id?;
        if response.id.is_nil()
            || response.status != "posted"
            || response.payee_id != self.payee_id
            || response.from_account_id != self.from_account_id
            || response.scheme != self.scheme
            || response.currency != self.currency
            || response.amount != self.amount
            || posting.batch_id != format!("payments-transfer-{}", response.id)
        {
            return None;
        }
        let leg = Leg {
            debit: self.from_account_id,
            credit: clearing,
            amount: self.amount,
            currency: self.currency.clone(),
        };
        leg.confirmed(id, posting, lines).then_some(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearing_requires_exact_posting_and_payee() {
        let id = Uuid::from_u128;
        let terms = Instruction {
            environment: 1,
            asset: 2,
            reference: 3,
            source: 4,
            beneficiary: 5,
            currency: *b"CAD",
            minor: 101,
        };
        let request = || Transfer::new(&terms, id(1), id(2), id(3), Scheme::Domestic, 2).unwrap();
        let expected = request();
        assert_eq!(expected.amount.to_string(), "1.01");
        assert_eq!(expected.idempotency_key, request().idempotency_key);
        let mut response = Response {
            id: id(4),
            payee_id: id(3),
            from_account_id: id(2),
            amount: expected.amount,
            currency: "CAD".into(),
            scheme: Scheme::Domestic,
            status: "posted".into(),
            posting_id: None,
        };
        let posting = Posting {
            id: id(5),
            batch_id: format!("payments-transfer-{}", id(4)),
            status: "accepted".into(),
            instruction_count: 1,
            completed_at: Some("2000-01-01T00:00:00Z".into()),
        };
        let mut lines = [Line {
            id: id(6),
            debit_account: id(2),
            credit_account: id(7),
            amount: expected.amount,
            denomination: "CAD".into(),
            status: "accepted".into(),
        }];
        assert_eq!(
            expected.clearing_posting(&response, id(7), &posting, &lines),
            None
        );
        response.posting_id = Some(id(5));
        assert_eq!(
            expected.clearing_posting(&response, id(7), &posting, &lines),
            Some(id(5))
        );
        response.status = "failed".into();
        assert_eq!(
            expected.clearing_posting(&response, id(7), &posting, &lines),
            None
        );
        response.status = "posted".into();
        lines[0].credit_account = id(3);
        assert_eq!(
            expected.clearing_posting(&response, id(7), &posting, &lines),
            None
        );
    }
}

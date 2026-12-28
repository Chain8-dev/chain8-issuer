<!--
SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Issuer
SPDX-License-Identifier: Apache-2.0
-->

# Chain8:Issuer - README

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

The issuer control surface: funded issuance, redemption decisions and payout
reconciliation for registered stablecoin assets.

## 1. Summary

Chain8:Issuer checks funding evidence and decides when a redemption can be
sent, retried or closed. It retains the original payout terms and due day,
separates uncertainty from failure, and matches owner evidence before any
retry. It evaluates facts supplied by its caller and never moves fiat itself.

## 2. Motivation

A lost bank response can mean the holder was paid. Retrying immediately risks
a second payment; treating the timeout as success risks cancelling an unpaid
obligation. The issuer needs one authoritative decision path that preserves
the original claim, the currency route, the fee ceiling and the deadline
through every retry, while proving that a mint is backed by a matching settled
credit.

## 3. Architecture & High-Level Design

```mermaid
graph TD
    subgraph platform["Sentin8 platform"]
        AUTH["Sentin8:Auth"]
        SHIELD["Shield"]
        BUS["Sentin8:Bus"]
        CRON["Sentin8:Cron<br/>dispatch and reconcile"]
        SYS["Sentin8:Sys"]
        STAT["Sentin8:Stat"]
        CAPT["Sentin8:Captain"]
    end
    subgraph bank8["Bank8 upstream (one-way)"]
        LEDGER["Bank8:Ledger<br/>posting, business date"]
        PAY["Bank8:Payments<br/>transfer, clearing"]
    end
    subgraph chain8["Chain8 vertical"]
        ISS["Chain8:Issuer"]
        NODE["Chain8:Node<br/>mint and burn evidence"]
        RES["Chain8:Reserve<br/>backing evidence"]
        REG["Chain8:Regulatory<br/>limits and records"]
    end
    PG[("chain8 database<br/>schema issuer")]
    USER["Holder or issuer operator"] -->|"BFF /proxy/chain8/*"| ISS
    ISS -->|"verify token or cert"| AUTH
    ISS -->|"step-5 policy"| SHIELD
    ISS <-->|"FORCE RLS / issuer schema"| PG
    ISS -->|"outbox / POST /v1/produce"| BUS
    ISS -->|"POST /v1/audit"| SYS
    ISS -->|"telemetry"| STAT
    CAPT -->|"GET /v1/health, scale, drain"| ISS
    CRON -->|"claim dispatch and reconcile"| ISS
    ISS -->|"public owner API"| LEDGER
    ISS -->|"public owner API / /v1/transfers"| PAY
    ISS -->|"burn and mint receipts"| NODE
    ISS -->|"reserve evidence check"| RES
    ISS -->|"limit state and reporting"| REG
```

The service runs as the `chain8-issuer` binary on the Sentin8 shell. It exposes
health, redemption and mint intake, request, claim and daily-limit routes over
the `issuer` schema, with the funding and redemption core and Bank8 evidence
validators behind them. [DESIGN.md](DESIGN.md) documents the schema, routes,
registration and recovery behavior.

## 4. Key Traits and Data Structures

- `Instruction` - immutable payout or funding terms: environment, asset,
  reference, source, beneficiary, currency and minor amount.
- `Outcome` - an authenticated owner result: unknown, confirmed unpaid, or
  settled with a posting identity.
- `Claim` - the original instruction, due date, burn height and `Phase`, kept
  intact across dispatch, uncertainty and reconciliation.
- `Phase` - `Requested`, `Ready`, `Reconciling`, or `Settled(posting)`.
- `bank::Transfer` - the serializable Bank8 transfer body with an immutable
  idempotency key.
- `bank::Leg` and `bank::Posting` - expected debit and credit accounts plus the
  owner batch and instruction response used to confirm a credit.
- `bank::Response` - the transfer response; `posted` without a posting ID is
  treated as unresolved.
- `service-registration.json` and `--print-registration` - enrollment metadata
  for scopes, roles, SQL, schedules, M2M grants, policy sets and admin UI.

## 5. Rationale, Trade-offs, and Alternatives

- **Explicit uncertain state over assuming failure.** A timeout keeps the claim
  reconciling and requires a matching owner result. The cost is a lookup path
  and persistent state; the benefit is no duplicate payout or cancelled debt.
- **Immutable claim terms over mutable payout requests.** The original
  instruction is reused for every lookup and retry, so a later change cannot
  redirect an earlier obligation.
- **Exact posting evidence over trusting a status string.** A transfer marked
  posted without a posting ID is unresolved, and a clearing credit is not
  proof of beneficiary receipt. This is stricter than a simple success check
  and prevents settling against the wrong account or amount.
- **Minor units in the protocol, decimal strings at the owner edge.** The
  protocol caps and compares exact integers; Bank8 receives an exact decimal
  derived from those units, avoiding floating-point rounding.
- **Rejected:** retrying on any failure, resetting a deadline after an
  exception, trusting a clearing credit as receipt, and inferring a currency
  route at request time.

## 6. Internal Implementation & Invariants

- Intake requires a matching currency route and complete authoritative calendar
  coverage through the asset rule window after the request date.
- A matching finalized burn enables one dispatch. Repeating the same burn is
  idempotent; a different height is refused.
- `Settled` is terminal; late negative evidence cannot reopen it.
- A confirmed unpaid result with exact matching terms returns the claim to
  `Ready`; mismatched terms and unknown outcomes leave it `Reconciling`.
- Escalation flags unpaid claims on or after the original due date and does not
  cancel the obligation.
- A Bank8 transfer response confirms a credit only with a non-nil transfer
  and posting identity, the expected scheme, currency and accounts, a
  completed accepted batch and one matching settled instruction.
- No private key is stored or accepted; no unsafe blocks are used.

Build and test through the group wrappers: `make build`, `make test`,
`make test-issuer`. The tests prove the decision rules against owner fixtures;
they do not prove a live bank lookup or host crash recovery.

## 7. Unresolved Questions / Future Designs

- Which authenticated Bank8 lookup resolves a lost transfer response without a
  transfer UUID, and which evidence proves receipt by the beneficiary rather
  than only a clearing credit?
- Which registry binds protocol references to Bank8 account and payee UUIDs,
  and which deployment owns the authoritative business calendar?
- How will claim state, dispatch intent, original request digests and
  reconciliation evidence be persisted and recovered across worker restarts?
- What service entry point and registration printer expose this core as the
  enrolled `chain8-issuer` binary?
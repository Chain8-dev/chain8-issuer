// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Issuer
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI document for Chain8:Issuer.

use utoipa::OpenApi;

use crate::admin_ui;
use crate::handlers;

/// The issuer service's HTTP contract.
#[derive(OpenApi)]
#[openapi(
    paths(
        handlers::health,
        handlers::create_redemption,
        handlers::create_mint,
        handlers::get_request,
        handlers::get_claim,
        handlers::set_limit,
        handlers::project_claim,
        handlers::dispatch_claim,
        handlers::reconcile_claim,
        handlers::record_funding,
        handlers::record_mint_receipt,
        handlers::get_limit,
        admin_ui::get_admin_ui,
        admin_ui::admin_overview,
        admin_ui::admin_requests,
        admin_ui::admin_claims,
        admin_ui::admin_funding,
        admin_ui::admin_limits,
        admin_ui::admin_set_limit,
        admin_ui::admin_settings,
        admin_ui::admin_create_mint,
        admin_ui::admin_create_redemption,
        admin_ui::admin_dispatch_claim,
        admin_ui::admin_settle_claim,
        admin_ui::admin_unpaid_claim,
    ),
    components(schemas(
        handlers::HealthBuild,
        handlers::RequestAccepted,
        handlers::RedemptionRequest,
        handlers::MintRequest,
        handlers::ClaimView,
        handlers::LimitRequest,
        handlers::LimitView,
        handlers::BurnProjection,
        handlers::DispatchView,
        handlers::ReconcileRequest,
        handlers::FundingView,
        handlers::MintReceiptRequest,
    )),
    tags(
        (name = "issuer", description = "Chain8:Issuer - funding, redemption and claims"),
        (name = "meta", description = "Liveness"),
        (name = "admin-ui", description = "SDUI admin UI"),
    )
)]
pub struct IssuerOpenApi;

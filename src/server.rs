// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Issuer
// SPDX-License-Identifier: Apache-2.0

//! Axum server setup for Chain8:Issuer - state binding and routes.

use axum::routing::{get, post};

use crate::handlers::{self, AppState};

/// Build the issuer service state from the shell core.
pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let config = crate::config::IssuerConfig::from_env();
    let workload_registry = match sentin8::auth::workload_registry::WorkloadMap::boot_load(
        "chain8:issuer",
    )
    .await
    {
        Ok(map) => map,
        Err(error) => {
            tracing::warn!(
                %error,
                "issuer: workload registry map unavailable at boot - certificate fallback fails closed"
            );
            sentin8::auth::workload_registry::WorkloadMap::boot_load_empty("chain8:issuer")
        }
    };
    let policy = core.admin.policy.clone();
    Ok(AppState {
        config: std::sync::Arc::new(config),
        pool: core.pool.clone(),
        policy,
        workload_registry,
    })
}

/// Add issuer routes onto the shell router.
pub fn routes(router: axum::Router<AppState>) -> axum::Router<AppState> {
    router
        .route("/v1/health", get(handlers::health))
        .route("/v1/redemptions", post(handlers::create_redemption))
        .route("/v1/mints", post(handlers::create_mint))
        .route("/v1/requests/{id}", get(handlers::get_request))
        .route("/v1/claims/{id}", get(handlers::get_claim))
        .route("/v1/claims", post(handlers::project_claim))
        .route("/v1/claims/{id}/dispatch", post(handlers::dispatch_claim))
        .route("/v1/claims/{id}/reconcile", post(handlers::reconcile_claim))
        .route("/v1/funding", post(handlers::record_funding))
        .route("/v1/mint-receipts", post(handlers::record_mint_receipt))
        .route(
            "/v1/daily-limits",
            get(handlers::get_limit).post(handlers::set_limit),
        )
        // ── Operator surface (SDUI, DESIGN.md §4) ─────────────────────
        .route("/v1/admin/ui/{*page}", get(crate::admin_ui::get_admin_ui))
        .route("/v1/admin/overview", get(crate::admin_ui::admin_overview))
        .route("/v1/admin/requests", get(crate::admin_ui::admin_requests))
        .route("/v1/admin/claims", get(crate::admin_ui::admin_claims))
        .route("/v1/admin/funding", get(crate::admin_ui::admin_funding))
        .route(
            "/v1/admin/limits",
            get(crate::admin_ui::admin_limits).post(crate::admin_ui::admin_set_limit),
        )
        .route("/v1/admin/settings", get(crate::admin_ui::admin_settings))
        .route("/v1/admin/mints", post(crate::admin_ui::admin_create_mint))
        .route(
            "/v1/admin/redemptions",
            post(crate::admin_ui::admin_create_redemption),
        )
        .route(
            "/v1/admin/claims/{id}/dispatch",
            post(crate::admin_ui::admin_dispatch_claim),
        )
        .route(
            "/v1/admin/claims/{id}/settle",
            post(crate::admin_ui::admin_settle_claim),
        )
        .route(
            "/v1/admin/claims/{id}/unpaid",
            post(crate::admin_ui::admin_unpaid_claim),
        )
}

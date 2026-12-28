// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Issuer
// SPDX-License-Identifier: Apache-2.0

//! Router drift guard: every served route must appear in the compiled spec.

use sentin8::shell::drift_guard::{assert_openapi_covers_router, served_routes, spec_pairs};

#[tokio::test]
async fn openapi_spec_covers_every_served_route() {
    let router: axum::Router<chain8_issuer::handlers::AppState> =
        chain8_issuer::server::routes(axum::Router::new());
    let served = served_routes(&router);
    let pairs = spec_pairs(
        &<chain8_issuer::openapi::IssuerOpenApi as sentin8::openapi::OpenApi>::openapi(),
    );
    assert_openapi_covers_router(&served, &pairs, &[]);
}

#[test]
fn registration_declares_issuer_service() {
    let reg = chain8_issuer::registration::service_info();
    assert_eq!(
        reg,
        (
            "chain8:issuer",
            "chain8-issuer",
            "/v1/health",
            "/openapi.json"
        )
    );
}

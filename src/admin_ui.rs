// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Issuer
// SPDX-License-Identifier: Apache-2.0

//! Chain8:Issuer operator surface - SDUI page and data definitions
//! (`DESIGN.md` §4).
//!
//! The console is a rendering host: this service describes its admin pages
//! here and `admin_ui` in the service registration publishes the sidebar
//! entries. Mint and redemption forms submit through the public intake
//! handlers, so the idempotency and fee-cap rules are enforced in exactly one
//! place. The tenant is the verified caller's own; no target env is accepted.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::Json;
use sentin8::sdui::page::{AdminPage, AdminUiAction, AdminUiActionType, AdminUiPage};
use sentin8::sdui::response::AdminUiResponse;
use sentin8::sdui::widget::{
    ButtonType, FormFieldType, FormMethod, SduiWidget, TextAlign, WidgetButton, WidgetCard,
    WidgetDataTable, WidgetDataTableColumn, WidgetForm, WidgetFormField, WidgetText,
    WidgetTextType,
};
use sqlx::Row;
use uuid::Uuid;

use crate::handlers::AppState;

/// Scopes that may open the issuer operator surface.
const READ_SCOPES: &[&str] = &["chain8:issuer:requests:read"];

/// Authorize any one of the given Shield actions after identity verification.
async fn authorize_any(
    state: &AppState,
    headers: &HeaderMap,
    actions: &[&str],
) -> Result<crate::auth::AuthContext, (StatusCode, String)> {
    let a = crate::auth::verify(&state.workload_registry, &state.config, headers).await?;
    let mut last = None;
    for action in actions {
        match crate::policy::require(
            &state.policy,
            &a,
            headers,
            sentin8::shield::EvalTarget::new(*action),
        )
        .await
        {
            Ok(_) => return Ok(a),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or((
        StatusCode::FORBIDDEN,
        "missing a chain8:issuer read scope".into(),
    )))
}

/// Set the transaction-local tenant context on a connection.
pub async fn set_tenant_context(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(conn)
        .await
        .map(|_| ())
}

fn db_err() -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
}

fn int_value(value: &serde_json::Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

fn text_value(value: &serde_json::Value) -> Option<String> {
    value
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn col(key: &str, label: &str, sortable: bool) -> WidgetDataTableColumn {
    WidgetDataTableColumn {
        key: key.into(),
        label: label.into(),
        sortable,
        width: None,
        format: None,
    }
}

fn table(
    columns: Vec<WidgetDataTableColumn>,
    endpoint: &str,
    empty: &str,
    row_actions: Vec<WidgetButton>,
) -> SduiWidget {
    SduiWidget::DataTable(WidgetDataTable {
        columns,
        data_endpoint: endpoint.into(),
        sortable: true,
        filterable: true,
        page_size: 50,
        empty_message: Some(empty.into()),
        row_link: None,
        row_actions,
    })
}

fn row_action(label: &str, endpoint: &str) -> WidgetButton {
    WidgetButton {
        label: label.into(),
        button_type: ButtonType::Primary,
        route: None,
        endpoint: Some(endpoint.into()),
        icon: None,
    }
}

fn card(title: &str, body: &str) -> SduiWidget {
    SduiWidget::Card(WidgetCard {
        title: Some(title.into()),
        subtitle: None,
        children: vec![SduiWidget::Text(WidgetText {
            text: body.into(),
            text_type: WidgetTextType::Body,
            align: TextAlign::Left,
            max_lines: None,
        })],
        actions: vec![],
    })
}

fn form_field(
    key: &str,
    label: &str,
    field_type: FormFieldType,
    required: bool,
    placeholder: Option<&str>,
    help_text: Option<&str>,
) -> WidgetFormField {
    WidgetFormField {
        key: key.into(),
        label: label.into(),
        field_type,
        required,
        placeholder: placeholder.map(Into::into),
        default_value: None,
        options: None,
        validation: None,
        width: None,
        help_text: help_text.map(Into::into),
        visible_if: None,
    }
}

fn link(label: &str, route: &str) -> AdminUiAction {
    AdminUiAction {
        label: label.into(),
        action_type: AdminUiActionType::Link,
        route: Some(route.into()),
        endpoint: None,
        icon: Some("0xe145".into()),
    }
}

/// `GET /v1/admin/ui/{page}` - SDUI page definitions for the issuer surface.
///
/// # Errors
///
/// Returns `403` when the caller holds no issuer read scope and `404` for an
/// unknown page route.
#[utoipa::path(
    get,
    path = "/v1/admin/ui/{page}",
    params(("page" = String, Path, description = "Admin UI page route")),
    responses(
        (status = 200, description = "SDUI page definition", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks chain8:issuer:requests:read"),
        (status = 404, description = "Unknown page")
    ),
    security(("chain8:issuer:requests:read" = [])),
    tag = "admin-ui"
)]
pub async fn get_admin_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(page): Path<String>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let _ = authorize_any(&state, &headers, READ_SCOPES).await?;
    // The route is a wildcard (`/v1/admin/ui/{*page}`) so nested page routes
    // such as `mints/new` resolve; the capture carries a leading slash.
    let page = page.trim_start_matches('/');
    let Some(def) = page_definition(page) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("Unknown admin UI page: {page}"),
        ));
    };
    Ok(Json(AdminUiResponse::page(def)))
}

/// Resolve one admin page definition, or `None` for an unknown route.
///
/// Pure: no state, no authentication. The handler authorizes and then calls
/// this, and the contract test asserts every registered page resolves.
pub fn page_definition(page: &str) -> Option<AdminUiPage> {
    match page {
        "overview" => Some(
            AdminPage::new("Issuer Overview")
                .widget(card(
                    "Issuance and redemption",
                    "Chain8:Issuer records authority-signed mint and holder-signed redemption \
                 requests, projects a finalized burn into a claim, and tracks the payout \
                 until a settlement posting reconciles it. Redemption is at par with a fee \
                 within the asset's cap; a claim keeps its original three-business-day \
                 deadline across retries.",
                ))
                .widget(table(
                    vec![col("metric", "Metric", true), col("value", "Value", true)],
                    "/overview",
                    "No issuance activity yet.",
                    vec![],
                ))
                .build(),
        ),
        "requests" => Some(
            AdminPage::new("Requests")
                .action(link("New mint", "mints/new"))
                .action(link("New redemption", "redemptions/new"))
                .widget(card(
                    "Intake requests",
                    "Every mint and redemption request is stored once under its idempotency key. \
                 A repeat of the same key with the same body returns the original identity; \
                 a different body under the same key is a conflict.",
                ))
                .widget(table(
                    vec![
                        col("request_id", "Request", true),
                        col("kind", "Kind", true),
                        col("asset_id", "Asset", true),
                        col("actor_id", "Actor", true),
                        col("state", "State", true),
                        col("error_code", "Error", false),
                        col("created_at", "Created", true),
                    ],
                    "/requests",
                    "No requests recorded yet.",
                    vec![],
                ))
                .build(),
        ),
        "mints/new" => Some(
            AdminPage::new("Mint Request")
                .widget(card(
                    "Authority-signed mint",
                    "A mint increases supply against a reserve snapshot and a unique fiat \
                 funding posting. The same posting reference cannot be consumed twice, and \
                 a snapshot that predates the last close is refused.",
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![
                        form_field(
                            "asset_id",
                            "Asset id",
                            FormFieldType::Number,
                            true,
                            Some("e.g. 1"),
                            None,
                        ),
                        form_field(
                            "holder_id",
                            "Holder id",
                            FormFieldType::Number,
                            true,
                            Some("admitted holder account"),
                            None,
                        ),
                        form_field(
                            "environment_no",
                            "Environment number",
                            FormFieldType::Number,
                            true,
                            Some("protocol environment"),
                            None,
                        ),
                        form_field(
                            "posting_ref",
                            "Funding posting reference",
                            FormFieldType::Number,
                            true,
                            Some("bank posting reference"),
                            Some("Consumed once across every asset."),
                        ),
                        form_field(
                            "snapshot_version",
                            "Reserve snapshot version",
                            FormFieldType::Number,
                            true,
                            Some("current reserve snapshot version"),
                            None,
                        ),
                        form_field(
                            "units",
                            "Units",
                            FormFieldType::Number,
                            true,
                            Some("units to issue"),
                            None,
                        ),
                    ],
                    submit_endpoint: "/v1/admin/mints".into(),
                    submit_label: "Submit mint request".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "redemptions/new" => Some(
            AdminPage::new("Redemption Request")
                .widget(card(
                    "Holder-signed redemption",
                    "Redemption is at par, on request, with no minimum, within the asset's \
                 rule window. A fee above the asset's own fee cap is invalid at protocol \
                 validation, so a refused request creates no claim.",
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![
                        form_field(
                            "asset_id",
                            "Asset id",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "holder_id",
                            "Holder id",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "environment_no",
                            "Environment number",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "reference",
                            "Reference",
                            FormFieldType::Number,
                            true,
                            Some("burn reference"),
                            None,
                        ),
                        form_field(
                            "source",
                            "Source account",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "beneficiary",
                            "Beneficiary account",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "currency",
                            "Currency",
                            FormFieldType::Text,
                            true,
                            Some("three-letter code, e.g. CAD"),
                            None,
                        ),
                        form_field(
                            "minor",
                            "Gross amount (minor units)",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "fee",
                            "Fee (minor units)",
                            FormFieldType::Number,
                            true,
                            None,
                            Some("Must fit within the asset fee cap; a larger fee is refused."),
                        ),
                        form_field(
                            "due_day",
                            "Due day",
                            FormFieldType::Date,
                            true,
                            Some("YYYY-MM-DD"),
                            Some("The due day is the asset rule window after the request."),
                        ),
                    ],
                    submit_endpoint: "/v1/admin/redemptions".into(),
                    submit_label: "Submit redemption request".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "claims" => Some(
            AdminPage::new("Claims")
                .widget(card(
                    "Redemption claims",
                    "A claim moves requested to ready, ready to reconciling on dispatch, and \
                 reconciling to settled on a settlement posting. An unpaid outcome returns \
                 the claim to ready; a settled claim cannot reopen.",
                ))
                .widget(table(
                    vec![
                        col("claim_id", "Claim", true),
                        col("asset_id", "Asset", true),
                        col("holder_id", "Holder", true),
                        col("minor", "Gross", true),
                        col("currency", "Currency", true),
                        col("due_day", "Due day", true),
                        col("phase", "Phase", true),
                        col("payout_ref", "Payout ref", false),
                        col("settlement_ref", "Settlement ref", false),
                    ],
                    "/claims",
                    "No claims projected yet.",
                    vec![
                        row_action("Dispatch", "/v1/admin/claims/{id}/dispatch"),
                        row_action("Settle", "/v1/admin/claims/{id}/settle"),
                        row_action("Unpaid", "/v1/admin/claims/{id}/unpaid"),
                    ],
                ))
                .build(),
        ),
        "funding" => Some(
            AdminPage::new("Funding")
                .widget(card(
                    "Fiat funding references",
                    "A funding record binds a bank posting reference to an asset. Only a \
                 verified funding reference authorizes a mint.",
                ))
                .widget(table(
                    vec![
                        col("funding_id", "Funding", true),
                        col("asset_id", "Asset", true),
                        col("reference", "Reference", true),
                        col("status", "Status", true),
                        col("posting_id", "Posting", false),
                        col("created_at", "Created", true),
                    ],
                    "/funding",
                    "No funding records yet.",
                    vec![],
                ))
                .build(),
        ),
        "limits" => Some(
            AdminPage::new("Daily Limits")
                .widget(card(
                    "Per-asset daily limits",
                    "A daily limit bounds issuance or redemption for one asset-day and records \
                 the reason and the disclosure reference behind it.",
                ))
                .widget(table(
                    vec![
                        col("asset_id", "Asset", true),
                        col("day", "Day", true),
                        col("limit_minor", "Limit (minor units)", true),
                        col("reason", "Reason", false),
                        col("active", "Active", true),
                    ],
                    "/limits",
                    "No daily limit recorded yet.",
                    vec![],
                ))
                .build(),
        ),
        "limits/new" => Some(
            AdminPage::new("Set Daily Limit")
                .widget(card(
                    "Daily limit",
                    "Set or update the limit for one asset-day. A later request for the same \
                 asset-day replaces the previous limit.",
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![
                        form_field(
                            "asset_id",
                            "Asset id",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "day",
                            "Day",
                            FormFieldType::Date,
                            true,
                            Some("YYYY-MM-DD"),
                            None,
                        ),
                        form_field(
                            "limit_minor",
                            "Limit (minor units)",
                            FormFieldType::Number,
                            true,
                            None,
                            None,
                        ),
                        form_field(
                            "reason",
                            "Reason",
                            FormFieldType::Text,
                            true,
                            Some("why the limit is set"),
                            None,
                        ),
                        form_field(
                            "disclosure_ref",
                            "Disclosure reference",
                            FormFieldType::Text,
                            false,
                            Some("UUID of the governing disclosure"),
                            None,
                        ),
                    ],
                    submit_endpoint: "/v1/admin/limits".into(),
                    submit_label: "Set limit".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "settings" => Some(
            AdminPage::new("Issuer Settings")
                .widget(card(
                    "Configuration",
                    "The issuer database and auth client come from the CHAIN8_ISSUER_* \
                 environment. Signing requests go to Sentin8:Keys by key reference; no \
                 private key is stored by this service.",
                ))
                .widget(table(
                    vec![col("key", "Setting", true), col("value", "Value", true)],
                    "/settings",
                    "No settings recorded.",
                    vec![],
                ))
                .build(),
        ),
        _ => None,
    }
}

/// `GET /v1/admin/overview` - issuance posture counters.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/overview",
    responses(
        (status = 200, description = "Issuer posture counters", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:issuer:requests:read")
    ),
    security(("chain8:issuer:requests:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let metrics: Vec<(&str, &str)> = vec![
        (
            "Mint requests",
            "SELECT count(*)::BIGINT FROM issuer.requests WHERE env_id = $1 AND kind = 'mint'",
        ),
        (
            "Redemption requests",
            "SELECT count(*)::BIGINT FROM issuer.requests WHERE env_id = $1 AND kind = 'redemption'",
        ),
        (
            "Open claims",
            "SELECT count(*)::BIGINT FROM issuer.claims WHERE env_id = $1 AND phase <> 'settled'",
        ),
        (
            "Claims reconciling",
            "SELECT count(*)::BIGINT FROM issuer.claims WHERE env_id = $1 AND phase = 'reconciling'",
        ),
        (
            "Claims settled",
            "SELECT count(*)::BIGINT FROM issuer.claims WHERE env_id = $1 AND phase = 'settled'",
        ),
        (
            "Verified funding",
            "SELECT count(*)::BIGINT FROM issuer.funding WHERE env_id = $1 AND status = 'verified'",
        ),
    ];
    let mut rows = Vec::with_capacity(metrics.len());
    for (metric, sql) in metrics {
        let value: i64 = sqlx::query_scalar(sql)
            .bind(env_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|_| db_err())?;
        rows.push(serde_json::json!({ "id": metric, "metric": metric, "value": value }));
    }
    conn.commit().await.map_err(|_| db_err())?;
    Ok(Json(serde_json::Value::Array(rows)))
}

/// `GET /v1/admin/requests` - intake requests.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/requests",
    responses(
        (status = 200, description = "Request rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:issuer:requests:read")
    ),
    security(("chain8:issuer:requests:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_requests(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT request_id, kind, asset_id, actor_id, state, error_code, created_at \
         FROM issuer.requests WHERE env_id = $1 \
         ORDER BY created_at DESC, request_id LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let request_id: Uuid = row.get("request_id");
            serde_json::json!({
                "id": request_id,
                "request_id": request_id,
                "kind": row.get::<String, _>("kind"),
                "asset_id": row.get::<i64, _>("asset_id"),
                "actor_id": row.get::<i64, _>("actor_id"),
                "state": row.get::<String, _>("state"),
                "error_code": row.get::<Option<String>, _>("error_code"),
                "created_at": row
                    .get::<chrono::DateTime<chrono::Utc>, _>("created_at")
                    .to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/claims` - redemption claims.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/claims",
    responses(
        (status = 200, description = "Claim rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:issuer:requests:read")
    ),
    security(("chain8:issuer:requests:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_claims(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT claim_id, asset_id, holder_id, minor, fee, currency, \
                to_char(due_day, 'YYYY-MM-DD') AS due_day, phase, payout_ref, settlement_ref \
         FROM issuer.claims WHERE env_id = $1 ORDER BY claim_id DESC LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let claim_id: i64 = row.get("claim_id");
            serde_json::json!({
                "id": claim_id,
                "claim_id": claim_id,
                "asset_id": row.get::<i64, _>("asset_id"),
                "holder_id": row.get::<i64, _>("holder_id"),
                "minor": row.get::<i64, _>("minor"),
                "fee": row.get::<i64, _>("fee"),
                "currency": row.get::<String, _>("currency"),
                "due_day": row.get::<String, _>("due_day"),
                "phase": row.get::<String, _>("phase"),
                "payout_ref": row.get::<Option<i64>, _>("payout_ref"),
                "settlement_ref": row.get::<Option<i64>, _>("settlement_ref"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/funding` - funding records.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/funding",
    responses(
        (status = 200, description = "Funding rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:issuer:requests:read")
    ),
    security(("chain8:issuer:requests:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_funding(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT funding_id, asset_id, reference, status, posting_id, created_at \
         FROM issuer.funding WHERE env_id = $1 ORDER BY created_at DESC LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let funding_id: Uuid = row.get("funding_id");
            serde_json::json!({
                "id": funding_id,
                "funding_id": funding_id,
                "asset_id": row.get::<i64, _>("asset_id"),
                "reference": row.get::<i64, _>("reference"),
                "status": row.get::<String, _>("status"),
                "posting_id": row.get::<Option<Uuid>, _>("posting_id"),
                "created_at": row
                    .get::<chrono::DateTime<chrono::Utc>, _>("created_at")
                    .to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/limits` - daily limits.
///
/// # Errors
///
/// Returns the caller's authorization or database failure.
#[utoipa::path(
    get,
    path = "/v1/admin/limits",
    responses(
        (status = 200, description = "Daily limit rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:issuer:requests:read")
    ),
    security(("chain8:issuer:requests:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_limits(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| db_err())?;
    let rows = sqlx::query(
        "SELECT asset_id, to_char(day, 'YYYY-MM-DD') AS day, limit_minor, reason, active \
         FROM issuer.daily_limits WHERE env_id = $1 ORDER BY day DESC, asset_id LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let asset_id: i64 = row.get("asset_id");
            let day: String = row.get("day");
            serde_json::json!({
                "id": format!("{asset_id}:{day}"),
                "asset_id": asset_id,
                "day": day,
                "limit_minor": row.get::<i64, _>("limit_minor"),
                "reason": row.get::<String, _>("reason"),
                "active": row.get::<bool, _>("active"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `POST /v1/admin/mints` - mint intake from the admin form.
///
/// # Errors
///
/// Returns a validation or authorization refusal; on success it submits the
/// request through the public intake handler and redirects to the requests list.
#[utoipa::path(
    post,
    path = "/v1/admin/mints",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Mint request accepted (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid mint fields"),
        (status = 403, description = "Caller lacks chain8:issuer:mints:write"),
        (status = 409, description = "Idempotency conflict")
    ),
    security(("chain8:issuer:mints:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_create_mint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let required = |field: &str| {
        int_value(&body[field]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("{field} must be an integer"),
            )
        })
    };
    let request = crate::handlers::MintRequest {
        asset_id: required("asset_id")?,
        holder_id: required("holder_id")?,
        environment_no: required("environment_no")?,
        posting_ref: required("posting_ref")?,
        snapshot_version: required("snapshot_version")?,
        units: required("units")?,
    };
    let mut forwarding = headers.clone();
    let key = text_value(&body["idempotency_key"]).unwrap_or_else(|| Uuid::new_v4().to_string());
    forwarding.insert(
        "idempotency-key",
        HeaderValue::from_str(&key).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "invalid idempotency key".to_string(),
            )
        })?,
    );
    let _ = crate::handlers::create_mint(State(state), forwarding, Json(request)).await?;
    Ok(Json(AdminUiResponse::redirect("requests")))
}

/// `POST /v1/admin/redemptions` - redemption intake from the admin form.
///
/// # Errors
///
/// Returns a validation or authorization refusal; on success it submits the
/// request through the public intake handler and redirects to the requests list.
#[utoipa::path(
    post,
    path = "/v1/admin/redemptions",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Redemption request accepted (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid redemption fields"),
        (status = 403, description = "Caller lacks chain8:issuer:redemptions:write"),
        (status = 409, description = "Idempotency conflict")
    ),
    security(("chain8:issuer:redemptions:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_create_redemption(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let required = |field: &str| {
        int_value(&body[field]).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("{field} must be an integer"),
            )
        })
    };
    let currency = text_value(&body["currency"])
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "currency is required".to_string()))?;
    let due_day = text_value(&body["due_day"])
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "due_day is required".to_string()))?;
    let request = crate::handlers::RedemptionRequest {
        asset_id: required("asset_id")?,
        holder_id: required("holder_id")?,
        environment_no: required("environment_no")?,
        reference: required("reference")?,
        source: required("source")?,
        beneficiary: required("beneficiary")?,
        currency,
        minor: required("minor")?,
        fee: required("fee")?,
        due_day,
    };
    let mut forwarding = headers.clone();
    let key = text_value(&body["idempotency_key"]).unwrap_or_else(|| Uuid::new_v4().to_string());
    forwarding.insert(
        "idempotency-key",
        HeaderValue::from_str(&key).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "invalid idempotency key".to_string(),
            )
        })?,
    );
    let _ = crate::handlers::create_redemption(State(state), forwarding, Json(request)).await?;
    Ok(Json(AdminUiResponse::redirect("requests")))
}

/// `POST /v1/admin/claims/{id}/dispatch` - dispatch a ready claim.
///
/// # Errors
///
/// Returns the public dispatch handler's refusal, or redirects to the claims list.
#[utoipa::path(
    post,
    path = "/v1/admin/claims/{id}/dispatch",
    params(("id" = i64, Path, description = "Claim identifier")),
    responses(
        (status = 200, description = "Claim dispatched (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks chain8:issuer:redemptions:write"),
        (status = 404, description = "Claim not found"),
        (status = 409, description = "Claim is not ready")
    ),
    security(("chain8:issuer:redemptions:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_dispatch_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let _ = crate::handlers::dispatch_claim(State(state), headers, Path(id)).await?;
    Ok(Json(AdminUiResponse::redirect("claims")))
}

/// `POST /v1/admin/claims/{id}/settle` - reconcile a claim as settled.
///
/// # Errors
///
/// Returns the public reconcile handler's refusal, or redirects to the claims list.
#[utoipa::path(
    post,
    path = "/v1/admin/claims/{id}/settle",
    params(("id" = i64, Path, description = "Claim identifier")),
    responses(
        (status = 200, description = "Claim settled (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks chain8:issuer:redemptions:write"),
        (status = 404, description = "Claim not found"),
        (status = 409, description = "Claim is not reconciling")
    ),
    security(("chain8:issuer:redemptions:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_settle_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let body = crate::handlers::ReconcileRequest {
        outcome: "settled".into(),
        posting_ref: None,
    };
    let _ = crate::handlers::reconcile_claim(State(state), headers, Path(id), Json(body)).await?;
    Ok(Json(AdminUiResponse::redirect("claims")))
}

/// `POST /v1/admin/claims/{id}/unpaid` - reconcile a claim as unpaid.
///
/// # Errors
///
/// Returns the public reconcile handler's refusal, or redirects to the claims list.
#[utoipa::path(
    post,
    path = "/v1/admin/claims/{id}/unpaid",
    params(("id" = i64, Path, description = "Claim identifier")),
    responses(
        (status = 200, description = "Claim returned to ready (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks chain8:issuer:redemptions:write"),
        (status = 404, description = "Claim not found"),
        (status = 409, description = "Claim is not reconciling")
    ),
    security(("chain8:issuer:redemptions:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_unpaid_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let body = crate::handlers::ReconcileRequest {
        outcome: "unpaid".into(),
        posting_ref: None,
    };
    let _ = crate::handlers::reconcile_claim(State(state), headers, Path(id), Json(body)).await?;
    Ok(Json(AdminUiResponse::redirect("claims")))
}

/// `POST /v1/admin/limits` - set a daily limit from the admin form.
///
/// # Errors
///
/// Returns a validation or authorization refusal, or redirects to the limits list.
#[utoipa::path(
    post,
    path = "/v1/admin/limits",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Daily limit set (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid limit fields"),
        (status = 403, description = "Caller lacks chain8:issuer:limits:write")
    ),
    security(("chain8:issuer:limits:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_set_limit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let asset_id = int_value(&body["asset_id"]).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "asset_id must be an integer".to_string(),
        )
    })?;
    let limit_minor = int_value(&body["limit_minor"]).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "limit_minor must be an integer".to_string(),
        )
    })?;
    let day = text_value(&body["day"])
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "day is required".to_string()))?;
    let reason = text_value(&body["reason"])
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "reason is required".to_string()))?;
    let disclosure_ref = text_value(&body["disclosure_ref"])
        .map(|value| Uuid::parse_str(&value))
        .transpose()
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "disclosure_ref must be a UUID".to_string(),
            )
        })?;
    let request = crate::handlers::LimitRequest {
        asset_id,
        day,
        limit_minor,
        reason,
        disclosure_ref,
    };
    let _ = crate::handlers::set_limit(State(state), headers, Json(request)).await?;
    Ok(Json(AdminUiResponse::redirect("limits")))
}

/// `GET /v1/admin/settings` - read-only issuer posture.
///
/// # Errors
///
/// Returns the caller's authorization refusal.
#[utoipa::path(
    get,
    path = "/v1/admin/settings",
    responses(
        (status = 200, description = "Issuer posture rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks chain8:issuer:requests:read")
    ),
    security(("chain8:issuer:requests:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, READ_SCOPES).await?;
    let rows = vec![
        serde_json::json!({
            "id": "environment",
            "key": "Environment",
            "value": a.env_id().to_string(),
        }),
        serde_json::json!({
            "id": "signing_boundary",
            "key": "Signing boundary",
            "value": "sentin8:keys (ML-DSA-65 by key reference)",
        }),
        serde_json::json!({
            "id": "private_keys",
            "key": "Private key storage",
            "value": "none - keys are resolved by reference from Sentin8:Keys",
        }),
    ];
    Ok(Json(serde_json::Value::Array(rows)))
}

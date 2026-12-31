// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Issuer
// SPDX-License-Identifier: Apache-2.0

//! Chain8:Issuer HTTP handlers - redemption and mint intake, request
//! inspection, claim state and daily-limit management.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::auth;
use crate::config::IssuerConfig;
use crate::policy::Engine;

/// Shared application state bound into the shell.
#[derive(Clone)]
pub struct AppState {
    /// Issuer configuration.
    pub config: Arc<IssuerConfig>,
    /// Capped PostgreSQL pool.
    pub pool: sqlx::PgPool,
    /// Shield policy engine - step 5 is the only gate.
    pub policy: Arc<Engine>,
    /// Certificate workload map for bearer-first fallback authentication.
    pub workload_registry: sentin8::auth::workload_registry::WorkloadMap,
}

/// Liveness payload returned by `GET /v1/health`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct HealthBuild {
    /// `ok` while the process is live.
    pub status: String,
    /// Service short name.
    pub service: String,
    /// Build identity.
    pub version: String,
    /// Build hash.
    pub build: String,
}

/// Durable intake response for a mint or redemption request.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RequestAccepted {
    /// Request identity used for retries and inspection.
    pub request_id: Uuid,
    /// Duplicate delivery of the same key and digest.
    pub replayed: bool,
}

/// Redemption request body.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RedemptionRequest {
    /// Asset identifier.
    pub asset_id: i64,
    /// Holder identifier.
    pub holder_id: i64,
    /// Protocol environment number.
    pub environment_no: i64,
    /// Claim reference.
    pub reference: i64,
    /// Source account.
    pub source: i64,
    /// Beneficiary account.
    pub beneficiary: i64,
    /// Reference currency code.
    pub currency: String,
    /// Gross amount in minor units.
    pub minor: i64,
    /// Fee in minor units.
    pub fee: i64,
    /// Deadline day in ISO format.
    pub due_day: String,
}

/// Mint request body.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct MintRequest {
    /// Asset identifier.
    pub asset_id: i64,
    /// Recipient holder.
    pub holder_id: i64,
    /// Protocol environment number.
    pub environment_no: i64,
    /// Funding posting reference.
    pub posting_ref: i64,
    /// Reserve snapshot version.
    pub snapshot_version: i64,
    /// Units to issue.
    pub units: i64,
}

/// Redemption claim view.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ClaimView {
    /// Claim identifier.
    pub claim_id: i64,
    /// Asset identifier.
    pub asset_id: i64,
    /// Holder identifier.
    pub holder_id: i64,
    /// Gross units.
    pub minor: i64,
    /// Fee units.
    pub fee: i64,
    /// Reference currency code.
    pub currency: String,
    /// The redemption basis the gross is denominated in.
    pub payout_basis: String,
    /// Due day.
    pub due_day: String,
    /// Current lifecycle phase.
    pub phase: String,
}

/// Daily limit view.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LimitView {
    /// Asset identifier.
    pub asset_id: i64,
    /// Day in ISO format.
    pub day: String,
    /// Active limit in minor units.
    pub limit_minor: i64,
    /// Recorded reason.
    pub reason: String,
    /// Whether the limit is active.
    pub active: bool,
}

/// Daily-limit set body.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct LimitRequest {
    /// Asset identifier.
    pub asset_id: i64,
    /// Day in ISO format.
    pub day: String,
    /// Limit in minor units.
    pub limit_minor: i64,
    /// Recorded reason.
    pub reason: String,
    /// Disclosure reference.
    pub disclosure_ref: Option<Uuid>,
}

/// Set transaction-local tenant context on the connection.
async fn set_tenant_context(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(conn)
        .await
        .map(|_| ())
}

/// Map a database failure to a sanitized HTTP 500.
/// Parse an ISO-8601 calendar day (`YYYY-MM-DD`) from a request field.
///
/// The SQL below binds the day to `$n::date`, so a malformed value reached
/// Postgres and surfaced as a 500 "database error" instead of a 400 naming the
/// field. Validate at the boundary and return the day in canonical form.
fn parse_day(field: &str, value: &str) -> Result<String, (StatusCode, String)> {
    chrono::NaiveDate::parse_from_str(value.trim(), "%Y-%m-%d")
        .map(|d| d.format("%Y-%m-%d").to_string())
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                format!("{field} must be a calendar day in YYYY-MM-DD form"),
            )
        })
}

fn err_db<E>(_: E) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
}

/// Default redemption basis when a projection omits it: at par.
fn default_payout_basis() -> String {
    "par".into()
}

/// Authorize one issuer action after identity verification.
async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    action: &str,
) -> Result<auth::AuthContext, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        headers,
        sentin8::shield::EvalTarget::new(action),
    )
    .await?;
    Ok(a)
}

/// Compute a hex SHA-256 digest without an extra dependency.
fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let value = Sha256::digest(bytes);
    let mut out = String::with_capacity(value.len() * 2);
    for byte in value {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Liveness probe for Captain.
#[utoipa::path(
    get,
    path = "/v1/health",
    responses((status = 200, description = "Liveness", body = HealthBuild)),
    tag = "meta"
)]
pub async fn health() -> Json<HealthBuild> {
    Json(HealthBuild {
        status: "ok".into(),
        service: "issuer".into(),
        version: sentin8::build_info::id(),
        build: sentin8::build_info::build_hash().to_string(),
    })
}

/// Accept a redemption request durably and return its request identity.
#[utoipa::path(
    post,
    path = "/v1/redemptions",
    request_body = RedemptionRequest,
    responses(
        (status = 202, description = "Accepted", body = RequestAccepted),
        (status = 409, description = "Conflicting replay"),
        (status = 403, description = "Missing chain8:issuer:redemptions:write")
    ),
    security(("chain8:issuer:redemptions:write" = [])),
    tag = "issuer"
)]
pub async fn create_redemption(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RedemptionRequest>,
) -> Result<(StatusCode, Json<RequestAccepted>), (StatusCode, String)> {
    let key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "idempotency-key required".into()))?
        .to_string();
    let a = authorize(&state, &headers, "chain8:issuer:redemptions:write").await?;
    let payload =
        serde_json::to_value(&body).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let digest = digest(payload.to_string().as_bytes());
    let request_id = Uuid::new_v4();
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let inserted = sqlx::query(
        "INSERT INTO issuer.requests          (env_id, request_id, idempotency_key, payload_digest, kind, asset_id, actor_id, payload)          VALUES ($1, $2, $3, decode($4, 'hex'), 'redemption', $5, $6, $7)          ON CONFLICT (env_id, kind, idempotency_key) DO NOTHING",
    )
    .bind(a.env_id())
    .bind(request_id)
    .bind(&key)
    .bind(&digest)
    .bind(body.asset_id)
    .bind(body.holder_id)
    .bind(&payload)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    if inserted.rows_affected() == 0 {
        let existing = sqlx::query(
            "SELECT request_id, encode(payload_digest, 'hex') AS digest FROM issuer.requests              WHERE env_id = $1 AND kind = 'redemption' AND idempotency_key = $2",
        )
        .bind(a.env_id())
        .bind(&key)
        .fetch_one(&mut *conn)
        .await
        .map_err(err_db)?;
        let stored: String = existing.get("digest");
        if stored != digest {
            return Err((
                StatusCode::CONFLICT,
                "idempotency key reused with different body".into(),
            ));
        }
        conn.commit().await.map_err(err_db)?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(RequestAccepted {
                request_id: existing.get("request_id"),
                replayed: true,
            }),
        ));
    }
    conn.commit().await.map_err(err_db)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(RequestAccepted {
            request_id,
            replayed: false,
        }),
    ))
}

/// Accept a mint request durably and return its request identity.
#[utoipa::path(
    post,
    path = "/v1/mints",
    request_body = MintRequest,
    responses(
        (status = 202, description = "Accepted", body = RequestAccepted),
        (status = 409, description = "Conflicting replay"),
        (status = 403, description = "Missing chain8:issuer:mints:write")
    ),
    security(("chain8:issuer:mints:write" = [])),
    tag = "issuer"
)]
pub async fn create_mint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<MintRequest>,
) -> Result<(StatusCode, Json<RequestAccepted>), (StatusCode, String)> {
    let key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "idempotency-key required".into()))?
        .to_string();
    let a = authorize(&state, &headers, "chain8:issuer:mints:write").await?;
    let payload =
        serde_json::to_value(&body).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let digest = digest(payload.to_string().as_bytes());
    let request_id = Uuid::new_v4();
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let inserted = sqlx::query(
        "INSERT INTO issuer.requests          (env_id, request_id, idempotency_key, payload_digest, kind, asset_id, actor_id, payload)          VALUES ($1, $2, $3, decode($4, 'hex'), 'mint', $5, $6, $7)          ON CONFLICT (env_id, kind, idempotency_key) DO NOTHING",
    )
    .bind(a.env_id())
    .bind(request_id)
    .bind(&key)
    .bind(&digest)
    .bind(body.asset_id)
    .bind(body.holder_id)
    .bind(&payload)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    if inserted.rows_affected() == 0 {
        let existing = sqlx::query(
            "SELECT request_id, encode(payload_digest, 'hex') AS digest FROM issuer.requests              WHERE env_id = $1 AND kind = 'mint' AND idempotency_key = $2",
        )
        .bind(a.env_id())
        .bind(&key)
        .fetch_one(&mut *conn)
        .await
        .map_err(err_db)?;
        let stored: String = existing.get("digest");
        if stored != digest {
            return Err((
                StatusCode::CONFLICT,
                "idempotency key reused with different body".into(),
            ));
        }
        conn.commit().await.map_err(err_db)?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(RequestAccepted {
                request_id: existing.get("request_id"),
                replayed: true,
            }),
        ));
    }
    conn.commit().await.map_err(err_db)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(RequestAccepted {
            request_id,
            replayed: false,
        }),
    ))
}

/// Read one durable issuer request by identity.
#[utoipa::path(
    get,
    path = "/v1/requests/{id}",
    params(("id" = Uuid, Path, description = "Request identifier")),
    responses(
        (status = 200, description = "Request record"),
        (status = 404, description = "Request not found"),
        (status = 403, description = "Missing chain8:issuer:requests:read")
    ),
    security(("chain8:issuer:requests:read" = [])),
    tag = "issuer"
)]
pub async fn get_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:issuer:requests:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "SELECT request_id, kind, asset_id, actor_id, payload, state, error_code          FROM issuer.requests WHERE env_id = $1 AND request_id = $2",
    )
    .bind(a.env_id())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "request not found".into()))?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "request_id": row.get::<Uuid, _>("request_id"),
        "kind": row.get::<String, _>("kind"),
        "asset_id": row.get::<i64, _>("asset_id"),
        "actor_id": row.get::<i64, _>("actor_id"),
        "payload": row.get::<serde_json::Value, _>("payload"),
        "state": row.get::<String, _>("state"),
        "error_code": row.get::<Option<String>, _>("error_code"),
    })))
}

/// Read one redemption claim.
#[utoipa::path(
    get,
    path = "/v1/claims/{id}",
    params(("id" = i64, Path, description = "Claim identifier")),
    responses(
        (status = 200, description = "Claim", body = ClaimView),
        (status = 404, description = "Claim not found"),
        (status = 403, description = "Missing chain8:issuer:requests:read")
    ),
    security(("chain8:issuer:requests:read" = [])),
    tag = "issuer"
)]
pub async fn get_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<ClaimView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:issuer:requests:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "SELECT claim_id, asset_id, holder_id, minor, fee, currency, payout_basis, to_char(due_day, 'YYYY-MM-DD') AS due_day, phase          FROM issuer.claims WHERE env_id = $1 AND claim_id = $2",
    )
    .bind(a.env_id())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "claim not found".into()))?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(ClaimView {
        claim_id: row.get("claim_id"),
        asset_id: row.get("asset_id"),
        holder_id: row.get("holder_id"),
        minor: row.get("minor"),
        fee: row.get("fee"),
        currency: row.get("currency"),
        payout_basis: row.get("payout_basis"),
        due_day: row.get("due_day"),
        phase: row.get("phase"),
    }))
}

/// Set or lift a daily redemption limit for an asset and day.
#[utoipa::path(
    post,
    path = "/v1/daily-limits",
    request_body = LimitRequest,
    responses(
        (status = 200, description = "Limit state", body = LimitView),
        (status = 403, description = "Missing chain8:issuer:limits:write")
    ),
    security(("chain8:issuer:limits:write" = [])),
    tag = "issuer"
)]
pub async fn set_limit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LimitRequest>,
) -> Result<Json<LimitView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:issuer:limits:write").await?;
    let day = parse_day("day", &body.day)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "INSERT INTO issuer.daily_limits (env_id, asset_id, day, limit_minor, reason, disclosure_ref)          VALUES ($1, $2, $3::date, $4, $5, $6)          ON CONFLICT (env_id, asset_id, day) DO UPDATE SET             limit_minor = EXCLUDED.limit_minor, reason = EXCLUDED.reason,             disclosure_ref = EXCLUDED.disclosure_ref          RETURNING asset_id, to_char(day, 'YYYY-MM-DD') AS day, limit_minor, reason, active",
    )
    .bind(a.env_id())
    .bind(body.asset_id)
    .bind(&day)
    .bind(body.limit_minor)
    .bind(&body.reason)
    .bind(body.disclosure_ref)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(LimitView {
        asset_id: row.get("asset_id"),
        day: row.get("day"),
        limit_minor: row.get("limit_minor"),
        reason: row.get("reason"),
        active: row.get("active"),
    }))
}

/// Burn projection input from a finalized node event.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BurnProjection {
    /// Claim identifier.
    pub claim_id: i64,
    /// Asset identifier.
    pub asset_id: i64,
    /// Holder identifier.
    pub holder_id: i64,
    /// Gross units burned.
    pub minor: i64,
    /// Fee units.
    pub fee: i64,
    /// Reference currency code of the asset.
    pub currency: String,
    /// Redemption basis: `par`, `nav`, `in_kind` or `none`.
    #[serde(default = "default_payout_basis")]
    pub payout_basis: String,
    /// Payout reference.
    pub payout_ref: i64,
    /// Deadline day.
    pub due_day: String,
}

/// Dispatch decision for a claim.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DispatchView {
    /// Claim identifier.
    pub claim_id: i64,
    /// Resulting phase.
    pub phase: String,
    /// Payout reference when dispatching.
    pub payout_ref: Option<i64>,
}

/// Reconcile request outcome.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ReconcileRequest {
    /// `unknown`, `unpaid` or `settled`.
    pub outcome: String,
    /// Settlement posting reference when settled.
    pub posting_ref: Option<i64>,
}

/// The declared redemption bases a claim projection may name
/// (`design/asset-types.md` section 2).
const PAYOUT_BASES: [&str; 4] = ["par", "nav", "in_kind", "none"];

/// Validate one claim projection body: fee within the gross, the reference
/// currency an uppercase code of at least three letters, and the payout basis
/// one of the declared redemption bases.
///
/// Pure, so the intake boundary is pinned without a database.
pub fn validate_projection(body: &BurnProjection) -> Result<(), (StatusCode, String)> {
    if body.fee < 0 || body.fee > body.minor {
        return Err((
            StatusCode::BAD_REQUEST,
            "fee must be between zero and the gross amount".into(),
        ));
    }
    if body.currency.len() < 3 || !body.currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "currency must be at least three uppercase letters".into(),
        ));
    }
    if !PAYOUT_BASES.contains(&body.payout_basis.as_str()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "payout_basis must be par, nav, in_kind or none".into(),
        ));
    }
    Ok(())
}

/// Project a finalized burn into a claim with its original deadline.
#[utoipa::path(
    post,
    path = "/v1/claims",
    request_body = BurnProjection,
    responses(
        (status = 202, description = "Claim projected", body = ClaimView),
        (status = 409, description = "Claim already exists with different terms"),
        (status = 403, description = "Missing chain8:issuer:redemptions:write")
    ),
    security(("chain8:issuer:redemptions:write" = [])),
    tag = "issuer"
)]
pub async fn project_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<BurnProjection>,
) -> Result<(StatusCode, Json<ClaimView>), (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:issuer:redemptions:write").await?;
    validate_projection(&body)?;
    let due_day = parse_day("due_day", &body.due_day)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let inserted = sqlx::query(
        "INSERT INTO issuer.claims \
         (env_id, claim_id, request_id, asset_id, holder_id, environment_no, reference, source, beneficiary, \
          currency, payout_basis, minor, fee, due_day, payout_ref, phase) \
         VALUES ($1, $2, gen_random_uuid(), $3, $4, 0, $2, $4, $4, $5, $6, $7, $8, $9::date, $10, 'ready') \
         ON CONFLICT (env_id, claim_id) DO NOTHING",
    )
    .bind(a.env_id())
    .bind(body.claim_id)
    .bind(body.asset_id)
    .bind(body.holder_id)
    .bind(&body.currency)
    .bind(&body.payout_basis)
    .bind(body.minor)
    .bind(body.fee)
    .bind(&due_day)
    .bind(body.payout_ref)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    let row = sqlx::query(
        "SELECT claim_id, asset_id, holder_id, minor, fee, currency, payout_basis, to_char(due_day, 'YYYY-MM-DD') AS due_day, phase \
         FROM issuer.claims WHERE env_id = $1 AND claim_id = $2",
    )
    .bind(a.env_id())
    .bind(body.claim_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    let phase: String = row.get("phase");
    if inserted.rows_affected() == 0
        && phase != "ready"
        && phase != "settled"
        && phase != "reconciling"
    {
        return Ok((
            StatusCode::ACCEPTED,
            Json(ClaimView {
                claim_id: row.get("claim_id"),
                asset_id: row.get("asset_id"),
                holder_id: row.get("holder_id"),
                minor: row.get("minor"),
                fee: row.get("fee"),
                currency: row.get("currency"),
                payout_basis: row.get("payout_basis"),
                due_day: row.get("due_day"),
                phase,
            }),
        ));
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(ClaimView {
            claim_id: row.get("claim_id"),
            asset_id: row.get("asset_id"),
            holder_id: row.get("holder_id"),
            minor: row.get("minor"),
            fee: row.get("fee"),
            currency: row.get("currency"),
            payout_basis: row.get("payout_basis"),
            due_day: row.get("due_day"),
            phase,
        }),
    ))
}

/// Move a ready claim to reconciling exactly once and return the payout terms.
#[utoipa::path(
    post,
    path = "/v1/claims/{id}/dispatch",
    params(("id" = i64, Path, description = "Claim identifier")),
    responses(
        (status = 200, description = "Dispatch decision", body = DispatchView),
        (status = 404, description = "Claim not found"),
        (status = 409, description = "Claim is not ready for dispatch"),
        (status = 403, description = "Missing chain8:issuer:redemptions:write")
    ),
    security(("chain8:issuer:redemptions:write" = [])),
    tag = "issuer"
)]
pub async fn dispatch_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<DispatchView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:issuer:redemptions:write").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "SELECT payout_ref, phase FROM issuer.claims \
         WHERE env_id = $1 AND claim_id = $2 FOR UPDATE",
    )
    .bind(a.env_id())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "claim not found".into()))?;
    let phase: String = row.get("phase");
    if phase != "ready" {
        return Err((StatusCode::CONFLICT, format!("claim is {phase}")));
    }
    sqlx::query(
        "UPDATE issuer.claims SET phase = 'reconciling', updated_at = now() \
         WHERE env_id = $1 AND claim_id = $2",
    )
    .bind(a.env_id())
    .bind(id)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(DispatchView {
        claim_id: id,
        phase: "reconciling".into(),
        payout_ref: Some(row.get("payout_ref")),
    }))
}

/// Apply an authoritative payout outcome to a reconciling claim.
#[utoipa::path(
    post,
    path = "/v1/claims/{id}/reconcile",
    params(("id" = i64, Path, description = "Claim identifier")),
    request_body = ReconcileRequest,
    responses(
        (status = 200, description = "Updated decision", body = DispatchView),
        (status = 404, description = "Claim not found"),
        (status = 403, description = "Missing chain8:issuer:redemptions:write")
    ),
    security(("chain8:issuer:redemptions:write" = [])),
    tag = "issuer"
)]
pub async fn reconcile_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<ReconcileRequest>,
) -> Result<Json<DispatchView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:issuer:redemptions:write").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "SELECT phase FROM issuer.claims WHERE env_id = $1 AND claim_id = $2 FOR UPDATE",
    )
    .bind(a.env_id())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "claim not found".into()))?;
    let phase: String = row.get("phase");
    if phase == "settled" {
        conn.commit().await.map_err(err_db)?;
        return Ok(Json(DispatchView {
            claim_id: id,
            phase,
            payout_ref: None,
        }));
    }
    if phase != "reconciling" {
        return Err((StatusCode::CONFLICT, format!("claim is {phase}")));
    }
    match body.outcome.as_str() {
        "settled" => {
            sqlx::query(
                "UPDATE issuer.claims SET phase = 'settled', settlement_ref = $3, updated_at = now() \
                 WHERE env_id = $1 AND claim_id = $2",
            )
            .bind(a.env_id())
            .bind(id)
            .bind(body.posting_ref)
            .execute(&mut *conn)
            .await
            .map_err(err_db)?;
            conn.commit().await.map_err(err_db)?;
            Ok(Json(DispatchView {
                claim_id: id,
                phase: "settled".into(),
                payout_ref: body.posting_ref,
            }))
        }
        "unpaid" => {
            sqlx::query(
                "UPDATE issuer.claims SET phase = 'ready', updated_at = now() \
                 WHERE env_id = $1 AND claim_id = $2",
            )
            .bind(a.env_id())
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(err_db)?;
            conn.commit().await.map_err(err_db)?;
            Ok(Json(DispatchView {
                claim_id: id,
                phase: "ready".into(),
                payout_ref: None,
            }))
        }
        _ => {
            conn.commit().await.map_err(err_db)?;
            Ok(Json(DispatchView {
                claim_id: id,
                phase: "reconciling".into(),
                payout_ref: None,
            }))
        }
    }
}

/// Funding evidence record returned to callers.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FundingView {
    /// Funding record identity.
    pub funding_id: Uuid,
    /// Asset identifier.
    pub asset_id: i64,
    /// Funding reference.
    pub reference: i64,
    /// Settlement posting reference when verified.
    pub posting_id: Option<Uuid>,
    /// `unverified`, `verified` or `rejected`.
    pub status: String,
}

/// Verify or reject a bank funding record.
#[utoipa::path(
    post,
    path = "/v1/funding",
    request_body = FundingView,
    responses(
        (status = 200, description = "Funding recorded", body = FundingView),
        (status = 403, description = "Missing chain8:issuer:mints:write")
    ),
    security(("chain8:issuer:mints:write" = [])),
    tag = "issuer"
)]
pub async fn record_funding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<FundingView>,
) -> Result<Json<FundingView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:issuer:mints:write").await?;
    let funding_id = if body.funding_id.is_nil() {
        Uuid::new_v4()
    } else {
        body.funding_id
    };
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "INSERT INTO issuer.funding (env_id, funding_id, asset_id, reference, posting_id, status) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (env_id, funding_id) DO UPDATE SET posting_id = EXCLUDED.posting_id, status = EXCLUDED.status \
         RETURNING funding_id, asset_id, reference, posting_id, status",
    )
    .bind(a.env_id())
    .bind(funding_id)
    .bind(body.asset_id)
    .bind(body.reference)
    .bind(body.posting_id)
    .bind(&body.status)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(FundingView {
        funding_id: row.get("funding_id"),
        asset_id: row.get("asset_id"),
        reference: row.get("reference"),
        posting_id: row.get("posting_id"),
        status: row.get("status"),
    }))
}

/// Mint receipt input.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct MintReceiptRequest {
    /// Asset identifier.
    pub asset_id: i64,
    /// Funding posting reference.
    pub posting_ref: i64,
    /// Committed block height.
    pub block_height: i64,
    /// Originating request identity.
    pub request_id: Uuid,
}

/// Record a mint receipt once for a funded posting.
#[utoipa::path(
    post,
    path = "/v1/mint-receipts",
    request_body = MintReceiptRequest,
    responses(
        (status = 200, description = "Receipt recorded"),
        (status = 403, description = "Missing chain8:issuer:mints:write")
    ),
    security(("chain8:issuer:mints:write" = [])),
    tag = "issuer"
)]
pub async fn record_mint_receipt(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<MintReceiptRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:issuer:mints:write").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let inserted = sqlx::query(
        "INSERT INTO issuer.mint_receipts (env_id, asset_id, posting_ref, block_height, request_id) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (env_id, asset_id, posting_ref) DO NOTHING",
    )
    .bind(a.env_id())
    .bind(body.asset_id)
    .bind(body.posting_ref)
    .bind(body.block_height)
    .bind(body.request_id)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "asset_id": body.asset_id,
        "posting_ref": body.posting_ref,
        "recorded": true,
        "replayed": inserted.rows_affected() == 0,
    })))
}

/// Read the current daily limit state for an asset-day.
#[utoipa::path(
    get,
    path = "/v1/daily-limits",
    params(("asset_id" = i64, Query, description = "Asset identifier"), ("day" = String, Query, description = "ISO day")),
    responses(
        (status = 200, description = "Limit state", body = LimitView),
        (status = 404, description = "No limit recorded"),
        (status = 403, description = "Missing chain8:issuer:requests:read")
    ),
    security(("chain8:issuer:requests:read" = [])),
    tag = "issuer"
)]
pub async fn get_limit(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<serde_json::Value>,
) -> Result<Json<LimitView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:issuer:requests:read").await?;
    let asset_id = query["asset_id"].as_i64().unwrap_or(0);
    let day = parse_day("day", query["day"].as_str().unwrap_or(""))?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "SELECT asset_id, to_char(day, 'YYYY-MM-DD') AS day, limit_minor, reason, active \
         FROM issuer.daily_limits WHERE env_id = $1 AND asset_id = $2 AND day = $3::date",
    )
    .bind(a.env_id())
    .bind(asset_id)
    .bind(&day)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "no limit recorded".to_string()))?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(LimitView {
        asset_id: row.get("asset_id"),
        day: row.get("day"),
        limit_minor: row.get("limit_minor"),
        reason: row.get("reason"),
        active: row.get("active"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_day_accepts_a_calendar_day() {
        assert_eq!(parse_day("day", "2026-12-29").unwrap(), "2026-12-29");
        assert_eq!(parse_day("day", " 2026-01-05 ").unwrap(), "2026-01-05");
    }

    #[test]
    fn parse_day_refuses_a_malformed_day_with_400() {
        for bad in ["not-a-day", "2026-13-01", "2026-02-30", "", "2026/12/29"] {
            let (status, message) = parse_day("day", bad).unwrap_err();
            assert_eq!(status, StatusCode::BAD_REQUEST, "for {bad:?}");
            assert!(
                message.contains("day must be a calendar day"),
                "message names the field: {message}"
            );
        }
    }

    fn projection() -> BurnProjection {
        BurnProjection {
            claim_id: 1,
            asset_id: 18,
            holder_id: 1,
            minor: 100,
            fee: 1,
            currency: "CAD".into(),
            payout_basis: "par".into(),
            payout_ref: 7,
            due_day: "2026-12-30".into(),
        }
    }

    #[test]
    fn a_claim_projection_accepts_every_declared_basis() {
        for basis in ["par", "nav", "in_kind", "none"] {
            assert!(
                validate_projection(&BurnProjection {
                    payout_basis: basis.into(),
                    ..projection()
                })
                .is_ok(),
                "basis {basis} is declared"
            );
        }
    }

    #[test]
    fn a_claim_projection_refuses_an_unknown_basis() {
        for basis in ["", "PAR", "spot", "par_value"] {
            let error = validate_projection(&BurnProjection {
                payout_basis: basis.into(),
                ..projection()
            })
            .unwrap_err();
            assert_eq!(error.0, StatusCode::BAD_REQUEST, "for {basis:?}");
            assert!(
                error.1.contains("payout_basis"),
                "names the field: {}",
                error.1
            );
        }
    }

    #[test]
    fn a_claim_projection_bounds_the_fee_against_the_gross() {
        for (minor, fee, ok) in [
            (100, 0, true),
            (100, 100, true),
            (100, 101, false),
            (100, -1, false),
        ] {
            let result = validate_projection(&BurnProjection {
                minor,
                fee,
                ..projection()
            });
            assert_eq!(result.is_ok(), ok, "minor {minor} fee {fee}");
        }
    }

    #[test]
    fn a_claim_projection_accepts_a_wider_reference_code() {
        for currency in ["CAD", "USDX", "CADX"] {
            assert!(
                validate_projection(&BurnProjection {
                    currency: currency.into(),
                    ..projection()
                })
                .is_ok(),
                "currency {currency} is an uppercase code"
            );
        }
        for currency in ["CA", "cad", "C4D", ""] {
            assert!(
                validate_projection(&BurnProjection {
                    currency: currency.into(),
                    ..projection()
                })
                .is_err(),
                "currency {currency:?} is refused"
            );
        }
    }
}

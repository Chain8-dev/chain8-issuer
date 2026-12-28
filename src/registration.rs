// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Issuer
// SPDX-License-Identifier: Apache-2.0

//! Service self-registration data for Chain8:Issuer.

use sentin8::registration::{
    AdminScope, AdminUi, AdminUiPage, ErrorCode, M2mGrant, PgRole, PolicySetDecl, Registration,
    SqlMigration,
};

const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "chain8:issuer:read,chain8:issuer:write",
    role: "chain8_issuer_service",
    bypass_rls: false,
    database: "chain8",
    cross_schema_grants: &[],
}];

const M2M_GRANTS: &[M2mGrant] = &[
    M2mGrant {
        workload: "chain8:issuer",
        scopes: &[
            "sentin8:bus:produce",
            "sentin8:bus:consume",
            "sentin8:stat:measure",
            "chain8:issuer:admin",
            "chain8:node:mints:write",
            "chain8:node:redemptions:write",
        ],
    },
    M2mGrant {
        workload: "issuer",
        scopes: &[
            "sentin8:bus:produce",
            "sentin8:bus:consume",
            "sentin8:stat:measure",
            "chain8:issuer:admin",
        ],
    },
    M2mGrant {
        workload: "issuer-audit",
        scopes: &["sentin8:sys:audit:write"],
    },
    M2mGrant {
        workload: "chain8:issuer-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "issuer-policy",
        scopes: &["sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "chain8-issuer-tls",
        scopes: &["sentin8:sys:instances:read"],
    },
];

const ADMIN_SCOPES: &[AdminScope] = &[
    AdminScope::Typed {
        role: "chain8:issuer:admin",
        scope: "chain8:issuer:mints:write",
    },
    AdminScope::Typed {
        role: "chain8:issuer:admin",
        scope: "chain8:issuer:redemptions:write",
    },
    AdminScope::Typed {
        role: "chain8:issuer:admin",
        scope: "chain8:issuer:requests:read",
    },
    AdminScope::Typed {
        role: "chain8:issuer:admin",
        scope: "chain8:issuer:limits:write",
    },
];

const SCOPE_MIRROR_POLICIES: &str = "permit(principal, action == Action::\"chain8:issuer:mints:write\", resource) when { principal.scopes.contains(\"chain8:issuer:mints:write\") };\npermit(principal, action == Action::\"chain8:issuer:mints:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:issuer:redemptions:write\", resource) when { principal.scopes.contains(\"chain8:issuer:redemptions:write\") };\npermit(principal, action == Action::\"chain8:issuer:redemptions:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:issuer:requests:read\", resource) when { principal.scopes.contains(\"chain8:issuer:requests:read\") };\npermit(principal, action == Action::\"chain8:issuer:requests:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:issuer:limits:write\", resource) when { principal.scopes.contains(\"chain8:issuer:limits:write\") };\npermit(principal, action == Action::\"chain8:issuer:limits:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n";

const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
    policy_set_name: "scope-mirror",
    description:
        "Action-granular scope permits for chain8:issuer over the live effective scope set.",
    policies: SCOPE_MIRROR_POLICIES,
    schema: None,
    mode: "enforced",
    default_enabled: true,
}];

const ERROR_CODES: &[ErrorCode] = &[ErrorCode {
    enum_name: "Conflict",
    error_code: "chain8.issuer.conflict",
    status_code: 409,
}];

const ADMIN_UI_PAGES: &[AdminUiPage] = &[
    AdminUiPage {
        route: "overview",
        label: "Overview",
        ui_endpoint: "/v1/admin/ui/overview",
        data_endpoint: "/v1/admin/overview",
        icon: "0xe1b1",
    },
    AdminUiPage {
        route: "requests",
        label: "Requests",
        ui_endpoint: "/v1/admin/ui/requests",
        data_endpoint: "/v1/admin/requests",
        icon: "0xe8a2",
    },
    AdminUiPage {
        route: "claims",
        label: "Claims",
        ui_endpoint: "/v1/admin/ui/claims",
        data_endpoint: "/v1/admin/claims",
        icon: "0xe8c8",
    },
    AdminUiPage {
        route: "funding",
        label: "Funding",
        ui_endpoint: "/v1/admin/ui/funding",
        data_endpoint: "/v1/admin/funding",
        icon: "0xe263",
    },
    AdminUiPage {
        route: "limits",
        label: "Daily Limits",
        ui_endpoint: "/v1/admin/ui/limits",
        data_endpoint: "/v1/admin/limits",
        icon: "0xe8b5",
    },
    AdminUiPage {
        route: "settings",
        label: "Settings",
        ui_endpoint: "/v1/admin/ui/settings",
        data_endpoint: "/v1/admin/settings",
        icon: "0xe57f",
    },
];

/// The admin UI page routes this service publishes (contract-test input).
#[allow(dead_code)]
pub fn admin_ui_pages() -> Vec<&'static str> {
    ADMIN_UI_PAGES.iter().map(|page| page.route).collect()
}

const SQL_1_INIT: &str = include_str!("../sql/init.sql");

/// Static service identity used by registration and drift tests.
#[allow(dead_code)]
pub fn service_info() -> (&'static str, &'static str, &'static str, &'static str) {
    (
        "chain8:issuer",
        "chain8-issuer",
        "/v1/health",
        "/openapi.json",
    )
}

/// Print the registration JSON for a requested section.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
    #[cfg(not(test))]
    let dump: fn() -> serde_json::Value = crate::OPENAPI_DUMP;
    #[cfg(test)]
    let dump: fn() -> serde_json::Value = || serde_json::Value::Null;

    let reg = Registration {
        service_type: "chain8:issuer",
        subdomain: "chain8-issuer",
        exposure: "internal",
        health_path: "/v1/health",
        admin_scopes: ADMIN_SCOPES,
        error_codes: ERROR_CODES,
        consent_providers: &[],
        consent_flows: &[],
        admin_ui: Some(AdminUi {
            label: "Issuer",
            icon: "0xe1b1",
            service_flag: "chain8:issuer",
            pages: ADMIN_UI_PAGES,
        }),
        sql_migrations: vec![SqlMigration {
            version: 1,
            name: "init",
            sql: SQL_1_INIT,
        }],
        pg_roles: PG_ROLES,
        policies: POLICIES,
        relations: &[],
        event_triggers: &[],
        schedules: &[],
        audit_findings: None,
        service_actions: None,
        m2m_grants: Some(M2M_GRANTS),
        openapi_url: "/openapi.json",
        openapi: dump,
    };
    sentin8::registration::print_registration(section, &reg, dump)
}

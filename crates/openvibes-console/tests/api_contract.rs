use openvibes_console::{
    AgentAlarmsView, AgentPage, AgentStatus, AgentView, AuthenticationLevel, AuthenticationMethod,
    CursorPage, CursorPagination, EffectiveCapability, FindingOrigin, FindingPage, FindingView,
    LoginRequest, LoginResponse, Permission, PermissionScope, PreauthResponse, SessionPrincipal,
    SessionResponse, Severity, openapi_json,
};

const SNAPSHOT: &str = include_str!("../../../docs/api/console-v1.openapi.json");

#[test]
fn generated_openapi_matches_the_committed_snapshot() {
    assert_eq!(openapi_json().unwrap(), SNAPSHOT);
}

/// The web console's permission catalogue and role templates are the Rust
/// ones. Regenerate with `export_openapi -- --permissions` and `-- --templates`.
#[test]
fn the_web_permission_catalogue_matches_the_rust_one() {
    assert_eq!(
        include_str!("../web/src/api/permissions.json").trim_end(),
        openvibes_console::catalogue_json()
    );
    assert_eq!(
        include_str!("../web/src/api/templates.json").trim_end(),
        openvibes_console::templates_json()
    );
}

#[test]
fn pagination_query_is_closed_and_bounded() {
    let default: CursorPagination = serde_json::from_str("{}").unwrap();
    assert_eq!(default.limit(), 50);
    assert!(serde_json::from_str::<CursorPagination>(r#"{"extra":true}"#).is_err());
    assert!(serde_json::from_str::<CursorPagination>(r#"{"limit":101}"#).is_err());
}

#[test]
fn local_auth_contract_is_closed_and_never_serializes_login_credentials() {
    let request: LoginRequest =
        serde_json::from_str(r#"{"username":"alice","password":"not echoed"}"#).unwrap();
    assert_eq!(request.username, "alice");
    assert!(
        serde_json::from_str::<LoginRequest>(r#"{"username":"alice","password":"x","admin":true}"#)
            .is_err()
    );
    let preauth = serde_json::to_value(PreauthResponse {
        csrf_token: "opaque-token".to_owned(),
    })
    .unwrap();
    assert_eq!(preauth, serde_json::json!({"csrf_token":"opaque-token"}));
    assert_eq!(
        serde_json::to_value(LoginResponse {
            authenticated: true,
            second_step: None,
        })
        .unwrap(),
        serde_json::json!({"authenticated":true})
    );
}

#[test]
fn session_and_page_dtos_have_stable_wire_names() {
    let session = SessionResponse {
        principal: SessionPrincipal {
            id: "user-1".to_owned(),
            display_name: "Console Admin".to_owned(),
            username: None,
            picture: None,
        },
        authentication_method: AuthenticationMethod::LocalPassword,
        authentication_level: AuthenticationLevel::SingleFactor,
        capabilities: vec![EffectiveCapability {
            permission: Permission::HostsRead,
            scope: PermissionScope::AssetGroups {
                asset_group_ids: vec!["group-1".to_owned()],
            },
        }],
        csrf_token: "x".repeat(32),
        idle_expires_at: "2026-09-23T12:30:00Z".to_owned(),
        absolute_expires_at: "2026-09-23T20:00:00Z".to_owned(),
        password_must_change: false,
    };
    let session = serde_json::to_value(session).unwrap();
    assert_eq!(session["authentication_method"], "local_password");
    assert_eq!(session["authentication_level"], "single_factor");
    assert_eq!(session["capabilities"][0]["permission"], "hosts.read");
    assert_eq!(session["capabilities"][0]["scope"]["kind"], "asset_groups");
    assert!(session["principal"].get("username").is_none());

    let page = CursorPage {
        items: vec!["agent-1"],
        next_cursor: Some("opaque".to_owned()),
        generated_at: "2026-09-23T12:00:00Z".to_owned(),
    };
    assert_eq!(
        serde_json::to_value(page).unwrap(),
        serde_json::json!({
            "items": ["agent-1"],
            "next_cursor": "opaque",
            "generated_at": "2026-09-23T12:00:00Z"
        })
    );
}

#[test]
fn read_model_dtos_have_stable_wire_names() {
    let agent = AgentView {
        id: "agent-1".to_owned(),
        hostname: Some("host.example.test".to_owned()),
        status: AgentStatus::Stale,
        enrolled_at: "2026-09-01T00:00:00Z".to_owned(),
        revoked_at: None,
        last_seen_at: Some("2026-09-23T12:00:00Z".to_owned()),
        scanner_version: Some("0.4.0".to_owned()),
        capabilities: vec!["findings".to_owned()],
        os_id: Some("fedora".to_owned()),
        os_version: Some("44".to_owned()),
        running_kernel: Some("6.17.4-300.fc44.x86_64".to_owned()),
        inventory_at: Some("2026-09-23T11:59:00Z".to_owned()),
        rule_sets: Vec::new(),
        rule_sets_at: None,
        alarms: Some(AgentAlarmsView {
            state: "off".to_owned(),
            source: None,
            reason: Some("audit_not_set_up".to_owned()),
            text: Some("this kernel has no BTF".to_owned()),
            fix: Some("make sure auditd runs, then run the command".to_owned()),
            command: Some("sudo /usr/libexec/openvibes-agent/audit-fallback".to_owned()),
            fault: true,
        }),
    };
    let agent_page = AgentPage {
        items: vec![agent],
        next_cursor: None,
        generated_at: "2026-09-23T12:00:00Z".to_owned(),
    };
    let agent_page = serde_json::to_value(agent_page).unwrap();
    assert_eq!(agent_page["items"][0]["status"], "stale");
    assert_eq!(agent_page["items"][0]["hostname"], "host.example.test");
    assert_eq!(agent_page["items"][0]["os_id"], "fedora");
    assert_eq!(agent_page["items"][0]["os_version"], "44");
    assert_eq!(
        agent_page["items"][0]["running_kernel"],
        "6.17.4-300.fc44.x86_64"
    );
    assert_eq!(
        agent_page["items"][0]["inventory_at"],
        "2026-09-23T11:59:00Z"
    );
    assert!(agent_page["next_cursor"].is_null());
    assert_eq!(
        agent_page["items"][0]["alarms"],
        serde_json::json!({
            "state": "off",
            "source": null,
            "reason": "audit_not_set_up",
            "text": "this kernel has no BTF",
            "fix": "make sure auditd runs, then run the command",
            "command": "sudo /usr/libexec/openvibes-agent/audit-fallback",
            "fault": true
        })
    );

    let finding_page = FindingPage {
        items: vec![FindingView {
            detection: None,
            id: "finding-1".to_owned(),
            agent_id: "agent-1".to_owned(),
            hostname: Some("host.example.test".to_owned()),
            rule_set_id: "baseline".to_owned(),
            rule_id: "OV-001".to_owned(),
            rule_version: 3,
            severity: Severity::Critical,
            confidence: 95,
            message: "Synthetic observation".to_owned(),
            evidence: vec!["process.name=sshd".to_owned()],
            scan_id: "scan-1".to_owned(),
            authenticated: true,
            origin: FindingOrigin::Online,
            first_observed_at: "2026-09-23T11:00:00Z".to_owned(),
            last_observed_at: "2026-09-23T12:00:00Z".to_owned(),
            received_at: "2026-09-23T12:00:01Z".to_owned(),
        }],
        next_cursor: Some("opaque".to_owned()),
        generated_at: "2026-09-23T12:00:00Z".to_owned(),
    };
    let finding_page = serde_json::to_value(finding_page).unwrap();
    assert_eq!(finding_page["items"][0]["severity"], "critical");
    assert_eq!(finding_page["items"][0]["rule_set_id"], "baseline");
    assert_eq!(finding_page["items"][0]["origin"], "online");
    assert_eq!(finding_page["items"][0]["confidence"], 95);
    assert_eq!(finding_page["items"][0]["authenticated"], true);
    assert_eq!(finding_page["next_cursor"], "opaque");
}

/// utoipa names a schema by its type's last path segment, so two types
/// with the same name collapse into one and the later silently wins (the
/// generated client then types one of them wrongly). Every registered
/// schema name must belong to one type, and each appears once.
#[test]
fn registered_schema_names_are_unique() {
    let source = include_str!("../src/http/openapi_schemas.rs");
    let start = source.find("components(schemas(").unwrap();
    let block = &source[start..];
    let block = &block[..block.find("\n)))]").unwrap()];
    let mut seen = std::collections::HashMap::new();
    for path in block
        .lines()
        .skip(1)
        .map(|l| l.trim().trim_end_matches(','))
    {
        let name = path.rsplit("::").next().unwrap();
        if let Some(other) = seen.insert(name, path) {
            panic!("schema {name} is registered twice: {other} and {path}");
        }
    }
    assert!(seen.len() > 100, "parsed {} schemas", seen.len());
}

/// A parameter "in": "path" must be a `{placeholder}` of its path; an
/// `IntoParams` query struct without `parameter_in = Query` lands there.
#[test]
fn path_parameters_are_placeholders_of_their_path() {
    let doc: serde_json::Value = serde_json::from_str(&openapi_json().unwrap()).unwrap();
    let mut wrong = Vec::new();
    for (path, methods) in doc["paths"].as_object().unwrap() {
        for (method, operation) in methods.as_object().unwrap() {
            for parameter in operation["parameters"].as_array().into_iter().flatten() {
                let name = parameter["name"].as_str().unwrap();
                if parameter["in"] == "path" && !path.contains(&format!("{{{name}}}")) {
                    wrong.push(format!("{method} {path} {name}"));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "query parameters declared in the path: {wrong:?}"
    );
}

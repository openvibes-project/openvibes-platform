use std::collections::HashMap;

use serde_json::{Value, json};

use super::required_for;

fn settings(required: &str, roles: &str) -> HashMap<String, Value> {
    HashMap::from([
        ("two_step.required".to_owned(), json!(required)),
        ("two_step.required_roles".to_owned(), json!(roles)),
    ])
}

#[test]
fn nobody_everyone_or_the_chosen_roles_and_never_single_sign_on() {
    let analyst = ["analyst".to_owned()];
    let admin = ["admin".to_owned(), "analyst".to_owned()];
    assert!(
        !required_for(&HashMap::new(), "password", &admin),
        "as shipped"
    );
    assert!(!required_for(
        &settings("nobody", "admin"),
        "password",
        &admin
    ));
    assert!(required_for(&settings("everyone", ""), "password", &[]));
    assert!(!required_for(&settings("everyone", ""), "sso", &admin));
    let chosen = settings("roles", "admin,soc_lead");
    assert!(required_for(&chosen, "password", &admin));
    assert!(!required_for(&chosen, "password", &analyst));
    assert!(!required_for(&settings("roles", ""), "password", &admin));
    // A role id is matched whole, not as part of another.
    assert!(!required_for(
        &settings("roles", "admin2"),
        "password",
        &admin
    ));
}

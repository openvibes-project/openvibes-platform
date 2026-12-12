//! The rule trust lines behind `agent command`'s output.

#[test]
fn a_trust_line_becomes_the_rules_argument() {
    let key = "baseline openvibes-1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
    let rules = super::rules_arg(key);
    assert_eq!(
        rules.as_deref(),
        Some("baseline,openvibes-1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    );
    // Anything that could break the shell line or the installer's check
    // is left out rather than quoted.
    for bad in [
        "baseline openvibes-1",
        "baseline openvibes-1 A B",
        "base line x y",
        "b;rm x A",
    ] {
        assert_eq!(super::rules_arg(bad), None, "{bad}");
    }
}

#[test]
fn site_rules_become_agent_toml_lines() {
    let key = "A".repeat(43);
    let trust = format!("site site.key {key}\nsite-alarms site.key {key}\n");
    let block = super::site_rules_block(&trust).unwrap();
    assert_eq!(
        block,
        format!(
            "[[rule_sets]]\nid = \"site\"\ntrusted_keys = [{{ issuer_key_id = \"site.key\", public_key = \"{key}\" }}]\n\
             [[rule_sets]]\nid = \"site-alarms\"\ntrusted_keys = [{{ issuer_key_id = \"site.key\", public_key = \"{key}\" }}]\n"
        )
    );
    assert!(!block.contains("restricted"), "restricted by default");
    assert!(block.parse::<toml::Table>().is_ok(), "pastes as TOML");
    assert_eq!(
        super::site_rules_block(&format!("site site.key {key}\n")),
        None
    );
    assert_eq!(
        super::site_rules_block("site site.key \"x\nsite-alarms site.key y\n"),
        None
    );
}

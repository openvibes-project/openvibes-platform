use super::*;

const ED: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl lime@laptop";

fn root(test: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("ov-accounts-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let put = |p: &str, text: &str| {
        let p = root.join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    put(
        "etc/passwd",
        "root:x:0:0::/root:/bin/bash\nsshd:x:74:74::/:/sbin/nologin\n\
         lime:x:1000:1000::/home/lime:/bin/bash\nanna:x:1001:1001::/home/anna:/bin/bash\n\
         guest:x:1002:1002::/home/guest:/bin/bash\n\
         openvibes-drop:x:980:980::/upload:/sbin/nologin\nnas:x:979:980::/upload:/sbin/nologin\n",
    );
    put(
        "etc/group",
        "wheel:x:10:lime,anna,root\nopenvibes-drop:x:980:\n",
    );
    put(
        "etc/shadow",
        "lime:$6$abc:1::::::\nanna:!:1::::::\nroot:!:1::::::\n",
    );
    put(
        "home/lime/.ssh/authorized_keys",
        &format!("{ED}\n# a note\n"),
    );
    put(
        "etc/openvibes/drop-keys",
        &format!("# added 2026-12-05\n{ED}\n"),
    );
    put("etc/openvibes/upload-keys/nas", &format!("{ED}\n{ED}\n"));
    root
}

#[test]
fn administrators_then_upload_accounts() {
    let root = root("load");
    let all = load(&root);
    let names: Vec<(&str, &str)> = all
        .iter()
        .map(|a| (a.name.as_str(), a.kind.word()))
        .collect();
    assert_eq!(
        names,
        [
            ("anna", "admin"),
            ("lime", "admin"),
            ("nas", "upload"),
            ("openvibes-drop", "upload")
        ],
        "not root, guest or sshd"
    );
    assert_eq!(all[1].summary(), "administrator · password and 1 key");
    assert_eq!(all[0].summary(), "administrator · no key");
    assert_eq!(all[2].summary(), "upload · 2 keys");
    // The first version's drop account keeps its old keys file.
    assert_eq!(all[3].keys[0].added.as_deref(), Some("2026-12-05"));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_new_name_is_checked() {
    let root = root("name");
    assert!(check_name(&root, "nas-backup").is_ok());
    for bad in [
        "",
        "Nas",
        "1nas",
        "nas_backup",
        "nas backup",
        &"a".repeat(33),
    ] {
        assert!(check_name(&root, bad).is_err(), "{bad}");
    }
    assert!(check_name(&root, "sshd").unwrap_err().contains("already"));
    std::fs::remove_dir_all(&root).unwrap();
}

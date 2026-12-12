//! The account verbs against a scripted useradd, sshd and a temp root.
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use super::{AddArgs, KeyArgs, run_add, run_key, run_remove};
use crate::setup::fake::Fake;

const SSHD: &str = "/usr/sbin/sshd";
const DROP_IN: &str = "/etc/ssh/sshd_config.d/20-openvibes-drop.conf";
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl lime@laptop";
const OTHER: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGk3p2c3VtY2tzZXJ2ZXJrZXlleGFtcGxlb25seQ nas@nas01";
/// What `sshd -T -C user=…` prints once the drop-in is read.
const IN_FORCE: &str = "chrootdirectory /var/lib/openvibes-drop\nforcecommand internal-sftp -d /upload -u 0477 -P read\npasswordauthentication no\n";

fn append(root: &std::path::Path, file: &str, line: &str) {
    let path = root.join(file);
    let mut text = std::fs::read_to_string(&path).unwrap_or_default();
    text.push_str(line);
    std::fs::write(path, text).unwrap();
}

/// A person's uid this test can chown to: its own, or (as root) any.
fn person(root: &std::path::Path) -> u32 {
    let uid = std::fs::metadata(root).unwrap().uid();
    if uid >= 1000 { uid } else { 1500 }
}

/// An appliance with lime, its first administrator; useradd adds `admin`
/// to wheel and `upload` to the upload group, which groupadd makes.
fn host(test: &str, in_force: &str, admin: &'static str, upload: &'static str) -> Fake {
    let fake = Fake::new(test);
    let id = person(&fake.root);
    append(
        &fake.root,
        "etc/passwd",
        &format!("lime:x:{id}:{id}::/home/lime:/bin/bash\n"),
    );
    append(&fake.root, "etc/group", "wheel:x:10:lime\n");
    fake.file("/etc/shadow", "lime:$6$x:1::::::\n");
    fake.answer(&[SSHD, "-t"], 0, "");
    fake.answer(&[SSHD, "-T"], 0, in_force);
    fake.answer(&["/usr/bin/systemctl", "reload"], 0, "");
    fake.answer(&["/usr/sbin/userdel"], 0, "");
    fake.answer(&["/usr/sbin/groupdel"], 0, "");
    fake.answer(&["/usr/sbin/restorecon"], 0, "");
    let gid = std::fs::metadata(&fake.root).unwrap().gid();
    fake.effect(&["/usr/sbin/groupadd"], move |root| {
        append(root, "etc/group", &format!("openvibes-drop:x:{gid}:\n"))
    });
    fake.effect(&["/usr/sbin/useradd", "--create-home"], move |root| {
        append(
            root,
            "etc/passwd",
            &format!("{admin}:x:{id}:{id}::/home/{admin}:/bin/bash\n"),
        );
        let group = std::fs::read_to_string(root.join("etc/group")).unwrap();
        std::fs::write(
            root.join("etc/group"),
            group.replace("wheel:x:10:lime", &format!("wheel:x:10:lime,{admin}")),
        )
        .unwrap();
        std::fs::create_dir_all(root.join("home").join(admin)).unwrap();
    });
    fake.effect(&["/usr/sbin/useradd", "--system"], move |root| {
        append(
            root,
            "etc/passwd",
            &format!("{upload}:x:979:{gid}::/upload:/sbin/nologin\n"),
        );
    });
    fake
}

fn add(kind: &str, name: &str, key: &str) -> AddArgs {
    AddArgs {
        kind: kind.into(),
        name: name.into(),
        key: key.into(),
    }
}

fn mode(fake: &Fake, p: &str) -> u32 {
    std::fs::metadata(fake.root.join(p.trim_start_matches('/')))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

#[test]
fn an_administrator_gets_wheel_a_home_and_the_key_only() {
    let fake = host("acc-admin", IN_FORCE, "anna", "-");
    assert_eq!(
        run_add(&fake, &fake.root, &add("admin", "anna", KEY)),
        Ok("done\tadded".into())
    );
    let call = fake.call(&["/usr/sbin/useradd"]).join(" ");
    assert!(
        call.contains("--groups wheel") && !call.contains("--password"),
        "{call}"
    );
    let keys = fake.text("/home/anna/.ssh/authorized_keys");
    assert!(
        keys.starts_with("# added 20") && keys.ends_with(&format!("\n{KEY}\n")),
        "{keys}"
    );
    assert_eq!(mode(&fake, "/home/anna/.ssh"), 0o700);
    assert_eq!(mode(&fake, "/home/anna/.ssh/authorized_keys"), 0o600);
    assert!(fake.called(&["/usr/sbin/restorecon", "-RF", "/home/anna/.ssh"]));
    assert!(
        !fake.root.join(&DROP_IN[1..]).exists(),
        "no drop for an administrator"
    );
    // Taken names and bad keys stop before useradd.
    let before = fake.calls.borrow().len();
    assert!(
        run_add(&fake, &fake.root, &add("admin", "anna", KEY))
            .unwrap_err()
            .contains("already")
    );
    assert!(run_add(&fake, &fake.root, &add("admin", "bo", "ssh-ed25519 broken")).is_err());
    assert!(run_add(&fake, &fake.root, &add("root", "bo", KEY)).is_err());
    assert_eq!(fake.calls.borrow().len(), before);
}

#[test]
fn an_upload_account_turns_the_drop_on_and_moves_the_old_keys() {
    let fake = host("acc-upload", IN_FORCE, "-", "nas");
    // The first version's account and its keys.
    let gid = std::fs::metadata(&fake.root).unwrap().gid();
    append(
        &fake.root,
        "etc/passwd",
        &format!("openvibes-drop:x:980:{gid}::/upload:/sbin/nologin\n"),
    );
    append(
        &fake.root,
        "etc/group",
        &format!("openvibes-drop:x:{gid}:\n"),
    );
    fake.file(
        "/etc/openvibes/drop-keys",
        &format!("# added 2026-12-05\n{OTHER}\n"),
    );
    assert_eq!(
        run_add(&fake, &fake.root, &add("upload", "nas", KEY)),
        Ok("done\tadded".into())
    );
    assert!(!fake.called(&["/usr/sbin/groupadd"]), "the group was there");
    assert!(
        fake.call(&["/usr/sbin/useradd"])
            .join(" ")
            .contains("--gid openvibes-drop")
    );
    assert!(
        fake.text("/etc/openvibes/upload-keys/nas")
            .ends_with(&format!("{KEY}\n"))
    );
    assert_eq!(mode(&fake, "/etc/openvibes/upload-keys/nas"), 0o644);
    assert!(fake.text(DROP_IN).contains("Match Group openvibes-drop"));
    assert!(
        fake.text("/etc/openvibes/upload-keys/openvibes-drop")
            .contains(OTHER)
    );
    assert!(!fake.root.join("etc/openvibes/drop-keys").exists());
    assert_eq!(
        mode(&fake, "/var/lib/openvibes-drop/upload"),
        0o1730,
        "write, not list"
    );
    assert!(fake.called(&[SSHD, "-T", "-C", "user=nas,host=localhost,addr=127.0.0.1"]));
}

#[test]
fn a_drop_that_does_not_take_effect_leaves_no_account() {
    let fake = host(
        "acc-overridden",
        "forcecommand /usr/libexec/openvibes/appliance-ssh\n",
        "-",
        "nas",
    );
    let why = run_add(&fake, &fake.root, &add("upload", "nas", KEY)).unwrap_err();
    assert!(why.contains("overrides the drop"), "{why}");
    assert!(fake.called(&["/usr/sbin/groupadd", "--system", "openvibes-drop"]));
    assert!(fake.called(&["/usr/sbin/userdel", "--remove", "nas"]));
    assert!(!fake.root.join(&DROP_IN[1..]).exists());
    assert!(!fake.root.join("etc/openvibes/upload-keys/nas").exists());
}

#[test]
fn keys_come_and_go_one_at_a_time() {
    let fake = host("acc-keys", IN_FORCE, "anna", "-");
    run_add(&fake, &fake.root, &add("admin", "anna", KEY)).unwrap();
    let file = "/home/anna/.ssh/authorized_keys";
    // A line the page does not show stays.
    append(
        &fake.root,
        &file[1..],
        "from=\"10.0.0.1\" ssh-ed25519 AAAA x\n",
    );
    let key = |add: Option<&str>, remove: Option<&str>| KeyArgs {
        name: "anna".into(),
        add: add.map(Into::into),
        remove: remove.map(Into::into),
    };
    assert_eq!(
        run_key(&fake, &fake.root, &key(Some(OTHER), None)),
        Ok("done\tkeys".into())
    );
    assert!(
        run_key(&fake, &fake.root, &key(Some(OTHER), None))
            .unwrap_err()
            .contains("already")
    );
    run_key(&fake, &fake.root, &key(None, Some(KEY))).unwrap();
    let text = fake.text(file);
    assert!(
        !text.contains("lime@laptop") && text.contains("from=") && text.contains(OTHER),
        "{text}"
    );
    assert_eq!(text.matches("# added").count(), 1, "{text}");
    // anna has no password: her last key stays.
    let why = run_key(&fake, &fake.root, &key(None, Some(OTHER))).unwrap_err();
    assert!(why.contains("remove the account instead"), "{why}");
    assert!(
        run_key(
            &fake,
            &fake.root,
            &KeyArgs {
                name: "root".into(),
                add: Some(KEY.into()),
                remove: None
            }
        )
        .is_err()
    );
}

#[test]
fn removing_keeps_the_signed_in_and_last_administrator_and_ends_the_drop() {
    let fake = host("acc-remove", IN_FORCE, "anna", "nas");
    run_add(&fake, &fake.root, &add("upload", "nas", KEY)).unwrap();
    assert!(
        run_remove(&fake, &fake.root, "lime", Some("lime"))
            .unwrap_err()
            .contains("signed in")
    );
    assert!(
        run_remove(&fake, &fake.root, "lime", Some("anna"))
            .unwrap_err()
            .contains("last administrator")
    );
    assert!(run_remove(&fake, &fake.root, "root", None).is_err());
    assert!(run_remove(&fake, &fake.root, "sshd", None).is_err());
    fake.file(
        "/var/lib/openvibes-drop/upload/openvibes-appliance-update-0.3.3.tar",
        "x",
    );
    assert_eq!(
        run_remove(&fake, &fake.root, "nas", Some("lime")),
        Ok("done\tremoved".into())
    );
    assert!(fake.called(&["/usr/sbin/userdel", "nas"]));
    assert!(fake.called(&["/usr/sbin/groupdel", "openvibes-drop"]));
    for gone in [
        &DROP_IN[1..],
        "var/lib/openvibes-drop",
        "etc/openvibes/upload-keys",
    ] {
        assert!(!fake.root.join(gone).exists(), "{gone}");
    }
    run_add(&fake, &fake.root, &add("admin", "anna", KEY)).unwrap();
    assert!(run_remove(&fake, &fake.root, "anna", Some("lime")).is_ok());
    assert!(fake.called(&["/usr/sbin/userdel", "--remove", "anna"]));
}

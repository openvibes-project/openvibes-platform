//! `drop-set` against a scripted sshd, useradd and a temp root.
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use super::{SetArgs, run_set};
use crate::setup::fake::Fake;

const SSHD: &str = "/usr/sbin/sshd";
const DROP_IN: &str = "/etc/ssh/sshd_config.d/20-openvibes-drop.conf";
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl lime@laptop";
/// What `sshd -T -C user=openvibes-drop,…` prints once the drop-in is read.
const IN_FORCE: &str = "chrootdirectory /var/lib/openvibes-drop\nforcecommand internal-sftp -d /upload -u 0477 -P read\npasswordauthentication no\n";

fn on(keys: &[&str]) -> SetArgs {
    SetArgs {
        on: "yes".into(),
        keys: keys.iter().map(|k| (*k).to_owned()).collect(),
    }
}

/// An appliance whose useradd adds the account in the test's own group.
fn host(test: &str, in_force: &str) -> Fake {
    let fake = Fake::new(test);
    fake.answer(&[SSHD, "-t"], 0, "");
    fake.answer(&[SSHD, "-T"], 0, in_force);
    fake.answer(&["/usr/bin/systemctl", "reload"], 0, "");
    fake.answer(&["/usr/sbin/userdel"], 0, "");
    fake.effect(&["/usr/sbin/useradd"], |root| {
        let gid = std::fs::metadata(root).unwrap().gid();
        for (file, line) in [
            (
                "etc/passwd",
                format!("openvibes-drop:x:{gid}:{gid}::/upload:/sbin/nologin\n"),
            ),
            ("etc/group", format!("openvibes-drop:x:{gid}:\n")),
        ] {
            let mut text = std::fs::read_to_string(root.join(file)).unwrap();
            text.push_str(&line);
            std::fs::write(root.join(file), text).unwrap();
        }
    });
    fake
}

#[test]
fn on_makes_the_account_its_folder_keys_and_drop_in() {
    let fake = host("drop-on", IN_FORCE);
    assert_eq!(
        run_set(&fake, &fake.root, &on(&[KEY])),
        Ok("done\ton".into())
    );
    assert!(fake.called(&["/usr/sbin/useradd", "--system"]));
    assert!(
        fake.text(DROP_IN)
            .contains("ChrootDirectory /var/lib/openvibes-drop")
    );
    let keys = fake.text("/etc/openvibes/drop-keys");
    assert!(
        keys.starts_with("# added 20") && keys.ends_with(&format!("\n{KEY}\n")),
        "{keys}"
    );
    let mode = |p: &str| {
        std::fs::metadata(fake.root.join(p))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    };
    assert_eq!(
        mode("var/lib/openvibes-drop"),
        0o750,
        "its group passes, others nothing"
    );
    assert_eq!(
        mode("var/lib/openvibes-drop/upload"),
        0o730,
        "write, not list"
    );
    assert_eq!(mode("etc/openvibes/drop-keys"), 0o644);
    assert!(fake.called(&["/usr/bin/systemctl", "reload", "sshd.service"]));
    // Again with the account there: no second useradd.
    let before = fake.calls.borrow().len();
    run_set(&fake, &fake.root, &on(&[KEY])).unwrap();
    let added = fake.calls.borrow()[before..]
        .iter()
        .filter(|c| c[0] == "/usr/sbin/useradd")
        .count();
    assert_eq!(added, 0);
}

#[test]
fn a_drop_in_that_does_not_take_effect_changes_nothing() {
    let fake = host(
        "drop-overridden",
        "forcecommand /usr/libexec/openvibes/appliance-ssh\n",
    );
    let why = run_set(&fake, &fake.root, &on(&[KEY])).unwrap_err();
    assert!(why.contains("overrides the drop"), "{why}");
    assert!(!fake.root.join(&DROP_IN[1..]).exists());
    assert!(!fake.root.join("etc/openvibes/drop-keys").exists());
    assert!(!fake.called(&["/usr/bin/systemctl", "reload"]));
}

#[test]
fn keys_are_checked_and_required() {
    let fake = host("drop-keys", IN_FORCE);
    assert!(
        run_set(&fake, &fake.root, &on(&[]))
            .unwrap_err()
            .contains("Add a key first")
    );
    assert!(run_set(&fake, &fake.root, &on(&["ssh-ed25519 broken"])).is_err());
    assert!(fake.calls.borrow().is_empty(), "nothing ran");
}

#[test]
fn off_takes_everything_away_uploads_included() {
    let fake = host("drop-off", IN_FORCE);
    run_set(&fake, &fake.root, &on(&[KEY])).unwrap();
    fake.file(
        "/var/lib/openvibes-drop/upload/openvibes-appliance-update-0.3.3.tar",
        "x",
    );
    let off = SetArgs {
        on: "no".into(),
        keys: Vec::new(),
    };
    assert_eq!(run_set(&fake, &fake.root, &off), Ok("done\toff".into()));
    assert!(fake.called(&["/usr/sbin/userdel", "openvibes-drop"]));
    for gone in [
        &DROP_IN[1..],
        "var/lib/openvibes-drop",
        "etc/openvibes/drop-keys",
    ] {
        assert!(!fake.root.join(gone).exists(), "{gone}");
    }
}

#[test]
fn files_older_than_a_day_leave_the_drop() {
    let fake = Fake::new("drop-expire");
    let up = fake.root.join("var/lib/openvibes-drop/upload");
    std::fs::create_dir_all(&up).unwrap();
    for name in ["openvibes-appliance-update-0.3.3.tar", "half.part"] {
        let file = std::fs::File::create(up.join(name)).unwrap();
        // A time set back (as an uploader may) changes nothing: the inode's
        // change time counts.
        file.set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();
    }
    let now = std::time::SystemTime::now();
    assert!(super::expire(&fake.root, now).is_empty(), "just changed");
    let tomorrow = now + std::time::Duration::from_secs(25 * 3600);
    assert_eq!(
        super::expire(&fake.root, tomorrow),
        ["half.part", "openvibes-appliance-update-0.3.3.tar"]
    );
    assert!(super::expire(&fake.root.join("nowhere"), now).is_empty());
}

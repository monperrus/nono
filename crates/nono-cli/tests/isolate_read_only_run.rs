//! Runtime tests for `linux.isolate.read_only` (NEP-0004).
//!
//! Like `namespace_isolation_run.rs`, each test skips when the host cannot
//! create unprivileged user namespaces.

#![cfg(target_os = "linux")]

use nono_test_support::{Argv, Completed, NonoTest, Profile, nono_test};
use std::path::{Path, PathBuf};
use std::process::Command;

/// True (and logs) when nono refused because the host lacks namespace support.
fn host_unsupported(completed: &Completed) -> bool {
    let stderr = completed.stderr();
    let unsupported =
        stderr.contains("namespace isolation (") && stderr.contains("not available on this host");
    if unsupported {
        eprintln!("skipping: host cannot create unprivileged namespaces");
    }
    unsupported
}

/// A writable agent configuration directory with a protected file
/// (`settings.json`), a protected directory (`hooks`) and a protected file one
/// level down (`plugins/config.json`).
fn config_dir(t: &NonoTest) -> PathBuf {
    let conf = std::fs::canonicalize(t.root())
        .expect("canonical root")
        .join("conf");
    for dir in ["hooks", "plugins"] {
        std::fs::create_dir_all(conf.join(dir)).expect("mkdir");
    }
    for file in ["settings.json", "hooks/stop.sh", "plugins/config.json"] {
        std::fs::write(conf.join(file), b"original\n").expect("write");
    }
    conf
}

fn profile_json(conf: &Path, extra: &str, isolate: &str) -> String {
    let protected = ["settings.json", "hooks", "plugins/config.json"]
        .map(|name| format!("\"{}\"", conf.join(name).display()))
        .join(",");
    format!(
        r#"{{"meta":{{"name":"iso-read-only"}},"filesystem":{{"allow":["{}"]}}{extra},"linux":{{"isolate":{{"read_only":[{protected}]{isolate}}}}}}}"#,
        conf.display()
    )
}

fn run_in(t: &NonoTest, profile: &Profile, dir: &Path, script: &str) -> Completed {
    t.run()
        .profile(profile)
        .no_rollback()
        .launch_dir(dir)
        .env("PWD", dir)
        .exec(Argv::new("/bin/sh").arg("-c").arg(script))
}

/// Which of `probes` succeeded, in order.
fn probe(completed: &Completed, probes: &[&str]) -> Vec<(String, bool)> {
    let stdout = completed.stdout();
    probes
        .iter()
        .enumerate()
        .map(|(index, command)| {
            let ok = stdout.lines().any(|line| line == format!("{index} ok"));
            let refused = stdout.lines().any(|line| line == format!("{index} no"));
            assert!(ok != refused, "probe {index} ({command}) ran: {stdout}");
            (command.to_string(), ok)
        })
        .collect()
}

fn probe_script(probes: &[&str]) -> String {
    probes
        .iter()
        .enumerate()
        .map(|(index, command)| {
            format!("if ( {command} ) 2>/dev/null; then echo {index} ok; else echo {index} no; fi")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_originals(conf: &Path) {
    for file in ["settings.json", "hooks/stop.sh", "plugins/config.json"] {
        let content = std::fs::read_to_string(conf.join(file)).expect("protected file");
        assert_eq!(content, "original\n", "{file} is unchanged");
    }
    assert!(!conf.join("hooks/new.sh").exists(), "no new hook");
}

#[test]
fn protected_paths_are_read_only_in_a_writable_directory() {
    let t = nono_test!("iso-ro-basic");
    let conf = config_dir(&t);
    let profile = t.write_profile("iso-read-only", &profile_json(&conf, "", ""));
    let allowed = [
        "cat settings.json hooks/stop.sh plugins/config.json",
        "echo x > history",
        "echo x > history.tmp && mv history.tmp history",
        "echo x > plugins/cache && rm plugins/cache",
        "rm history",
    ];
    let refused = [
        "echo x >> settings.json",
        "echo x > new.json && mv -f new.json settings.json",
        "rm -f settings.json",
        "chmod 777 settings.json",
        "ln settings.json alias && echo x >> alias",
        "echo x >> hooks/stop.sh",
        "echo x > hooks/new.sh",
        "mv hooks hooks.old",
        "rm -rf hooks",
        // The parent of a protected path: moving it aside would leave its
        // name free for a replacement.
        "mv plugins plugins.old",
        "echo x >> plugins/config.json",
        "umount settings.json",
        "unshare -Um --propagation unchanged umount settings.json",
        // Another process's view of the same files.
        "echo x >> /proc/$PPID/root$PWD/settings.json",
    ];
    let completed = run_in(&t, &profile, &conf, &probe_script(&allowed));
    if host_unsupported(&completed) {
        return;
    }
    let completed = completed.assert_success("probes run");
    for (command, ok) in probe(&completed, &allowed) {
        assert!(ok, "must stay allowed: {command}");
    }
    let completed =
        run_in(&t, &profile, &conf, &probe_script(&refused)).assert_success("probes run");
    for (command, ok) in probe(&completed, &refused) {
        assert!(!ok, "must be refused: {command}");
    }
    assert_originals(&conf);
}

/// The same probes must succeed without `read_only`, or the test above proves
/// nothing about it.
#[test]
fn without_read_only_the_same_paths_are_writable() {
    let t = nono_test!("iso-ro-control");
    let conf = config_dir(&t);
    let json = format!(
        r#"{{"meta":{{"name":"iso-control"}},"filesystem":{{"allow":["{}"]}}}}"#,
        conf.display()
    );
    let profile = t.write_profile("iso-control", &json);
    let probes = [
        "echo x >> settings.json",
        "echo x > new.json && mv -f new.json settings.json",
        "echo x > hooks/new.sh",
        "mv plugins plugins.old",
    ];
    let completed =
        run_in(&t, &profile, &conf, &probe_script(&probes)).assert_success("probes run");
    for (command, ok) in probe(&completed, &probes) {
        assert!(ok, "allowed by the grant alone: {command}");
    }
}

#[test]
fn a_working_directory_inside_the_grant_does_not_bypass_it() {
    let t = nono_test!("iso-ro-cwd");
    let conf = config_dir(&t);
    let profile = t.write_profile("iso-read-only", &profile_json(&conf, "", ""));
    // `plugins` is pinned: a working directory entered before the bind would
    // still refer to the writable mount below it.
    for dir in ["plugins", "hooks"] {
        let probes = [
            "echo x >> config.json",
            "echo x >> stop.sh",
            "echo x >> ../settings.json",
        ];
        let completed = run_in(&t, &profile, &conf.join(dir), &probe_script(&probes));
        if host_unsupported(&completed) {
            return;
        }
        let completed = completed.assert_success("probes run");
        // Creating a file that is not protected is allowed in `plugins` only.
        for (command, ok) in probe(&completed, &probes) {
            let unprotected = dir == "plugins" && command.contains("stop.sh");
            assert_eq!(ok, unprotected, "from {dir}: {command}");
        }
    }
    assert_originals(&conf);
}

/// Tries each change in the working directory and prints `<name> done` or
/// `<name> refused`.
const CHANGES: &str = r#"
import os
def append(path): open(path, "a").write("x")
for name, change in [
    ("history", lambda: append("history")),
    ("settings", lambda: append("settings.json")),
    ("hook", lambda: append("hooks/new.sh")),
    ("parent", lambda: os.rename("plugins", "plugins.old")),
]:
    try: change(); print(name, "done")
    except OSError: print(name, "refused")
print("cwd", os.getcwd())
"#;

/// Mediated commands start outside the session's namespaces, so they must join
/// its mount namespace. A proxy-routed one joins its network namespace too.
#[test]
fn mediated_commands_are_bound_by_read_only() {
    let Some(py) = ["/usr/bin/python3", "/usr/local/bin/python3"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        eprintln!("skipping: no system python3 available");
        return;
    };
    let t = nono_test!("iso-ro-mediated");
    let policies = |network: &str| {
        format!(
            r#"{network},"command_policies":{{"commands":{{"change":{{"executable":"{py}","sandbox":{{"fs_read":["/usr","/lib64","/etc","/proc","."],"fs_write":["."]{network}}}}}}}}}"#
        )
    };
    let proxied = r#","network":{"allow_domain":["example.com"]}"#;
    let script = format!("change -c '{CHANGES}'");
    for (network, isolate) in [("", ""), (proxied, r#","network":true"#)] {
        let conf = config_dir(&t);
        let profile = t.write_profile(
            "iso-read-only",
            &profile_json(&conf, &policies(network), isolate),
        );
        let completed = run_in(&t, &profile, &conf, &script);
        if host_unsupported(&completed) {
            return;
        }
        if completed.stderr().contains("requires Landlock ABI V3+") {
            eprintln!("skipping: the kernel does not support command mediation");
            return;
        }
        let completed = completed.assert_success("the mediated command runs");
        let expected = format!(
            "history done\nsettings refused\nhook refused\nparent refused\ncwd {}\n",
            conf.display()
        );
        assert_eq!(completed.stdout(), expected, "isolate: {isolate}");
        assert_originals(&conf);
    }
    // The command's own policy does allow these changes.
    let conf = config_dir(&t);
    let control = t.write_profile(
        "iso-control",
        &format!(
            r#"{{"meta":{{"name":"iso-control"}},"filesystem":{{"allow":["{}"]}}{}}}"#,
            conf.display(),
            policies("")
        ),
    );
    run_in(&t, &control, &conf, &script)
        .assert_success("the mediated command runs")
        .assert_stdout_contains("history done")
        .assert_stdout_lacks("refused");
}

/// Start a long session, run `change` on the host once it is up, and return
/// how the session ended.
fn session_during(t: &NonoTest, conf: &Path, change: impl FnOnce()) -> Option<Completed> {
    session_running(t, conf, "touch started && exec sleep 5", change)
}

/// The same with `script`, which creates `started` once it is ready.
fn session_running(
    t: &NonoTest,
    conf: &Path,
    script: &str,
    change: impl FnOnce(),
) -> Option<Completed> {
    let profile = t.write_profile("iso-read-only", &profile_json(conf, "", ""));
    let marker = conf.join("started");
    let completed = std::thread::scope(|scope| {
        let run = scope.spawn(|| run_in(t, &profile, conf, script));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !marker.exists() && !run.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if marker.exists() {
            change();
        }
        run.join().expect("run thread")
    });
    if host_unsupported(&completed) {
        return None;
    }
    assert!(marker.exists(), "never started: {}", completed.stderr());
    Some(completed)
}

/// Replace `name` the way programs save their settings.
fn replace(conf: &Path, name: &str, content: &str) {
    std::fs::write(conf.join("tmp"), content).expect("write");
    std::fs::rename(conf.join("tmp"), conf.join(name)).expect("rename");
}

#[test]
fn a_file_replaced_on_the_host_is_protected_again() {
    let t = nono_test!("iso-ro-replaced");
    let conf = config_dir(&t);
    // Reads the new file, tries to change it, and says that it is still alive.
    let script = "touch started; until test -e go; do /bin/true; done; cat settings.json; \
        (echo x >> settings.json) 2>/dev/null && echo WRITTEN; \
        (echo x > own && mv own settings.json) 2>/dev/null && echo MOVED; \
        (rm -f settings.json) 2>/dev/null && echo REMOVED; \
        echo x > history && echo alive";
    let completed = session_running(&t, &conf, script, || {
        // Faster than one replacement can be handled, then one on its own.
        for n in 1..=200 {
            replace(&conf, "settings.json", &format!("new {n}\n"));
        }
        std::thread::sleep(std::time::Duration::from_millis(700));
        replace(&conf, "settings.json", "last\n");
        std::thread::sleep(std::time::Duration::from_millis(700));
        std::fs::write(conf.join("go"), b"").expect("write");
    });
    if let Some(completed) = completed {
        let completed = completed.assert_success("the session goes on");
        assert_eq!(completed.stdout(), "last\nalive\n");
        let content = std::fs::read_to_string(conf.join("settings.json")).expect("read");
        assert_eq!(content, "last\n");
    }
}

#[test]
fn a_session_that_holds_the_new_file_is_ended() {
    let t = nono_test!("iso-ro-held");
    // The host writes the new file next to the old one, where the session can
    // get hold of it before the rename.
    for hold in ["exec 3<>new", "exec 3<new", "ln new alias"] {
        let conf = config_dir(&t);
        std::fs::write(conf.join("new"), b"new\n").expect("write");
        let script = format!("{hold} && touch started && sleep 8");
        let completed = session_running(&t, &conf, &script, || {
            std::fs::rename(conf.join("new"), conf.join("settings.json")).expect("rename");
        });
        if let Some(completed) = completed {
            completed
                .assert_failure(hold)
                .assert_stderr_contains("it could still be written");
        }
        std::fs::remove_dir_all(&conf).expect("clean up");
    }
}

#[test]
fn a_deleted_file_or_replaced_directory_ends_the_session() {
    let t = nono_test!("iso-ro-gone");
    for directory in [false, true] {
        let conf = config_dir(&t);
        let name = if directory { "hooks" } else { "settings.json" };
        let completed = session_during(&t, &conf, || {
            if directory {
                std::fs::rename(conf.join("hooks"), conf.join("old")).expect("rename");
                std::fs::create_dir(conf.join("hooks")).expect("mkdir");
            } else {
                std::fs::remove_file(conf.join(name)).expect("remove");
            }
        });
        if let Some(completed) = completed {
            completed
                .assert_failure("the path is outside the read-only mount")
                .assert_stderr_contains(&format!("{name}, which linux.isolate.read_only protects"));
        }
        std::fs::remove_dir_all(&conf).expect("clean up");
    }
}

#[test]
fn editing_protected_content_on_the_host_keeps_the_session() {
    let t = nono_test!("iso-ro-edited");
    let conf = config_dir(&t);
    let completed = session_during(&t, &conf, || {
        // In place, and by replacement below a protected directory.
        std::fs::write(conf.join("settings.json"), b"new\n").expect("write");
        std::fs::write(conf.join("tmp"), b"new\n").expect("write");
        std::fs::rename(conf.join("tmp"), conf.join("hooks/stop.sh")).expect("rename");
    });
    if let Some(completed) = completed {
        completed.assert_success("the protection still covers the new content");
    }
}

#[test]
fn a_path_the_command_could_create_or_repoint_is_refused() {
    let t = nono_test!("iso-ro-invalid");
    let conf = config_dir(&t);
    std::os::unix::fs::symlink("settings.json", conf.join("link")).expect("symlink");
    for (name, expected) in [("missing", "does not exist"), ("link", "is a symlink")] {
        let json = format!(
            r#"{{"meta":{{"name":"iso-invalid"}},"filesystem":{{"allow":["{}"]}},"linux":{{"isolate":{{"read_only":["{}"]}}}}}}"#,
            conf.display(),
            conf.join(name).display()
        );
        let profile = t.write_profile("iso-invalid", &json);
        let completed = run_in(&t, &profile, &conf, "true");
        if host_unsupported(&completed) {
            return;
        }
        completed
            .assert_failure("the protection would not hold")
            .assert_stderr_contains(expected);
    }
}

#[test]
fn incompatible_settings_are_refused() {
    let t = nono_test!("iso-ro-conflicts");
    let conf = config_dir(&t);
    let policies = r#","command_policies":{"commands":{"mediated-sh":{"executable":"/bin/sh","sandbox":{"fs_read":["."]}}}}"#;
    for (extra, isolate, expected) in [
        (
            r#","security":{"capability_elevation":true}"#,
            "",
            "cannot be combined with capability elevation",
        ),
        (policies, r#","mounts":true"#, "command_policies"),
    ] {
        let profile = t.write_profile("iso-read-only", &profile_json(&conf, extra, isolate));
        run_in(&t, &profile, &conf, "true")
            .assert_failure("the protection would not hold")
            .assert_stderr_contains(expected);
    }
}

#[test]
fn read_only_composes_with_mounts() {
    let t = nono_test!("iso-ro-mounts");
    let conf = config_dir(&t);
    let profile = t.write_profile(
        "iso-read-only",
        &profile_json(&conf, "", r#","mounts":true"#),
    );
    let probes = [
        "echo x > history",
        "echo x >> settings.json",
        "mv plugins plugins.old",
    ];
    let completed = run_in(&t, &profile, &conf, &probe_script(&probes));
    if host_unsupported(&completed) {
        return;
    }
    let results = probe(&completed.assert_success("probes run"), &probes);
    assert_eq!(
        results.iter().map(|(_, ok)| *ok).collect::<Vec<_>>(),
        vec![true, false, false]
    );
    assert_originals(&conf);
}

#[test]
fn why_reports_protected_paths() {
    let t = nono_test!("iso-ro-why");
    let conf = config_dir(&t);
    let profile = t.root().join("why.json");
    std::fs::write(&profile, profile_json(&conf, "", "")).expect("write profile");
    for (path, op, denied) in [
        ("settings.json", "write", true),
        ("settings.json", "readwrite", true),
        ("settings.json", "read", false),
        ("hooks/new.sh", "write", true),
        ("history", "write", false),
    ] {
        for lexical in [false, true] {
            let mut why = Command::new(env!("CARGO_BIN_EXE_nono"));
            why.args(["why", "--json", "--op", op, "--profile"])
                .arg(&profile)
                .arg("--path")
                .arg(conf.join(path))
                .env("HOME", t.home());
            if lexical {
                why.arg("--lexical-profile-path");
            }
            let output = why.output().expect("run nono why");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(
                stdout.contains("isolation_read_only"),
                denied,
                "{op} {path} (lexical: {lexical}): {stdout} {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

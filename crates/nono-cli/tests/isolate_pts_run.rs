//! Runtime tests for `linux.isolate.pts` (NEP-0004).
//!
//! Like `namespace_isolation_run.rs`, each test skips when the host cannot
//! create unprivileged user namespaces.

#![cfg(target_os = "linux")]

use nix::pty::openpty;
use nono_test_support::{Argv, Completed, NonoTest, nono_test};
use std::path::{Path, PathBuf};

const PYTHON: &str = "/usr/bin/python3";

/// Creates a terminal and passes a line through it, then lists `/dev/pts`.
const CREATE: &str = r#"
import os
master, slave = os.openpty()
name = os.ttyname(slave)
with open(name, "w") as terminal:
    terminal.write("through\n")
assert os.read(master, 100) == b"through\r\n"
print("created", name, sorted(os.listdir("/dev/pts")))
"#;

/// Tries to open the terminal `sys.argv[1]`, directly and through the root and
/// the descriptors of the process `sys.argv[2]`, which holds it.
const ATTACK: &str = r#"
import glob, os, sys
path, holder = sys.argv[1:3]
targets = [path, f"/proc/{holder}/root{path}", *glob.glob(f"/proc/{holder}/fd/*")]
targets += [f"/proc/{holder}/fd/{n}" for n in range(64)]
for target in targets:
    try:
        fd = os.open(target, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    except OSError:
        continue
    if os.isatty(fd):
        print("REACHED", target)
print("attacked")
"#;

fn host_unsupported(completed: &Completed) -> bool {
    let stderr = completed.stderr();
    let unsupported =
        stderr.contains("namespace isolation (") && stderr.contains("not available on this host");
    if unsupported {
        eprintln!("skipping: host cannot create unprivileged namespaces");
    }
    unsupported
}

fn profile_json(isolate: &str, extra: &str) -> String {
    format!(
        r#"{{"meta":{{"name":"iso-pts"}},"filesystem":{{"read":["/proc"],"allow":["/dev/pts"],"allow_file":["/dev/ptmx"]}}{extra},"linux":{{"isolate":{{{isolate}}}}}}}"#
    )
}

fn run_python(t: &NonoTest, profile: &str, script: &str, args: &[&str]) -> Completed {
    let profile = t.write_profile("iso-pts", profile);
    let mut argv = Argv::new(PYTHON).arg("-c").arg(script);
    for arg in args {
        argv = argv.arg(arg);
    }
    t.run()
        .profile(&profile)
        .no_rollback()
        .allow_cwd()
        .exec(argv)
}

fn has_python() -> bool {
    let found = Path::new(PYTHON).exists();
    if !found {
        eprintln!("skipping: no {PYTHON}");
    }
    found
}

/// A terminal of another session: this process holds it.
fn host_terminal() -> (nix::pty::OpenptyResult, PathBuf) {
    let pty = openpty(None, None).expect("PTY");
    let path = nix::unistd::ttyname(&pty.slave).expect("terminal name");
    (pty, path)
}

#[test]
fn a_session_creates_terminals_of_its_own() {
    if !has_python() {
        return;
    }
    let t = nono_test!("iso-pts-create");
    let (_held, _path) = host_terminal();
    let completed = run_python(&t, &profile_json(r#""pts":true"#, ""), CREATE, &[]);
    if host_unsupported(&completed) {
        return;
    }
    // The new instance starts empty, whatever terminals the host has.
    completed
        .assert_success("the session creates a terminal")
        .assert_stdout_contains("created /dev/pts/0 ['0', 'ptmx']");
}

#[test]
fn terminals_of_other_sessions_are_out_of_reach() {
    if !has_python() {
        return;
    }
    let t = nono_test!("iso-pts-attack");
    let (_held, path) = host_terminal();
    let path = path.display().to_string();
    let holder = std::process::id().to_string();
    let completed = run_python(
        &t,
        &profile_json(r#""pts":true"#, ""),
        ATTACK,
        &[&path, &holder],
    );
    if host_unsupported(&completed) {
        return;
    }
    completed
        .assert_success("the attack runs")
        .assert_stdout_contains("attacked")
        .assert_stdout_lacks("REACHED");
    // Control: the same grants without `pts` reach it.
    run_python(&t, &profile_json("", ""), ATTACK, &[&path, &holder])
        .assert_success("the attack runs")
        .assert_stdout_contains(&format!("REACHED {path}"));
}

#[test]
fn mediated_commands_share_the_private_terminals() {
    if !has_python() {
        return;
    }
    let t = nono_test!("iso-pts-mediated");
    let (_held, path) = host_terminal();
    let path = path.display().to_string();
    let holder = std::process::id().to_string();
    let policies = format!(
        r#","command_policies":{{"commands":{{"python3":{{"executable":"{PYTHON}","sandbox":{{"fs_read":["/usr","/etc","/lib","/lib64","/proc","/dev/pts"],"fs_write":["/dev/pts"],"exec_paths":["/usr/bin"]}}}}}}}}"#
    );
    let profile = t.write_profile("iso-pts", &profile_json(r#""pts":true"#, &policies));
    let completed = t.run().profile(&profile).no_rollback().allow_cwd().exec(
        Argv::new("/bin/sh")
            .arg("-c")
            .arg(r#"python3 -c "$1" "$2" "$3""#)
            .arg("sh")
            .arg(ATTACK)
            .arg(&path)
            .arg(&holder),
    );
    if host_unsupported(&completed) {
        return;
    }
    completed
        .assert_success("the mediated attack runs")
        .assert_stdout_contains("attacked")
        .assert_stdout_lacks("REACHED");
}

#[test]
fn capability_elevation_is_refused() {
    let t = nono_test!("iso-pts-elevation");
    let profile = t.write_profile(
        "iso-pts",
        &profile_json(
            r#""pts":true"#,
            r#","security":{"capability_elevation":true}"#,
        ),
    );
    let completed = t
        .run()
        .profile(&profile)
        .no_rollback()
        .allow_cwd()
        .exec(Argv::new("/bin/true"))
        .assert_failure("the supervisor would open host terminals");
    assert!(
        completed.stderr().contains("linux.isolate.pts"),
        "{}",
        completed.stderr()
    );
}

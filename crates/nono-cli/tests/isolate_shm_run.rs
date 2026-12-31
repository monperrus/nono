//! Runtime tests for `linux.isolate.shm` (NEP-0004).
//!
//! Like `namespace_isolation_run.rs`, each test skips when the host cannot
//! create unprivileged user namespaces.

#![cfg(target_os = "linux")]

use nono_test_support::{Argv, Completed, NonoTest, nono_test};
use std::path::{Path, PathBuf};

const PYTHON: &str = "/usr/bin/python3";

/// Uses a process pool, whose locks are named semaphores, and a named shared
/// memory segment.
const POOL: &str = r#"
import multiprocessing, os
from multiprocessing import shared_memory
print("empty", os.listdir("/dev/shm"))
with multiprocessing.get_context("fork").Pool(2) as pool:
    print("pool", pool.map(abs, [-1, -2]))
segment = shared_memory.SharedMemory(create=True, size=16)
segment.buf[0] = 7
opened = shared_memory.SharedMemory(segment.name)
print("segment", opened.buf[0])
segment.unlink()
"#;

/// Looks for the host's file `sys.argv[1]`, directly and through the root of
/// the process `sys.argv[2]`, then creates `sys.argv[3]`.
const ATTACK: &str = r#"
import sys
path, holder, created = sys.argv[1:4]
for target in (path, f"/proc/{holder}/root{path}"):
    try:
        open(target).close()
    except OSError:
        continue
    print("REACHED", target)
open(created, "w").close()
print("attacked")
"#;

/// A file in the host's shared memory, and the name of one the session makes.
struct HostShm {
    held: PathBuf,
    created: PathBuf,
}

impl HostShm {
    fn new(name: &str) -> Self {
        let path = |kind| PathBuf::from(format!("/dev/shm/{name}-{kind}-{}", std::process::id()));
        let shm = Self {
            held: path("held"),
            created: path("created"),
        };
        std::fs::write(&shm.held, b"host").expect("the host has /dev/shm");
        shm
    }

    fn args(&self) -> [String; 3] {
        [
            self.held.display().to_string(),
            std::process::id().to_string(),
            self.created.display().to_string(),
        ]
    }
}

impl Drop for HostShm {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.held);
        let _ = std::fs::remove_file(&self.created);
    }
}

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
        r#"{{"meta":{{"name":"iso-shm"}},"filesystem":{{"read":["/proc"],"allow":["/dev/shm"]}}{extra},"linux":{{"isolate":{{{isolate}}}}}}}"#
    )
}

fn run(t: &NonoTest, profile: &str, argv: Argv) -> Completed {
    let profile = t.write_profile("iso-shm", profile);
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

#[test]
fn a_session_uses_shared_memory_of_its_own() {
    if !has_python() {
        return;
    }
    let t = nono_test!("iso-shm-pool");
    let _host = HostShm::new("nono-pool");
    let argv = Argv::new(PYTHON).arg("-c").arg(POOL);
    let completed = run(&t, &profile_json(r#""shm":true"#, ""), argv);
    if host_unsupported(&completed) {
        return;
    }
    completed
        .assert_success("the pool runs")
        .assert_stdout_contains("empty []")
        .assert_stdout_contains("pool [1, 2]")
        .assert_stdout_contains("segment 7");
}

#[test]
fn shared_memory_of_other_programs_is_out_of_reach() {
    if !has_python() {
        return;
    }
    let t = nono_test!("iso-shm-attack");
    let host = HostShm::new("nono-attack");
    let attack = || {
        host.args()
            .iter()
            .fold(Argv::new(PYTHON).arg("-c").arg(ATTACK), |argv, arg| {
                argv.arg(arg)
            })
    };
    let completed = run(&t, &profile_json(r#""shm":true"#, ""), attack());
    if host_unsupported(&completed) {
        return;
    }
    completed
        .assert_success("the attack runs")
        .assert_stdout_contains("attacked")
        .assert_stdout_lacks("REACHED");
    assert!(!host.created.exists(), "the session wrote the host's");
    // Control: the same grant without `shm` reaches it.
    run(&t, &profile_json("", ""), attack())
        .assert_success("the attack runs")
        .assert_stdout_contains(&format!("REACHED {}", host.held.display()));
    assert!(host.created.exists(), "the control writes the host's");
}

#[test]
fn mediated_commands_share_the_private_memory() {
    if !has_python() {
        return;
    }
    let t = nono_test!("iso-shm-mediated");
    let host = HostShm::new("nono-mediated");
    let policies = format!(
        r#","command_policies":{{"commands":{{"python3":{{"executable":"{PYTHON}","sandbox":{{"fs_read":["/usr","/etc","/lib","/lib64","/proc","/dev/shm"],"fs_write":["/dev/shm"],"exec_paths":["/usr/bin"]}}}}}}}}"#
    );
    // The session then finds what the command created.
    let script = r#"python3 -c "$@" && test -e "$4" && echo shared"#;
    let argv = host.args().iter().fold(
        Argv::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .arg("sh")
            .arg(ATTACK),
        |argv, arg| argv.arg(arg),
    );
    let completed = run(&t, &profile_json(r#""shm":true"#, &policies), argv);
    if host_unsupported(&completed) {
        return;
    }
    completed
        .assert_success("the mediated attack runs")
        .assert_stdout_contains("attacked")
        .assert_stdout_contains("shared")
        .assert_stdout_lacks("REACHED");
    assert!(!host.created.exists(), "the command wrote the host's");
}

#[test]
fn capability_elevation_is_refused() {
    let t = nono_test!("iso-shm-elevation");
    let profile = profile_json(
        r#""shm":true"#,
        r#","security":{"capability_elevation":true}"#,
    );
    let completed = run(&t, &profile, Argv::new("/bin/true"))
        .assert_failure("the supervisor would open the host's shared memory");
    assert!(
        completed.stderr().contains("linux.isolate.shm"),
        "{}",
        completed.stderr()
    );
}

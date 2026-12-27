//! Runtime tests for `command_policies.executable_trees`: programs that are
//! replaced or added outside the sandbox while a session runs.

#![cfg(target_os = "linux")]

use nono_test_support::{Argv, Completed, NonoTest, nono_test};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Runs the tool, waits for the update made outside, then runs it again, and
/// the one that the update added.
const SESSION: &str = r#"
"$1/tool"; echo "before=$?"
: > ready
while [ ! -e updated ]; do /usr/bin/sleep 0.05; done
"$1/tool"; echo "after=$?"
"$1/added"; echo "added=$?"
"#;

fn write_program(path: &Path, text: &str) {
    let new = path.with_extension("new");
    fs::write(&new, format!("#!/bin/sh\necho {text}\n")).expect("write");
    fs::set_permissions(&new, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::rename(&new, path).expect("rename");
}

fn private_dir(path: PathBuf) -> PathBuf {
    fs::create_dir_all(&path).expect("mkdir");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

struct Fixture {
    t: NonoTest,
    tools: PathBuf,
    guarded: PathBuf,
}

impl Fixture {
    fn new(t: NonoTest) -> Self {
        let tools = private_dir(t.root().join("tools"));
        write_program(&tools.join("tool"), "version-1");
        let guarded = private_dir(t.root().join("guarded")).join("guarded");
        write_program(&guarded, "guarded");
        Self { t, tools, guarded }
    }

    fn run(&self, field: &str, dir: &Path, script: &str) -> Completed {
        let profile = self.t.write_profile(
            "trees",
            &format!(
                r#"{{"meta":{{"name":"trees"}},"workdir":{{"access":"readwrite"}},"filesystem":{{"read":["{root}"]}},"command_policies":{{"{field}":["{dir}"],"commands":{{"guarded":{{"executable":"{guarded}","sandbox":{{}}}}}}}}}}"#,
                root = self.tools.display(),
                dir = dir.display(),
                guarded = self.guarded.display(),
            ),
        );
        self.t
            .run()
            .profile(&profile)
            .no_rollback()
            .allow_cwd()
            .exec(
                Argv::new("/bin/sh")
                    .arg("-c")
                    .arg(script)
                    .arg("sh")
                    .arg(&self.tools),
            )
    }

    /// Runs `SESSION` and updates the tools in the middle of it.
    fn run_with_update(&self, field: &str) -> Completed {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let start = Instant::now();
                while !self.t.workspace().join("ready").exists() {
                    if start.elapsed() > Duration::from_secs(30) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                write_program(&self.tools.join("tool"), "version-2");
                write_program(&self.tools.join("added"), "new-tool");
                fs::write(self.t.workspace().join("updated"), "").expect("signal");
            });
            self.run(field, &self.tools, SESSION)
        })
    }
}

#[test]
fn a_tree_runs_programs_replaced_and_added_during_the_session() {
    let f = Fixture::new(nono_test!("exec-trees"));
    f.run_with_update("executable_trees")
        .assert_success("the session ends normally")
        .assert_stdout_contains("version-1\nbefore=0")
        .assert_stdout_contains("version-2\nafter=0")
        .assert_stdout_contains("new-tool\nadded=0");
}

#[test]
fn executable_dirs_allow_only_the_files_of_the_start() {
    let f = Fixture::new(nono_test!("exec-dirs"));
    f.run_with_update("executable_dirs")
        .assert_success("the session ends normally")
        .assert_stdout_contains("version-1\nbefore=0")
        .assert_stdout_contains("after=126")
        .assert_stdout_contains("added=126");
}

#[test]
fn a_tree_with_a_policy_controlled_binary_is_refused() {
    let f = Fixture::new(nono_test!("exec-trees-controlled"));
    f.run(
        "executable_trees",
        f.guarded.parent().expect("parent"),
        "echo started",
    )
    .assert_failure("the tree would open a way around the policy")
    .assert_stderr_contains("policy-controlled binary")
    .assert_stdout_lacks("started");
}

#[test]
fn a_tree_that_the_session_can_write_is_refused() {
    let f = Fixture::new(nono_test!("exec-trees-writable"));
    f.run("executable_trees", f.t.workspace(), "echo started")
        .assert_failure("the session could add programs to it")
        .assert_stderr_contains("writable by the session")
        .assert_stdout_lacks("started");
}

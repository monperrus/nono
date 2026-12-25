//! Watch a sandbox's mount namespace for masks that the host removes
//! (NEP-0004, Phase 2).
//!
//! A mask is a mount on a host dentry. When a host process unlinks, renames
//! over, or removes that dentry, the kernel detaches every mount on it in
//! every mount namespace. A daemon or socket-unit restart therefore removes
//! the mask over its socket, and the recreated socket becomes reachable from
//! the sandbox. The same happens when the host unmounts and remounts a path
//! a mask covers, such as `/run/user/<uid>` at logout and login.
//!
//! A read-only path or a pinned directory is lost the same way: when the host
//! atomically replaces a protected file, the new file is outside the
//! read-only mount and the sandbox could write to it. Programs save their
//! settings that way, so [`MountMaskWatch::reprotect`] makes the new file
//! read-only in its turn.
//!
//! [`MountMaskWatch`] pins the sandbox's mount namespace, records which mounts
//! sit at or above each masked path once the masks are in place, and reports
//! when that set changes. The sandboxed process holds no capabilities in that
//! namespace, so only the host can change it. The caller decides what to do;
//! [`MountMaskWatch::terminate_sandbox`] kills every process in the sandbox's
//! user namespace and in any user namespace nested below it.

use super::linux_mount_mask::{PreparedMountMask, Replacement};
use crate::error::{NonoError, Result};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// `NS_GET_PARENT` from `linux/nsfs.h`: `_IO(0xb7, 0x2)`.
///
/// Typed as `libc::Ioctl` because the request type is `c_ulong` on glibc but
/// `c_int` on musl.
const NS_GET_PARENT: libc::Ioctl = 0xb702;
/// User namespaces nest at most 32 deep.
const MAX_USERNS_DEPTH: usize = 33;
/// How long to try to protect a file that keeps being replaced.
const REPROTECT_LIMIT: Duration = Duration::from_secs(2);
/// How long the sandbox may keep a file open that it opened before the file
/// was protected. A program that reloads its settings closes them at once.
const HANDLE_GRACE: Duration = Duration::from_secs(2);
const HANDLE_POLL: Duration = Duration::from_millis(20);
/// Rounds of scanning and killing before giving up on a forking sandbox.
const MAX_KILL_ROUNDS: usize = 64;

/// One mount, as identified by `/proc/<pid>/mountinfo`.
type MountKey = (u64, String);

/// Watches a sandbox's mount namespace for masks the host removes.
#[derive(Debug)]
pub struct MountMaskWatch {
    /// `/proc/<pid>/mountinfo` opened while the sandbox was still trusted.
    /// The open file keeps reading the namespace it was opened in, even if
    /// the process later enters another one.
    mountinfo: File,
    /// The sandbox's user namespace.
    userns: OwnedFd,
    /// The sandbox's mount namespace.
    mntns: OwnedFd,
    /// For each masked, read-only or pinned path, the mounts at or above it
    /// once the plan was applied.
    expected: Vec<Expected>,
}

#[derive(Debug)]
struct Expected {
    path: PathBuf,
    is_mask: bool,
    /// A read-only file, which can be protected again when it is replaced.
    is_file: bool,
    covering: BTreeSet<MountKey>,
    /// Those of `covering` that are mounted at exactly `path`.
    own: BTreeSet<MountKey>,
}

impl MountMaskWatch {
    /// Pin the mount and user namespaces of `pid` and record the mounts that
    /// cover each path `plan` masks, makes read-only or pins.
    ///
    /// Call it after the child has applied `plan` and before it runs any
    /// untrusted code, so the recorded state is the one nono created.
    ///
    /// # Errors
    ///
    /// Returns an error if the namespaces cannot be opened, the mount table
    /// cannot be read, or one of those paths has no mount in it.
    pub fn attach(pid: libc::pid_t, plan: &PreparedMountMask) -> Result<Self> {
        let mut mountinfo = File::open(format!("/proc/{pid}/mountinfo")).map_err(|error| {
            NonoError::SandboxInit(format!("cannot open the sandbox mount table: {error}"))
        })?;
        let userns: OwnedFd = File::open(format!("/proc/{pid}/ns/user"))
            .map_err(|error| {
                NonoError::SandboxInit(format!("cannot open the sandbox user namespace: {error}"))
            })?
            .into();
        let mntns: OwnedFd = File::open(format!("/proc/{pid}/ns/mnt"))
            .map_err(|error| {
                NonoError::SandboxInit(format!("cannot open the sandbox mount namespace: {error}"))
            })?
            .into();
        let table = read_table(&mut mountinfo)?;
        let mut expected = Vec::new();
        for (path, is_mask) in plan.boundary_paths() {
            let covering = covering_mounts(&table, path);
            // The plan put a mount at exactly this path.
            let own = mounts_at(&table, path);
            if own.is_empty() {
                return Err(NonoError::SandboxInit(format!(
                    "the mount over {} is not in the sandbox mount table",
                    path.display()
                )));
            }
            expected.push(Expected {
                path: path.to_path_buf(),
                is_mask,
                is_file: plan.is_read_only_file(path),
                covering,
                own,
            });
        }
        Ok(Self {
            mountinfo,
            userns,
            mntns,
            expected,
        })
    }

    /// The descriptor to poll: it reports `POLLPRI` when the namespace's
    /// mount table changes.
    #[must_use]
    pub fn poll_fd(&self) -> RawFd {
        self.mountinfo.as_raw_fd()
    }

    /// Wait up to `timeout_ms` for the mount table to change.
    ///
    /// # Errors
    ///
    /// Returns an error if `poll(2)` fails for a reason other than a signal.
    pub fn wait(&self, timeout_ms: i32) -> Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.poll_fd(),
            events: libc::POLLPRI,
            revents: 0,
        };
        // SAFETY: `pfd` is a live stack value and the count is 1.
        let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(NonoError::SandboxInit(format!(
                "cannot watch the sandbox mount table: {error}"
            )));
        }
        Ok(ready > 0)
    }

    /// Re-read the mount table and return the first masked, read-only or
    /// pinned path whose covering mounts changed since
    /// [`attach`](Self::attach), or `None`.
    ///
    /// # Errors
    ///
    /// Returns an error if the mount table cannot be read. Callers should
    /// treat that as a lost mask.
    pub fn removed_mask(&mut self) -> Result<Option<PathBuf>> {
        let table = read_table(&mut self.mountinfo)?;
        Ok(self
            .expected
            .iter()
            .find(|entry| covering_mounts(&table, &entry.path) != entry.covering)
            .map(|entry| entry.path.clone()))
    }

    /// Whether the watched `path` is masked, rather than read-only or pinned.
    #[must_use]
    pub fn is_mask(&self, path: &Path) -> bool {
        self.expected
            .iter()
            .any(|entry| entry.path == path && entry.is_mask)
    }

    /// Make the file that replaced the read-only file `path` read-only in its
    /// turn, and return whether `path` is protected again.
    ///
    /// `false` means that the caller must end the session: `path` is no
    /// read-only file, no longer exists or is another type of file, another
    /// mount changed too, or the sandbox can still write to the new file. It
    /// can when it opened the file, or made a hard link to it, before the file
    /// was protected; the program that replaced it may have written it in a
    /// directory that is writable in the sandbox.
    ///
    /// What the sandbox wrote to the new file before that is not detected, and
    /// neither is an `O_PATH` descriptor that is in flight in a Unix socket.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be protected or the sandbox cannot
    /// be inspected. Callers must then end the session too.
    pub fn reprotect(&mut self, path: &Path) -> Result<bool> {
        let Some(index) = self
            .expected
            .iter()
            .position(|entry| entry.path == path && entry.is_file)
        else {
            return Ok(false);
        };
        let deadline = Instant::now() + REPROTECT_LIMIT;
        while Instant::now() < deadline {
            let replacement = Replacement::inspect(path)?;
            match protect_in(&self.userns, &self.mntns, &replacement)? {
                0 => {}
                // Replaced again since it was inspected.
                libc::ESTALE | libc::ENOENT => continue,
                errno => {
                    return Err(NonoError::SandboxInit(format!(
                        "cannot make the new {} read-only: {}",
                        path.display(),
                        std::io::Error::from_raw_os_error(errno)
                    )));
                }
            }
            let table = read_table(&mut self.mountinfo)?;
            let own = mounts_at(&table, path);
            let covering = covering_mounts(&table, path);
            let entry = &mut self.expected[index];
            let above = |all: &BTreeSet<MountKey>, own: &BTreeSet<MountKey>| {
                all.difference(own).cloned().collect::<BTreeSet<_>>()
            };
            if above(&covering, &own) != above(&entry.covering, &entry.own) {
                return Ok(false);
            }
            // Replaced again since it was protected.
            let Some((mount_id, _)) = own.iter().next().filter(|_| own.len() == 1) else {
                continue;
            };
            let mount_id = *mount_id;
            entry.covering = covering;
            entry.own = own;
            return self.no_handle_remains(index, replacement.id(), mount_id);
        }
        Err(NonoError::SandboxInit(format!(
            "{} keeps being replaced",
            path.display()
        )))
    }

    /// Whether the mount of the entry at `index` is gone since it was recorded.
    fn detached(&mut self, index: usize) -> Result<bool> {
        // The table is read only after a change: this runs for each process.
        if !self.wait(0)? {
            return Ok(false);
        }
        let table = read_table(&mut self.mountinfo)?;
        let entry = &self.expected[index];
        Ok(mounts_at(&table, &entry.path) != entry.own)
    }

    /// Wait until no sandboxed process holds the file `id` other than through
    /// the mount `mount_id`, and the file has no other name. Stops early when
    /// the file is replaced again: it is then no longer the protected one, and
    /// the next [`removed_mask`](Self::removed_mask) reports the new one.
    fn no_handle_remains(&mut self, index: usize, id: (u64, u64), mount_id: u64) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;
        let path = self.expected[index].path.clone();
        let sandbox = identity(self.userns.as_raw_fd())?;
        let deadline = Instant::now() + HANDLE_GRACE;
        loop {
            let other_name = match std::fs::symlink_metadata(&path) {
                Ok(now) => (now.dev(), now.ino()) == id && now.nlink() > 1,
                // Gone already: the next check of the mounts reports it.
                Err(_) => false,
            };
            let mut replaced = false;
            let held = sandbox_holds(sandbox, id, mount_id, || {
                replaced = self.detached(index)?;
                Ok(replaced)
            })?;
            if replaced || self.detached(index)? || !(other_name || held) {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(HANDLE_POLL);
        }
    }

    /// Kill every process in the sandbox's user namespace, or in a user
    /// namespace nested below it, and return how many were signalled.
    ///
    /// Processes are found by namespace, not by process id or ancestry, so a
    /// process that reparented or started a new session is still found, and
    /// an unrelated process cannot be hit by id reuse.
    ///
    /// # Errors
    ///
    /// Returns an error if `/proc` cannot be listed, or if processes are still
    /// being created after repeated rounds.
    pub fn terminate_sandbox(&self) -> Result<usize> {
        let target = identity(self.userns.as_raw_fd())?;
        let mut total = 0_usize;
        for _ in 0..MAX_KILL_ROUNDS {
            let killed = kill_round(target)?;
            if killed == 0 {
                return Ok(total);
            }
            total = total.saturating_add(killed);
        }
        Err(NonoError::SandboxInit(
            "sandbox processes kept appearing while being terminated".to_string(),
        ))
    }
}

fn read_table(file: &mut File) -> Result<Vec<(PathBuf, MountKey)>> {
    file.seek(SeekFrom::Start(0)).map_err(|error| {
        NonoError::SandboxInit(format!("cannot read the sandbox mount table: {error}"))
    })?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(|error| {
        NonoError::SandboxInit(format!("cannot read the sandbox mount table: {error}"))
    })?;
    Ok(parse_mountinfo(&raw))
}

/// Parse `mountinfo` into (mount point, (mount id, device)) entries.
fn parse_mountinfo(raw: &[u8]) -> Vec<(PathBuf, MountKey)> {
    raw.split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|byte| *byte == b' ');
            let id = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
            let _parent = fields.next()?;
            let device = String::from_utf8_lossy(fields.next()?).into_owned();
            let _root = fields.next()?;
            let point = unescape(fields.next()?);
            Some((point, (id, device)))
        })
        .collect()
}

/// Undo the kernel's octal escaping of space, tab, newline and backslash.
fn unescape(field: &[u8]) -> PathBuf {
    let mut out = Vec::with_capacity(field.len());
    let mut index = 0;
    while index < field.len() {
        let octal = field.get(index + 1..index + 4).filter(|digits| {
            field[index] == b'\\' && digits.iter().all(|d| (b'0'..=b'7').contains(d))
        });
        match octal {
            Some(digits) => {
                let value = digits
                    .iter()
                    .fold(0_u32, |acc, digit| acc * 8 + u32::from(digit - b'0'));
                out.push(u8::try_from(value).unwrap_or(b'?'));
                index += 4;
            }
            None => {
                out.push(field[index]);
                index += 1;
            }
        }
    }
    PathBuf::from(std::ffi::OsStr::from_bytes(&out))
}

/// Mounts whose mount point is `path` or one of its ancestors. A mask is lost
/// if its own mount goes, and hidden if a new mount lands at or above it.
fn covering_mounts(table: &[(PathBuf, MountKey)], path: &Path) -> BTreeSet<MountKey> {
    table
        .iter()
        .filter(|(point, _)| path.starts_with(point))
        .map(|(_, key)| key.clone())
        .collect()
}

/// Mounts whose mount point is exactly `path`.
fn mounts_at(table: &[(PathBuf, MountKey)], path: &Path) -> BTreeSet<MountKey> {
    table
        .iter()
        .filter(|(point, _)| point == path)
        .map(|(_, key)| key.clone())
        .collect()
}

/// Protect `replacement` inside the given namespaces, and return the errno, or
/// 0. A process with several threads cannot join a user namespace, so a child
/// does it.
fn protect_in(userns: &OwnedFd, mntns: &OwnedFd, replacement: &Replacement) -> Result<i32> {
    let namespaces = [
        (userns.as_raw_fd(), libc::CLONE_NEWUSER),
        (mntns.as_raw_fd(), libc::CLONE_NEWNS),
    ];
    // No exit signal, so that no other thread's waitpid(-1) reaps the child.
    // SAFETY: a fork-like clone without a new stack; the child makes raw
    // syscalls only and never returns.
    let pid = unsafe { libc::syscall(libc::SYS_clone, 0, 0, 0, 0, 0) };
    if pid == 0 {
        let mut errno = 0;
        for (fd, kind) in namespaces {
            // SAFETY: scalar arguments; the descriptors are open.
            if errno == 0 && unsafe { libc::syscall(libc::SYS_setns, fd, kind) } != 0 {
                errno = super::linux::raw_errno();
            }
        }
        if errno == 0 {
            errno = replacement.protect_raw().err().map_or(0, |(_, e)| e);
        }
        // Linux errnos of these calls fit in an exit status.
        // SAFETY: ends the child without running the parent's exit handlers.
        unsafe { libc::syscall(libc::SYS_exit_group, errno) };
        // SAFETY: exit_group does not return.
        unsafe { std::hint::unreachable_unchecked() }
    }
    let failed = |what: &str| {
        NonoError::SandboxInit(format!(
            "cannot protect a replaced file: {what}: {}",
            std::io::Error::last_os_error()
        ))
    };
    if pid < 0 {
        return Err(failed("clone"));
    }
    let mut status = 0;
    // SAFETY: `status` is live stack storage; `pid` is our own child.
    while unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::__WALL) } < 0 {
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(failed("waitpid"));
        }
    }
    if libc::WIFEXITED(status) {
        Ok(libc::WEXITSTATUS(status))
    } else {
        Err(NonoError::SandboxInit(
            "cannot protect a replaced file: the helper was killed".to_string(),
        ))
    }
}

/// Whether a process in the user namespace `sandbox`, or below it, holds the
/// file `id` open through another mount than `mount_id`, or has it mapped
/// shared and writable. Gives up, with `false`, once `stop` returns `true`.
fn sandbox_holds(
    sandbox: (u64, u64),
    id: (u64, u64),
    mount_id: u64,
    mut stop: impl FnMut() -> Result<bool>,
) -> Result<bool> {
    let entries = std::fs::read_dir("/proc")
        .map_err(|error| NonoError::SandboxInit(format!("cannot list processes: {error}")))?;
    for entry in entries.flatten() {
        let is_process = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.bytes().all(|b| b.is_ascii_digit()));
        if !is_process {
            continue;
        }
        if stop()? {
            return Ok(false);
        }
        let process = entry.path();
        let Ok(userns) = File::open(process.join("ns/user")) else {
            continue;
        };
        if !within_userns(userns.into(), sandbox) {
            continue;
        }
        match process_holds(&process, id, mount_id) {
            Ok(false) => {}
            Ok(true) => return Ok(true),
            Err(error) if ended(&error) => {}
            // The kernel refuses this for a process that is exiting, which
            // holds nothing any more, and for one that is not dumpable, for a
            // moment during exec or for good. That one may hold the file.
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                if !is_zombie(&process) {
                    return Ok(true);
                }
            }
            Err(error) => {
                return Err(NonoError::SandboxInit(format!(
                    "cannot inspect a sandboxed process: {error}"
                )));
            }
        }
    }
    Ok(false)
}

fn process_holds(process: &Path, id: (u64, u64), mount_id: u64) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    for fd in std::fs::read_dir(process.join("fd"))? {
        let fd = fd?;
        let info = match std::fs::read_to_string(process.join("fdinfo").join(fd.file_name())) {
            Ok(info) => info,
            // Closed meanwhile.
            Err(error) if ended(&error) => continue,
            Err(error) => return Err(error),
        };
        // Kernels since 5.14 give the inode too. Ruling a file out by it
        // avoids a stat, which blocks on a file system that hangs.
        let other_inode = fdinfo_field(&info, "ino:").is_some_and(|ino| ino != id.1);
        if other_inode || fdinfo_field(&info, "mnt_id:") == Some(mount_id) {
            continue;
        }
        // Follows the magic link to the open file. A failure means that it was
        // closed meanwhile, or is not a file.
        if std::fs::metadata(fd.path()).is_ok_and(|open| (open.dev(), open.ino()) == id) {
            return Ok(true);
        }
    }
    let maps = std::fs::read(process.join("maps"))?;
    Ok(maps_write_shared(&maps, id))
}

fn fdinfo_field(fdinfo: &str, name: &str) -> Option<u64> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .and_then(|value| value.trim().parse().ok())
}

/// Whether reading `/proc` failed because the process or descriptor is gone.
fn ended(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
}

/// Whether the process has exited, or is gone. It has then closed its files.
fn is_zombie(process: &Path) -> bool {
    match std::fs::read(process.join("stat")) {
        Ok(stat) => stat_is_zombie(&stat),
        Err(error) => ended(&error),
    }
}

/// The state follows the command name, which may itself contain `) Z`.
fn stat_is_zombie(stat: &[u8]) -> bool {
    stat.iter()
        .rposition(|byte| *byte == b')')
        .and_then(|end| stat.get(end + 2))
        .is_some_and(|state| matches!(state, b'Z' | b'X'))
}

/// Whether `/proc/<pid>/maps` has a shared, writable mapping of the file `id`.
fn maps_write_shared(maps: &[u8], id: (u64, u64)) -> bool {
    let device = format!("{:02x}:{:02x}", libc::major(id.0), libc::minor(id.0));
    let inode = id.1.to_string();
    maps.split(|byte| *byte == b'\n').any(|line| {
        let mut fields = line
            .split(|byte| *byte == b' ')
            .filter(|field| !field.is_empty());
        let _range = fields.next();
        let shared = fields
            .next()
            .is_some_and(|perms| perms.get(1) == Some(&b'w') && perms.get(3) == Some(&b's'));
        let _offset = fields.next();
        shared
            && fields.next() == Some(device.as_bytes())
            && fields.next() == Some(inode.as_bytes())
    })
}

fn identity(fd: RawFd) -> Result<(u64, u64)> {
    // SAFETY: zeroed stat is valid storage for the kernel to fill.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `stat` is live stack storage and `fd` is open.
    if unsafe { libc::fstat(fd, &mut stat) } < 0 {
        return Err(NonoError::SandboxInit(format!(
            "cannot identify the sandbox user namespace: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok((stat.st_dev, stat.st_ino))
}

/// Whether the user namespace `fd` is `target` or nested below it. Consumes
/// `fd`.
fn within_userns(fd: OwnedFd, target: (u64, u64)) -> bool {
    let mut current = fd;
    for _ in 0..MAX_USERNS_DEPTH {
        match identity(current.as_raw_fd()) {
            Ok(id) if id == target => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
        // SAFETY: NS_GET_PARENT takes no argument and returns a new fd.
        let parent = unsafe { libc::ioctl(current.as_raw_fd(), NS_GET_PARENT) };
        if parent < 0 {
            // EPERM at the top of the caller's namespace tree.
            return false;
        }
        // SAFETY: the ioctl returned a fresh descriptor that we now own.
        current = unsafe { OwnedFd::from_raw_fd(parent) };
    }
    false
}

fn kill_round(target: (u64, u64)) -> Result<usize> {
    let entries = std::fs::read_dir("/proc")
        .map_err(|error| NonoError::SandboxInit(format!("cannot list processes: {error}")))?;
    // SAFETY: getpid takes no arguments and cannot fail.
    let own = unsafe { libc::getpid() };
    let mut killed = 0;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        if pid == own {
            continue;
        }
        // Pin the process first, so the namespace check and the signal
        // refer to the same process even if the id is reused.
        // SAFETY: scalar arguments.
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if pidfd < 0 {
            continue;
        }
        // SAFETY: pidfd_open returned a fresh descriptor that we now own.
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) };
        let Ok(userns) = File::open(format!("/proc/{pid}/ns/user")) else {
            continue;
        };
        // The pidfd was opened first: if `pid` now names a different process,
        // the original has exited and the signal below fails with ESRCH.
        if !within_userns(userns.into(), target) {
            continue;
        }
        // SAFETY: scalar arguments; a null siginfo sends a plain SIGKILL.
        let sent = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if sent == 0 {
            killed += 1;
        }
    }
    Ok(killed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = b"22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
        30 22 0:25 / /run rw,nosuid shared:5 - tmpfs tmpfs rw\n\
        41 30 0:40 / /run/user/1000 rw,nosuid shared:20 - tmpfs tmpfs rw\n\
        90 41 0:90 / /run/user/1000 rw,nosuid - tmpfs tmpfs rw\n\
        91 30 0:5 /null /run/docker.sock ro,nosuid - devtmpfs devtmpfs rw\n\
        92 22 0:91 / /mnt/with\\040space rw - tmpfs tmpfs rw\n";

    #[test]
    fn parses_mount_points_and_escapes() {
        let table = parse_mountinfo(SAMPLE);
        assert_eq!(table.len(), 6);
        assert_eq!(
            table[3],
            (PathBuf::from("/run/user/1000"), (90, "0:90".into()))
        );
        assert_eq!(table[5].0, PathBuf::from("/mnt/with space"));
    }

    #[test]
    fn covering_mounts_include_ancestors_and_stacked_mounts() {
        let table = parse_mountinfo(SAMPLE);
        let covering = covering_mounts(&table, Path::new("/run/user/1000"));
        let ids: Vec<u64> = covering.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, vec![22, 30, 41, 90]);
        // A sibling path is not an ancestor.
        let docker = covering_mounts(&table, Path::new("/run/docker.sock"));
        assert!(docker.iter().all(|(id, _)| *id != 41 && *id != 90));
    }

    #[test]
    fn finds_shared_writable_mappings_of_a_file() {
        let maps = b"7f00-7f01 rw-s 00000000 fd:01 42    /home/u/settings.json\n\
            7f02-7f03 r--s 00000000 fd:01 43    /home/u/read\n\
            7f04-7f05 rw-p 00000000 fd:01 44    /home/u/private\n";
        let device = libc::makedev(0xfd, 1);
        assert!(maps_write_shared(maps, (device, 42)));
        assert!(!maps_write_shared(maps, (device, 43)));
        assert!(!maps_write_shared(maps, (device, 44)));
        assert!(!maps_write_shared(maps, (libc::makedev(0xfd, 2), 42)));
        assert_eq!(
            fdinfo_field("pos:\t0\nflags:\t02\nmnt_id:\t31\n", "mnt_id:"),
            Some(31)
        );
    }

    #[test]
    fn recognizes_an_exited_process() {
        assert!(stat_is_zombie(b"12 (sh) Z 1 12 12 0"));
        assert!(!stat_is_zombie(b"12 (a) Z b) S 1 12 12 0"));
        assert!(!stat_is_zombie(b""));
    }

    #[test]
    fn a_detached_mask_changes_the_covering_set() {
        let before = covering_mounts(&parse_mountinfo(SAMPLE), Path::new("/run/docker.sock"));
        let detached: Vec<u8> = SAMPLE
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.starts_with(b"91 "))
            .flat_map(|line| line.iter().copied().chain(std::iter::once(b'\n')))
            .collect();
        let after = covering_mounts(&parse_mountinfo(&detached), Path::new("/run/docker.sock"));
        assert_ne!(before, after);
    }
}

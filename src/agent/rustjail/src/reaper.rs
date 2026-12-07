// Copyright (c) 2026 Ant Group
// SPDX-License-Identifier: Apache-2.0

//! Reap only envd's descendants, without replacing or supervising the workload.

use std::{convert::Infallible, fs::File, io::Write};

use anyhow::{Context, Result};
use nix::{
    errno::Errno,
    sys::{
        signal::{pthread_sigmask, SigSet, SigmaskHow, Signal},
        wait::{waitpid, WaitPidFlag, WaitStatus},
    },
    unistd::{dup2_stderr, dup2_stdin, dup2_stdout, fork, ForkResult},
};

/// Run in the original envd fork, after restoring the workload's capabilities.
///
/// The workload remains the original container init. This process adopts only
/// orphans in envd's subtree, including in a shared PID namespace, and stays alive
/// until normal container teardown even if envd and all its descendants exit.
pub(crate) fn run(
    exec_envd: impl FnOnce() -> Result<Infallible>,
    mut error_output: Option<File>,
) -> ! {
    if let Err(error) = capctl::prctl::set_subreaper(true) {
        fail("become an envd subreaper", error, error_output.as_mut());
    }

    // Blocking before the fork keeps an early child exit pending until sigwait.
    // Preserve the inherited mask rather than clearing the daemon's other blocks.
    let mut wake = SigSet::empty();
    wake.add(Signal::SIGCHLD);
    let mut inherited_mask = SigSet::empty();
    if let Err(error) = pthread_sigmask(
        SigmaskHow::SIG_BLOCK,
        Some(&wake),
        Some(&mut inherited_mask),
    ) {
        fail("block SIGCHLD", error, error_output.as_mut());
    }

    // Do every fallible parent-side setup operation before creating the daemon.
    // Neither process may keep the workload's standard streams open.
    if let Err(error) = redirect_streams() {
        fail(
            "redirect envd streams",
            format_args!("{error:#}"),
            error_output.as_mut(),
        );
    }

    match unsafe { fork() } {
        Err(error) => fail("fork envd", error, error_output.as_mut()),
        Ok(ForkResult::Child) => {
            if let Err(error) =
                pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&inherited_mask), None)
            {
                fail("restore envd signal mask", error, error_output.as_mut());
            }
            match exec_envd() {
                Ok(never) => match never {},
                Err(error) => fail(
                    "execute envd",
                    format_args!("{error:#}"),
                    error_output.as_mut(),
                ),
            }
        }
        Ok(ForkResult::Parent { .. }) => {
            // The saved stderr is CLOEXEC in the daemon, but this parent never
            // execs. Drop it immediately, then release Envd's O_PATH descriptor.
            drop(error_output);
            drop(exec_envd);
        }
    }

    loop {
        if let Err(error) = reap() {
            fail("reap an envd descendant", error, None);
        }
        match wake.wait() {
            Ok(_) | Err(Errno::EINTR) => (),
            Err(error) => fail("wait for SIGCHLD", error, None),
        }
    }
}

fn redirect_streams() -> Result<()> {
    let null = File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .context("open /dev/null")?;
    dup2_stdin(&null)?;
    dup2_stdout(&null)?;
    dup2_stderr(&null)?;
    Ok(())
}

fn reap() -> nix::Result<()> {
    loop {
        match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) | Err(Errno::ECHILD) => return Ok(()),
            Ok(_) | Err(Errno::EINTR) => (),
            Err(error) => return Err(error),
        }
    }
}

fn fail(action: &str, error: impl std::fmt::Display, output: Option<&mut File>) -> ! {
    if let Some(output) = output {
        if let Err(report_error) = writeln!(output, "envd start failed: cannot {action}: {error}") {
            eprintln!(
                "envd cannot report {action} failure: {report_error}; original error: {error}"
            );
        }
    } else {
        eprintln!("envd subreaper cannot {action}: {error}");
    }
    unsafe { libc::_exit(127) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::CString,
        fs,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::ffi::OsStrExt,
            unix::process::CommandExt,
        },
        path::Path,
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    use anyhow::ensure;
    use nix::{
        fcntl::{fcntl, open, AtFlags, FcntlArg, OFlag},
        mount::{mount, MsFlags},
        sched::{unshare, CloneFlags},
        sys::{
            signal::{kill, killpg},
            stat::Mode,
        },
        unistd::{execveat, geteuid, getpgid, getpgrp, getpid, getsid, pipe2, Pid},
    };

    #[test]
    fn envd_subreaper_reaps_only_its_subtree_and_releases_workload_fds() {
        run_isolated(false);
    }

    #[test]
    fn envd_subreaper_in_private_pid_namespace() {
        if !geteuid().is_root() {
            eprintln!("private PID namespace test requires root and CAP_SYS_ADMIN");
            return;
        }
        run_isolated(true);
    }

    fn run_isolated(private_pidns: bool) {
        let dir = tempfile::tempdir().unwrap();
        let fixture = concat!(module_path!(), "::envd_subreaper_subprocess");
        // libtest names omit the crate name. Re-exec one fixture, so no namespace,
        // capability, signal-mask or child-wait changes affect the caller's harness.
        let fixture = fixture.split_once("::").unwrap().1;
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", fixture, "--ignored", "--nocapture"])
            .env("KATA_REAPER_TEST_DIRECTORY", dir.path())
            .env(
                "KATA_REAPER_TEST_PRIVATE_PIDNS",
                if private_pidns { "1" } else { "0" },
            )
            .stdin(Stdio::null())
            // This group is only a test cleanup boundary, never production behavior.
            .process_group(0)
            .spawn()
            .unwrap();
        let mut child = scopeguard::guard(child, |mut child| {
            if let Err(error) = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL) {
                if error != Errno::ESRCH {
                    eprintln!("cannot clean up reaper test group: {error}");
                }
            }
            child.wait().expect("reap isolated test process");
        });
        // Give the fixture's ten-second waits and two-second failure cleanup
        // time to finish before the outer process-group kill becomes necessary.
        let deadline = Instant::now() + Duration::from_secs(15);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "isolated subreaper test timed out"
            );
            thread::sleep(Duration::from_millis(5));
        };
        if private_pidns && status.code() == Some(77) {
            eprintln!(
                "private PID namespace test requires permitted unshare/mount (CAP_SYS_ADMIN)"
            );
            return;
        }
        assert!(
            status.success(),
            "isolated subreaper test failed: {}",
            status
        );
    }

    #[test]
    #[ignore = "re-executed by the isolated subreaper tests"]
    fn envd_subreaper_subprocess() {
        let dir = std::env::var_os("KATA_REAPER_TEST_DIRECTORY")
            .expect("subprocess fixture requires its test directory");
        if std::env::var("KATA_REAPER_TEST_PRIVATE_PIDNS").unwrap() == "1" {
            namespace_setup(unshare(CloneFlags::CLONE_NEWPID | CloneFlags::CLONE_NEWNS));
            namespace_setup(mount(
                None::<&str>,
                "/",
                None::<&str>,
                MsFlags::MS_REC | MsFlags::MS_PRIVATE,
                None::<&str>,
            ));
            match unsafe { fork() }.unwrap() {
                ForkResult::Parent { child } => {
                    let status = wait_for_exit(child);
                    let code = match status {
                        WaitStatus::Exited(_, code) => code,
                        _ => 1,
                    };
                    unsafe { libc::_exit(code) }
                }
                ForkResult::Child => {
                    assert_eq!(getpid().as_raw(), 1);
                    // /proc must show the new namespace's PIDs for ancestry checks.
                    namespace_setup(mount(
                        Some("proc"),
                        "/proc",
                        Some("proc"),
                        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
                        None::<&str>,
                    ));
                }
            }
        }
        let result = std::panic::catch_unwind(|| exercise_subreaper(Path::new(&dir)));
        unsafe { libc::_exit(if result.is_ok() { 0 } else { 1 }) }
    }

    fn namespace_setup(result: nix::Result<()>) {
        match result {
            Ok(()) => (),
            Err(Errno::EPERM | Errno::EACCES) => unsafe { libc::_exit(77) },
            Err(error) => panic!("private PID namespace setup failed: {}", error),
        }
    }

    fn exercise_subreaper(dir: &Path) {
        // This is a separate process, not the shared test harness. Make it the
        // fallback adopter so failed assertions cannot leak grandchildren to it.
        capctl::prctl::set_subreaper(true).unwrap();
        let _cleanup = scopeguard::guard((), |_| cleanup_children());
        let workload_pid = getpid();
        let workload_group = getpgrp();
        let workload_session = getsid(None).unwrap();
        let mut workload_mask = SigSet::empty();
        pthread_sigmask(SigmaskHow::SIG_SETMASK, None, Some(&mut workload_mask)).unwrap();

        let envd_dir = dir.join("envd");
        let workload_dir = dir.join("workload");
        fs::create_dir(&envd_dir).unwrap();
        fs::create_dir(&workload_dir).unwrap();
        fs::write(
            dir.join("daemon.sh"),
            "trap 'exit 7' TERM\n\
             printf '%s\\n' \"$$\" > \"$1/daemon\"\n\
             printf ready > \"$1/ready\"\n\
             while [ ! -e \"$1/start\" ]; do /bin/sleep 0.01; done\n\
             /bin/sh \"$2/intermediate.sh\" \"$1\" \"$2\" &\n\
             wait \"$!\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("intermediate.sh"),
            "printf '%s\\n' \"$$\" > \"$1/intermediate\"\n\
             /bin/sh \"$2/leaf.sh\" \"$1\" &\n",
        )
        .unwrap();
        fs::write(
            dir.join("leaf.sh"),
            format!(
                "trap 'exit 29' TERM\n\
             trap 'printf alarm > \"$1/alarm\"' ALRM\n\
             trap 'printf realtime > \"$1/realtime\"' {rt}\n\
             printf '%s\\n' \"$$\" > \"$1/leaf\"\n\
             while [ ! -e \"$1/release\" ]; do /bin/sleep 0.01; done\n\
             exit 23\n",
                rt = libc::SIGRTMIN()
            ),
        )
        .unwrap();

        let (output_read, output_write) = pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK).unwrap();
        let error_output = unsafe {
            File::from_raw_fd(fcntl(&output_write, FcntlArg::F_DUPFD_CLOEXEC(200)).unwrap())
        };
        let error_fd = error_output.as_raw_fd();
        let source = open("/bin/sh", OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty()).unwrap();
        let binary_fd = unsafe {
            OwnedFd::from_raw_fd(fcntl(&source, FcntlArg::F_DUPFD_CLOEXEC(200)).unwrap())
        };
        drop(source);
        let executable_fd = binary_fd.as_raw_fd();
        let args = [
            CString::new("sh").unwrap(),
            CString::new(dir.join("daemon.sh").as_os_str().as_bytes()).unwrap(),
            CString::new(envd_dir.as_os_str().as_bytes()).unwrap(),
            CString::new(dir.as_os_str().as_bytes()).unwrap(),
        ];
        let daemon_dir = envd_dir.clone();
        let supervisor = match unsafe { fork() }.unwrap() {
            ForkResult::Parent { child } => child,
            ForkResult::Child => {
                dup2_stdin(&output_read).unwrap();
                dup2_stdout(&output_write).unwrap();
                dup2_stderr(&output_write).unwrap();
                drop(output_read);
                drop(output_write);
                let mut inherited = SigSet::empty();
                inherited.add(Signal::SIGUSR1);
                pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&inherited), None).unwrap();
                run(
                    move || {
                        let mut mask = SigSet::empty();
                        pthread_sigmask(SigmaskHow::SIG_SETMASK, None, Some(&mut mask))?;
                        ensure!(
                            mask.contains(Signal::SIGUSR1),
                            "inherited SIGUSR1 block was lost"
                        );
                        ensure!(
                            !mask.contains(Signal::SIGCHLD),
                            "supervisor SIGCHLD block leaked"
                        );
                        fs::write(daemon_dir.join("mask-restored"), b"yes")?;
                        let env: [CString; 0] = [];
                        execveat(
                            &binary_fd,
                            CString::default().as_c_str(),
                            &args,
                            &env,
                            AtFlags::AT_EMPTY_PATH,
                        )
                        .context("exec test daemon")
                    },
                    Some(error_output),
                );
            }
        };
        drop(binary_fd);
        drop(error_output);
        drop(output_write);

        let daemon = read_pid(&envd_dir.join("daemon"));
        wait_until(
            || fs::read(envd_dir.join("ready")).ok().as_deref() == Some(b"ready"),
            "daemon did not become ready",
        );
        assert_eq!(fs::read(envd_dir.join("mask-restored")).unwrap(), b"yes");
        for pid in [supervisor, daemon] {
            for stream in 0..=2 {
                assert_eq!(
                    fs::read_link(format!("/proc/{pid}/fd/{stream}")).unwrap(),
                    Path::new("/dev/null"),
                );
            }
            for fd in [error_fd, executable_fd] {
                assert!(
                    !Path::new(&format!("/proc/{pid}/fd/{fd}")).exists(),
                    "{} holds temporary fd {}",
                    pid,
                    fd,
                );
            }
            assert_eq!(getpgid(Some(pid)).unwrap(), workload_group);
            assert_eq!(getsid(Some(pid)).unwrap(), workload_session);
        }
        let mut byte = [0u8; 1];
        assert_eq!(
            nix::unistd::read(&output_read, &mut byte).unwrap(),
            0,
            "envd held or wrote to workload output",
        );

        fs::write(envd_dir.join("start"), b"go").unwrap();
        let leaf = read_pid(&envd_dir.join("leaf"));
        let intermediate = read_pid(&envd_dir.join("intermediate"));
        wait_until(
            || !process_exists(daemon) && !process_exists(intermediate),
            "daemon or intermediate was not reaped",
        );
        assert_eq!(
            parent_pid(leaf),
            supervisor,
            "double-fork orphan escaped envd's supervisor"
        );

        // A sibling workload's double-fork orphan belongs to the workload-side
        // adopter, never to envd's supervisor, even after that daemon has exited.
        let mut workload = Command::new("/bin/sh")
            .arg(dir.join("daemon.sh"))
            .arg(&workload_dir)
            .arg(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        fs::write(workload_dir.join("start"), b"go").unwrap();
        let workload_leaf = read_pid(&workload_dir.join("leaf"));
        wait_until(
            || workload.try_wait().unwrap().is_some(),
            "unrelated workload daemon did not exit",
        );
        assert!(workload.wait().unwrap().success());
        wait_until(
            || parent_pid(workload_leaf) == workload_pid,
            "unrelated orphan was not adopted by its own ancestor",
        );
        assert_eq!(getpgid(Some(workload_leaf)).unwrap(), workload_group);
        assert_eq!(getsid(Some(workload_leaf)).unwrap(), workload_session);
        kill(workload_leaf, Signal::SIGALRM).unwrap();
        wait_until(
            || fs::read(workload_dir.join("alarm")).ok().as_deref() == Some(b"alarm"),
            "workload did not receive SIGALRM",
        );
        Errno::result(unsafe { libc::kill(workload_leaf.as_raw(), libc::SIGRTMIN()) }).unwrap();
        wait_until(
            || fs::read(workload_dir.join("realtime")).ok().as_deref() == Some(b"realtime"),
            "workload did not receive its realtime signal",
        );
        kill(workload_leaf, Signal::SIGSTOP).unwrap();
        let mut stopped = None;
        wait_until(
            || match waitpid(
                workload_leaf,
                Some(WaitPidFlag::WNOHANG | WaitPidFlag::WUNTRACED),
            ) {
                Ok(WaitStatus::StillAlive) | Err(Errno::EINTR) => false,
                Ok(status) => {
                    stopped = Some(status);
                    true
                }
                Err(error) => panic!("cannot observe workload stop: {}", error),
            },
            "workload did not stop on SIGSTOP",
        );
        assert_eq!(
            stopped,
            Some(WaitStatus::Stopped(workload_leaf, Signal::SIGSTOP))
        );
        kill(workload_leaf, Signal::SIGCONT).unwrap();
        kill(workload_leaf, Signal::SIGTERM).unwrap();
        assert_eq!(
            wait_for_exit(workload_leaf),
            WaitStatus::Exited(workload_leaf, 29),
            "workload receives its own signals and retains its exit status",
        );

        fs::write(envd_dir.join("release"), b"go").unwrap();
        wait_until(
            || !process_exists(leaf),
            "orphan exiting after envd was not reaped",
        );
        wait_until(
            || {
                fs::read_to_string(format!("/proc/{supervisor}/task/{supervisor}/children"))
                    .unwrap()
                    .trim()
                    .is_empty()
            },
            "supervisor still has unreaped children",
        );
        thread::sleep(Duration::from_millis(30));
        assert_eq!(
            waitpid(supervisor, Some(WaitPidFlag::WNOHANG)).unwrap(),
            WaitStatus::StillAlive,
            "empty supervisor exited before container teardown",
        );
        assert_eq!(getpid(), workload_pid);
        assert_eq!(getpgrp(), workload_group);
        assert_eq!(getsid(None).unwrap(), workload_session);
        let mut final_mask = SigSet::empty();
        pthread_sigmask(SigmaskHow::SIG_SETMASK, None, Some(&mut final_mask)).unwrap();
        for signal in Signal::iterator() {
            assert_eq!(
                final_mask.contains(signal),
                workload_mask.contains(signal),
                "workload mask changed for {signal}",
            );
        }
    }

    fn process_exists(pid: Pid) -> bool {
        Path::new(&format!("/proc/{pid}")).exists()
    }

    fn parent_pid(pid: Pid) -> Pid {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let parent = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .unwrap();
        Pid::from_raw(parent.trim().parse().unwrap())
    }

    fn read_pid(path: &Path) -> Pid {
        let mut pid = None;
        wait_until(
            || {
                pid = fs::read_to_string(path)
                    .ok()
                    .and_then(|value| value.trim().parse().ok());
                pid.is_some()
            },
            "process did not publish its PID",
        );
        Pid::from_raw(pid.unwrap())
    }

    fn wait_for_exit(pid: Pid) -> WaitStatus {
        let mut status = None;
        wait_until(
            || match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) | Err(Errno::EINTR) => false,
                Ok(value) => {
                    status = Some(value);
                    true
                }
                Err(error) => panic!("cannot wait for test child {}: {}", pid, error),
            },
            "test child did not exit",
        );
        status.unwrap()
    }

    fn wait_until(mut condition: impl FnMut() -> bool, message: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(Instant::now() < deadline, "{}", message);
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn cleanup_children() {
        // Only the isolated fixture calls this. Enumerate and wait specific PIDs;
        // never waitpid(-1) in the caller's shared harness. Killing an ancestor
        // reparents its remaining descendants here for the next pass.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut children = Vec::new();
            for task in fs::read_dir("/proc/self/task").unwrap() {
                let contents = fs::read_to_string(task.unwrap().path().join("children")).unwrap();
                children.extend(
                    contents
                        .split_whitespace()
                        .map(|pid| pid.parse::<i32>().unwrap()),
                );
            }
            if children.is_empty() {
                return;
            }
            for child in children {
                let child = Pid::from_raw(child);
                match kill(child, Signal::SIGKILL) {
                    Ok(()) | Err(Errno::ESRCH) => (),
                    Err(error) => panic!("cannot kill test child {}: {}", child, error),
                }
                match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
                    Ok(_) | Err(Errno::EINTR | Errno::ECHILD) => (),
                    Err(error) => panic!("cannot reap test child {}: {}", child, error),
                }
            }
            assert!(
                Instant::now() < deadline,
                "test descendants did not terminate"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

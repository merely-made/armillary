use ostiary::app_admission::LaunchHandle;
#[cfg(unix)]
use ostiary::launch::{LAUNCH_FD, LAUNCH_FD_ENV};

#[cfg(all(feature = "door-serve", unix))]
pub struct Launched {
    pub child: std::process::Child,
    pub handle: LaunchHandle,
}

#[cfg(all(feature = "door-serve", unix))]
pub fn launch(
    grants: &crate::door::app_admission::AppRouteGrants,
    app: &ostiary::app_admission::AppId,
    program: &str,
    args: &[String],
) -> std::io::Result<Launched> {
    let mut command = std::process::Command::new(program);
    command.args(args);
    launch_command(grants, app, command)
}

#[cfg(all(feature = "door-serve", unix))]
pub fn launch_command(
    grants: &crate::door::app_admission::AppRouteGrants,
    app: &ostiary::app_admission::AppId,
    mut command: std::process::Command,
) -> std::io::Result<Launched> {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;

    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    let handle = LaunchHandle::from_bytes(bytes);

    let mut fds = [0i32; 2];
    // Another launch may fork while this pipe is live. Only the selected
    // descriptor should survive exec, including when the source is fd 3.
    #[cfg(target_os = "linux")]
    let status = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(not(target_os = "linux"))]
    let status = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if status != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    std::fs::File::from(write).write_all(handle.as_bytes())?;

    let read_fd = read.as_raw_fd();
    command.env(LAUNCH_FD_ENV, LAUNCH_FD.to_string());
    unsafe {
        command.pre_exec(move || {
            if read_fd == LAUNCH_FD {
                if libc::fcntl(read_fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(read_fd, LAUNCH_FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    // Do not let a fast child's first hello beat registration.
    grants.change(|routes| {
        let child = command.spawn()?;
        routes.begin_child(handle, app.clone(), child.id());
        Ok(Launched { child, handle })
    })
}

#[cfg(feature = "door-serve")]
pub fn end(grants: &crate::door::app_admission::AppRouteGrants, handle: &LaunchHandle) {
    grants.update(|routes| routes.end_launch(handle));
}

#[cfg(all(feature = "door-serve", windows))]
pub struct Launched {
    pub child: std::process::Child,
    pub process: peer_facts::ProcessKey,
}

#[cfg(all(feature = "door-serve", windows))]
pub fn launch(
    grants: &crate::door::app_admission::AppRouteGrants,
    app: &ostiary::app_admission::AppId,
    program: &str,
    args: &[String],
) -> std::io::Result<Launched> {
    let mut command = std::process::Command::new(program);
    command.args(args);
    launch_command(grants, app, command)
}

#[cfg(all(feature = "door-serve", windows))]
pub fn launch_command(
    grants: &crate::door::app_admission::AppRouteGrants,
    app: &ostiary::app_admission::AppId,
    mut command: std::process::Command,
) -> std::io::Result<Launched> {
    use std::os::windows::io::AsRawHandle;

    grants.change(|routes| {
        let mut child = command.spawn()?;
        let process = match peer_facts::process_key(child.as_raw_handle() as _, child.id()) {
            Ok(process) => process,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        routes.begin_process(process, app.clone());
        Ok(Launched { child, process })
    })
}

#[cfg(feature = "door-serve")]
pub fn end_process(grants: &crate::door::app_admission::AppRouteGrants, process: &peer_facts::ProcessKey) {
    grants.update(|routes| routes.end_process(process));
}

#[cfg(all(test, feature = "door-serve", unix))]
mod tests {
    use super::*;
    use crate::door::app_admission::{AllowedAppRoutes, AppRouteGrants};
    use ostiary::app_admission::AppId;

    #[test]
    fn a_launched_process_reads_its_handle_once_from_the_named_descriptor() {
        let grants = AppRouteGrants::new(AllowedAppRoutes::none());
        let app = AppId::new("launched-app");
        let script = format!("test \"${LAUNCH_FD_ENV}\" = {LAUNCH_FD} && od -An -tx1 <&{LAUNCH_FD} | tr -d ' \\n'");
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", &script]).stdout(std::process::Stdio::piped());
        let launched = launch_command(&grants, &app, command).unwrap();
        let handle = launched.handle;
        let output = launched.child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8(output.stdout).unwrap(), handle.to_hex());
        assert!(grants.current().identify_launch(&handle) == Some(&app));
        end(&grants, &handle);
        assert!(grants.current().identify_launch(&handle).is_none());
    }

    #[test]
    fn a_launched_child_that_claims_first_leaves_its_own_children_nothing() {
        let grants = AppRouteGrants::new(AllowedAppRoutes::none());
        let script = format!(
            "od -An -tx1 <&{LAUNCH_FD} >/dev/null; exec {LAUNCH_FD}<&-; unset {LAUNCH_FD_ENV}; \
             sh -c 'test -z \"${LAUNCH_FD_ENV}\" && ! od -An -tx1 <&{LAUNCH_FD} 2>/dev/null && echo clean'"
        );
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", &script]).stdout(std::process::Stdio::piped());
        let launched = launch_command(&grants, &AppId::new("claiming-app"), command).unwrap();
        let output = launched.child.wait_with_output().unwrap();
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "clean");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_socket_must_belong_to_the_child_that_received_the_handle() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::net::{UnixListener, UnixStream};
        use ostiary::app_admission::{AppRequest, AppRouteId};
        const SOCKET: &str = "DJINN_LAUNCH_FIXTURE_SOCKET";
        if let Some(address) = std::env::var_os(SOCKET) {
            let mut socket = UnixStream::connect(address).unwrap();
            let handle = ostiary::launch::claim().unwrap();
            socket.write_all(handle.as_bytes()).unwrap();
            return;
        }
        let path = std::env::temp_dir().join(format!("djinn-{}.sock", uuid::Uuid::new_v4()));
        let listener = UnixListener::bind(&path).unwrap();
        let grants = AppRouteGrants::default();
        let app = AppId::new("launch-fixture");
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.arg("the_socket_must_belong_to_the_child_that_received_the_handle")
            .env(SOCKET, &path);
        let mut launched = launch_command(&grants, &app, command).unwrap();
        assert!(launched.child.wait().unwrap().success());
        listener.set_nonblocking(true).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        std::fs::remove_file(&path).unwrap();
        let peer = peer_facts::Connected::unix(client.as_raw_fd()).unwrap();
        let mut bytes = [0; 32];
        client.read_exact(&mut bytes).unwrap();
        let mut request = AppRequest::new(app, AppRouteId::identity());
        request.launch = Some(LaunchHandle::from_bytes(bytes));
        assert!(grants.current().identify_launched(&request, Some(&peer)).is_ok());
        let (second, _other) = UnixStream::pair().unwrap();
        let copied = peer_facts::Connected::unix(second.as_raw_fd()).unwrap();
        assert!(grants.current().identify_launched(&request, Some(&copied)).is_err());
        end(&grants, &launched.handle);
        assert!(grants.current().identify_launched(&request, Some(&peer)).is_err());
    }

    #[test]
    fn a_failed_launch_leaves_no_live_handle() {
        let grants = AppRouteGrants::new(AllowedAppRoutes::none());
        assert!(launch(&grants, &AppId::new("missing"), "/nonexistent/djinn-test", &[]).is_err());
        assert!(grants.current().launch_count() == 0);
    }
}

#[cfg(all(test, feature = "door-serve", windows))]
mod windows_tests {
    use super::*;
    use crate::door::app_admission::{AllowedAppRoutes, AppRouteGrants};
    use ostiary::app_admission::AppId;

    #[test]
    fn a_launched_process_is_known_by_id_and_creation_time_until_it_ends() {
        let grants = AppRouteGrants::new(AllowedAppRoutes::none());
        let mut command = std::process::Command::new("cmd.exe");
        command.args(["/c", "exit 0"]);
        let launched = launch_command(&grants, &AppId::new("launched-app"), command).unwrap();
        let Launched { mut child, process } = launched;
        assert_eq!(process.pid, child.id());
        assert!(process.created > 0);
        assert_eq!(grants.current().launch_count(), 1);
        assert!(child.wait().unwrap().success());
        end_process(&grants, &process);
        assert_eq!(grants.current().launch_count(), 0);
    }

    #[test]
    fn a_failed_launch_leaves_no_live_process() {
        let grants = AppRouteGrants::new(AllowedAppRoutes::none());
        assert!(launch(&grants, &AppId::new("missing"), r"C:\nonexistent\djinn-test.exe", &[]).is_err());
        assert_eq!(grants.current().launch_count(), 0);
    }
}

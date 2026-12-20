use crate::app_admission::LaunchHandle;

pub const LAUNCH_FD_ENV: &str = "DJINN_LAUNCH_FD";
pub const LAUNCH_FD: i32 = 3;

#[cfg(unix)]
pub fn inherited() -> Option<LaunchHandle> {
    static HANDLE: std::sync::OnceLock<Option<LaunchHandle>> = std::sync::OnceLock::new();
    *HANDLE.get_or_init(|| {
        use std::io::Read;
        use std::os::fd::FromRawFd;
        let fd: i32 = std::env::var(LAUNCH_FD_ENV).ok()?.parse().ok()?;
        if fd < 0 {
            return None;
        }
        let mut pipe = unsafe { std::fs::File::from_raw_fd(fd) };
        let mut bytes = [0u8; 32];
        pipe.read_exact(&mut bytes).ok()?;
        Some(LaunchHandle::from_bytes(bytes))
    })
}

#[cfg(not(unix))]
pub fn inherited() -> Option<LaunchHandle> {
    None
}

pub fn claim() -> Option<LaunchHandle> {
    let handle = inherited();
    #[cfg(unix)]
    unsafe {
        std::env::remove_var(LAUNCH_FD_ENV);
    }
    handle
}

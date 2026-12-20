pub mod app_admission;

#[cfg(all(feature = "door-serve", any(unix, windows), not(target_arch = "wasm32")))]
pub mod launch;
#[cfg(all(feature = "door-serve", any(unix, windows), not(target_arch = "wasm32")))]
pub mod link;
#[cfg(all(feature = "door-serve", any(unix, windows), not(target_arch = "wasm32")))]
pub mod local_endpoint;
#[cfg(all(feature = "door-serve", any(unix, windows), not(target_arch = "wasm32")))]
pub mod server;

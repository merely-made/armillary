#[cfg(feature = "door")]
pub mod door;

#[cfg(all(feature = "resident", not(target_arch = "wasm32"), any(unix, windows)))]
pub mod resident;

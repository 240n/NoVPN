//! Linux fcntl.h on the architectures accepted by build_native.py.
pub const DIRECTORY: i32 = if cfg!(target_arch = "aarch64") {
    0x4000
} else {
    0x10000
};
pub const NOFOLLOW: i32 = if cfg!(target_arch = "aarch64") {
    0x8000
} else {
    0x20000
};

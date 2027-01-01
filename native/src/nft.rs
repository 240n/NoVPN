//! Use the same libnftables API as nft, lazily in the service only. The
//! command-line path still works on systems without the .so.1 interface.
//! Callers supply only internal queries and validated, generated rules.
use std::cell::OnceCell;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::io::{self, Write};
use std::process::{Command, Stdio};

const NFT: &str = "/usr/bin/nft";
// libnftables.so.1, nftables/libnftables.h
const OUTPUT_JSON: u32 = 1 << 4;
const OUTPUT_TERSE: u32 = 1 << 11;
type Context = *mut c_void;
type New = unsafe extern "C" fn(u32) -> Context;
type Free = unsafe extern "C" fn(Context);
type Buffer = unsafe extern "C" fn(Context) -> c_int;
type Output = unsafe extern "C" fn(Context) -> *const c_char;
type Flags = unsafe extern "C" fn(Context, u32);
type Run = unsafe extern "C" fn(Context, *const c_char) -> c_int;

#[link(name = "dl")]
unsafe extern "C" {
    fn dlopen(name: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
}

struct Api {
    handle: *mut c_void,
    new: New,
    free: Free,
    buffer: Buffer,
    quiet: Buffer,
    output: Output,
    run: Run,
    flags: Flags,
}

impl Api {
    fn load() -> Option<Self> {
        const RTLD_NOW: c_int = 2;
        // SAFETY: Linux dynamic linker, fixed soname and NUL-terminated
        // symbols. The single-threaded observer owns the library handle
        // for the entire lifetime of these private function pointers.
        unsafe {
            let handle = dlopen(c"libnftables.so.1".as_ptr(), RTLD_NOW);
            if handle.is_null() {
                return None;
            }
            macro_rules! function {
                ($name:literal, $ty:ty) => {{
                    let symbol = dlsym(handle, $name.as_ptr());
                    if symbol.is_null() {
                        dlclose(handle);
                        return None;
                    }
                    // Signatures from nftables/libnftables.h for ABI 1.
                    std::mem::transmute::<*mut c_void, $ty>(symbol)
                }};
            }
            Some(Self {
                handle,
                new: function!(c"nft_ctx_new", New),
                free: function!(c"nft_ctx_free", Free),
                buffer: function!(c"nft_ctx_buffer_output", Buffer),
                quiet: function!(c"nft_ctx_buffer_error", Buffer),
                output: function!(c"nft_ctx_get_output_buffer", Output),
                flags: function!(c"nft_ctx_output_set_flags", Flags),
                run: function!(c"nft_run_cmd_from_buffer", Run),
            })
        }
    }

    fn execute(&self, script: &str, list: bool, flags: u32) -> io::Result<String> {
        let input = CString::new(script)?;
        // SAFETY: one private context per transaction. Copy any buffered
        // output before freeing it. No context or netlink fd is cached.
        unsafe {
            let ctx = (self.new)(0);
            if ctx.is_null() {
                return Err(io::Error::other("nftables context unavailable"));
            }
            if flags != 0 {
                (self.flags)(ctx, flags);
            }
            let result = if (self.buffer)(ctx) != 0 || (list && (self.quiet)(ctx) != 0) {
                Err(io::Error::other("nftables buffer unavailable"))
            } else if (self.run)(ctx, input.as_ptr()) != 0 {
                Err(io::Error::other("nftables transaction failed"))
            } else if list {
                let ptr = (self.output)(ctx);
                if ptr.is_null() {
                    Err(io::Error::other("missing nftables listing"))
                } else {
                    Ok(CStr::from_ptr(ptr).to_string_lossy().into_owned())
                }
            } else {
                Ok(String::new())
            };
            (self.free)(ctx);
            result
        }
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        // SAFETY: all contexts are local to execute(), and no function
        // pointer escapes the owned Api. Release our only loader reference.
        unsafe {
            dlclose(self.handle);
        }
    }
}

#[derive(Default)]
pub struct Client {
    backend: OnceCell<Option<Api>>,
}

impl Client {
    pub fn release(&mut self) {
        self.backend.take();
    }

    fn api(&self) -> Option<&Api> {
        self.backend.get_or_init(Api::load).as_ref()
    }

    pub fn chain(&self, name: &str) -> Option<String> {
        if let Some(api) = self.api() {
            return api
                .execute(&format!("list chain inet novpn {name}"), true, 0)
                .ok();
        }
        let out = Command::new(NFT)
            .args(["list", "chain", "inet", "novpn", name])
            .stdin(Stdio::null())
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    // Only the system binary needs typed table and meter listings.
    #[allow(dead_code)]
    pub fn json(&self, args: &[&str]) -> io::Result<String> {
        self.list_json(args, false)
    }

    #[allow(dead_code)]
    pub fn table_structure(&self, table: &str) -> io::Result<String> {
        self.list_json(&["list", "table", "inet", table], true)
    }

    fn list_json(&self, args: &[&str], terse: bool) -> io::Result<String> {
        if let Some(api) = self.api() {
            let flags = OUTPUT_JSON | if terse { OUTPUT_TERSE } else { 0 };
            return api.execute(&args.join(" "), true, flags);
        }
        let mut cmd = Command::new(NFT);
        if terse {
            cmd.arg("-t");
        }
        let out = cmd.arg("-j").args(args).stdin(Stdio::null()).output()?;
        if !out.status.success() {
            return Err(io::Error::other("nft listing failed"));
        }
        String::from_utf8(out.stdout).map_err(io::Error::other)
    }

    pub fn send(&self, text: &str) -> io::Result<()> {
        if let Some(api) = self.api() {
            // Never replay an attempted transaction through a different backend.
            return api.execute(text, false, 0).map(|_| ());
        }
        let mut child = Command::new(NFT)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let result = child.stdin.take().unwrap().write_all(text.as_bytes());
        let exit = child.wait()?;
        result?;
        if exit.success() {
            Ok(())
        } else {
            Err(io::Error::other("nftables transaction failed"))
        }
    }
}

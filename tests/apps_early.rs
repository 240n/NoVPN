//! Guest-only x86-64 ELF. No interpreter, libc, runtime or clock call.
//! The very first system call at the entry point is socket().
#![no_std]
#![no_main]
use core::arch::{asm, naked_asm};
const FAMILY: usize = if cfg!(ipv6) { 10 } else { 2 };
const KIND: usize = if cfg!(udp) { 2 } else { 1 };

#[unsafe(naked)]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    naked_asm!(
        "mov edi,{family}",
        "mov esi,{kind}",
        "xor edx,edx",
        "mov eax,41",
        "syscall",
        "mov rdi,rax",
        "call {report}",
        family=const FAMILY,kind=const KIND,report=sym report,
    )
}
/// SAFETY: Linux x86_64 syscall ABI. Any pointer arguments must remain
/// valid for the duration of this synchronous system call.
unsafe fn raw(n: usize, a: usize, b: usize, c: usize, d: usize, e: usize) -> usize {
    let ret;
    unsafe {
        asm!("syscall",inlateout("rax") n=>ret, in("rdi") a,in("rsi") b,in("rdx") c,
        in("r10") d,in("r8") e,out("rcx") _,out("r11") _,options(nostack))
    };
    ret
}
fn exit(status: usize) -> ! {
    // SAFETY: SYS_exit_group has one scalar argument and never returns.
    unsafe { asm!("syscall",in("rax") 231usize,in("rdi") status,options(noreturn)) }
}
extern "C" fn report(fd: usize) -> ! {
    let mut tag = 0u32;
    let mut len = 4u32;
    // SAFETY: getsockopt(SOL_SOCKET,SO_MARK) has a 4-byte result and length.
    let rc = unsafe {
        raw(
            55,
            fd,
            1,
            36,
            (&raw mut tag) as usize,
            (&raw mut len) as usize,
        )
    };
    if rc != 0 || len != 4 {
        exit(2)
    }
    // SAFETY: getpid(2) takes no pointers.
    let row = [unsafe { raw(39, 0, 0, 0, 0, 0) }, tag as usize];
    let mut ack = 0u8;
    // SAFETY: exactly two native 64-bit words are written to the parent
    // and one byte is received while the task-local record is sampled.
    if unsafe { raw(1, 1, row.as_ptr() as usize, 16, 0, 0) } != 16 {
        exit(3)
    }
    if unsafe { raw(0, 0, (&raw mut ack) as usize, 1, 0, 0) } != 1 {
        exit(4)
    }
    exit(0)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(5)
}

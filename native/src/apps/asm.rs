//! Small eBPF encoder. Only fixed Rust functions emit instructions. No
//! configuration file, IPC caller or external object supplies instructions.
use std::{
    collections::BTreeMap,
    io,
    os::fd::{AsRawFd, OwnedFd},
};

pub type Reg = u8;
type Label = &'static str;
pub const FP: Reg = 10;
pub const W: u8 = 0;
pub const H: u8 = 8;
pub const B: u8 = 16;
pub const DW: u8 = 24;
// Helper numbers from enum bpf_func_id, stable Linux UAPI.
pub const LOOKUP: i32 = 1;
pub const CLOCK: i32 = 5;
pub const UID: i32 = 15;
pub const SK_LOCAL: i32 = 107;
pub const READ: i32 = 113;
pub const READ_USER_STRING: i32 = 114;
pub const READ_STRING: i32 = 115;
pub const ANCESTOR: i32 = 123;
pub const TASK_LOCAL: i32 = 156;
pub const CURRENT: i32 = 158;

#[derive(Default)]
pub struct Code {
    bytes: Vec<[u8; 8]>,
    jumps: Vec<(usize, Label)>,
    labels: BTreeMap<Label, usize>,
}
impl Code {
    fn emit(&mut self, opcode: u8, dst: Reg, src: Reg, off: i16, value: i32) {
        assert!(dst <= 10 && src <= 10);
        let [a, b] = off.to_le_bytes();
        let [c, d, e, f] = value.to_le_bytes();
        self.bytes
            .push([opcode, dst | (src << 4), a, b, c, d, e, f])
    }
    pub fn r(&mut self, dst: Reg, src: Reg) {
        self.emit(0xbf, dst, src, 0, 0)
    }
    pub fn imm(&mut self, dst: Reg, n: i32) {
        self.emit(0xb7, dst, 0, 0, n)
    }
    pub fn imm32(&mut self, dst: Reg, n: u32) {
        self.emit(0xb4, dst, 0, 0, n as i32)
    }
    pub fn wide(&mut self, dst: Reg, n: u64) {
        self.emit(0x18, dst, 0, 0, n as i32);
        self.emit(0, 0, 0, 0, (n >> 32) as i32)
    }
    pub fn map(&mut self, dst: Reg, m: &OwnedFd) {
        self.emit(0x18, dst, 1, 0, m.as_raw_fd());
        self.emit(0, 0, 0, 0, 0)
    }
    /// BPF_PSEUDO_MAP_VALUE, one-element array. The verifier resolves
    /// the stable map value address and checks this full-width access.
    pub fn tagged_route(&mut self, device: &OwnedFd, index: Reg, mark: Reg) {
        self.emit(0x18, index, 2, 0, device.as_raw_fd());
        self.emit(0, 0, 0, 0, 0);
        self.load(DW, index, index, 0);
        self.r(mark, index);
        self.emit(0x77, mark, 0, 0, 32); // rsh64
        self.emit(0xbc, index, index, 0, 0); // mov32, sign bit = encrypted DNS
    }
    pub fn route(&mut self, device: &OwnedFd, index: Reg, mark: Reg) {
        self.tagged_route(device, index, mark);
        self.and32(index, i32::MAX);
    }
    pub fn add(&mut self, reg: Reg, value: i32) {
        self.emit(0x07, reg, 0, 0, value)
    }
    pub fn add_reg(&mut self, dst: Reg, src: Reg) {
        self.emit(0x0f, dst, src, 0, 0);
    }
    /// Keep a rolling, big-endian four-byte window for path components.
    pub fn push_byte(&mut self, dst: Reg, src: Reg) {
        self.emit(0x64, dst, 0, 0, 8); // lsh32
        self.emit(0x4c, dst, src, 0, 0); // or32
    }
    pub fn and32(&mut self, dst: Reg, mask: i32) {
        self.emit(0x54, dst, 0, 0, mask)
    }
    pub fn or32(&mut self, dst: Reg, bits: i32) {
        self.emit(0x44, dst, 0, 0, bits)
    }
    pub fn decimal(&mut self, reg: Reg, digit: Reg) {
        self.emit(0x27, reg, 0, 0, 10);
        self.emit(0x0f, reg, digit, 0, 0);
        self.add(reg, -48);
    }
    pub fn gt_reg(&mut self, lhs: Reg, rhs: Reg, label: Label) {
        self.branch(0x2d, lhs, rhs, 0, label)
    }
    pub fn ptr(&mut self, reg: Reg, off: i16) {
        self.r(reg, FP);
        self.add(reg, off.into())
    }
    pub fn load(&mut self, size: u8, dst: Reg, base: Reg, off: i16) {
        self.emit(0x61 | size, dst, base, off, 0)
    }
    pub fn store(&mut self, size: u8, base: Reg, off: i16, src: Reg) {
        self.emit(0x63 | size, base, src, off, 0)
    }
    pub fn put(&mut self, size: u8, base: Reg, off: i16, n: i32) {
        self.emit(0x62 | size, base, 0, off, n)
    }
    pub fn call(&mut self, id: i32) {
        self.emit(0x85, 0, 0, 0, id)
    }
    pub fn kfunc(&mut self, id: u32) {
        self.emit(0x85, 0, 2, 0, id as i32)
    }
    pub fn label(&mut self, name: Label) {
        assert!(self.labels.insert(name, self.bytes.len()).is_none())
    }
    fn branch(&mut self, op: u8, lhs: Reg, rhs: Reg, value: i32, label: Label) {
        self.jumps.push((self.bytes.len(), label));
        self.emit(op, lhs, rhs, 0, value)
    }
    pub fn jump(&mut self, label: Label) {
        self.branch(0x05, 0, 0, 0, label)
    }
    pub fn eq(&mut self, r: Reg, value: i32, label: Label) {
        self.branch(0x15, r, 0, value, label)
    }
    pub fn ne(&mut self, r: Reg, value: i32, label: Label) {
        self.branch(0x55, r, 0, value, label)
    }
    pub fn lt(&mut self, reg: Reg, value: i32, label: Label) {
        self.branch(0xa5, reg, 0, value, label)
    }
    pub fn gt(&mut self, reg: Reg, value: i32, label: Label) {
        self.branch(0x25, reg, 0, value, label)
    }
    pub fn negative(&mut self, reg: Reg, label: Label) {
        self.branch(0xc6, reg, 0, 0, label)
    }
    pub fn ne32(&mut self, r: Reg, value: u32, label: Label) {
        self.branch(0x56, r, 0, value as i32, label)
    }
    pub fn eqr(&mut self, a: Reg, b: Reg, label: Label) {
        self.branch(0x1d, a, b, 0, label)
    }
    pub fn ner(&mut self, a: Reg, b: Reg, label: Label) {
        self.branch(0x5d, a, b, 0, label)
    }
    pub fn exit(&mut self) {
        self.emit(0x95, 0, 0, 0, 0)
    }
    pub fn ret(&mut self, n: i32) {
        self.imm(0, n);
        self.exit()
    }
    pub fn finish(mut self) -> io::Result<Vec<[u8; 8]>> {
        for (src, name) in self.jumps {
            let dst = self
                .labels
                .get(name)
                .copied()
                .ok_or_else(|| io::Error::other(format!("Нет перехода {name}")))?;
            let off = dst
                .checked_sub(src + 1)
                .and_then(|n| i16::try_from(n).ok())
                .ok_or_else(crate::invalid)?;
            self.bytes[src][2..4].copy_from_slice(&off.to_le_bytes());
        }
        Ok(self.bytes)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolves_forward_jumps_only() {
        let mut a = Code::default();
        a.jump("end");
        a.ret(0);
        a.label("end");
        a.ret(1);
        assert_eq!(a.finish().unwrap()[0], [5, 0, 2, 0, 0, 0, 0, 0]);
        let mut a = Code::default();
        a.jump("lost");
        assert!(a.finish().is_err());
        let mut a = Code::default();
        a.label("loop");
        a.jump("loop");
        assert!(a.finish().is_err());
    }
}

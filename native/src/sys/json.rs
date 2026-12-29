//! Borrow immutable JSON objects from the Jansson library already used by
//! nftables. Only the root owns memory. No value can outlive its document.
use std::ffi::{c_int, c_void};
use std::io;
use std::marker::PhantomData;
use std::ptr;

type Raw = *mut c_void;
#[link(name = "jansson")]
unsafe extern "C" {
    fn json_loadb(data: *const u8, len: usize, flags: usize, error: Raw) -> Raw;
    fn json_delete(root: Raw);
    fn json_equal(left: Raw, right: Raw) -> c_int;
    fn json_object_getn(obj: Raw, key: *const u8, size: usize) -> Raw;
    fn json_array_size(arr: Raw) -> usize;
    fn json_array_get(arr: Raw, i: usize) -> Raw;
    fn json_string_value(obj: Raw) -> *const u8;
    fn json_string_length(obj: Raw) -> usize;
    fn json_integer_value(obj: Raw) -> i64;
}

pub struct Document(Raw);
#[derive(Clone, Copy)]
pub struct Value<'a>(Raw, PhantomData<&'a Document>);

impl Document {
    pub fn parse(text: &str) -> io::Result<Self> {
        // SAFETY: exact length. Reject duplicate keys, trailing input and scalar
        // roots. The reference returned by json_loadb is ours alone.
        let raw = unsafe { json_loadb(text.as_ptr(), text.len(), 1, ptr::null_mut()) };
        if raw.is_null() {
            return Err(io::Error::other("invalid JSON document"));
        }
        Ok(Self(raw))
    }
    pub fn root(&self) -> Value<'_> {
        Value(self.0, PhantomData)
    }
}

impl Drop for Document {
    fn drop(&mut self) {
        // SAFETY: no borrowed children can survive this sole owner and the
        // array/object root has never been shared with any other C caller.
        unsafe { json_delete(self.0) };
    }
}

impl<'a> Value<'a> {
    fn kind(self) -> c_int {
        if self.0.is_null() {
            return -1;
        }
        // SAFETY: json_t's first field is the public json_type C enum.
        unsafe { *self.0.cast::<c_int>() }
    }
    /// Deep structural equality of two live, immutable JSON values.
    pub fn same(self, other: Self) -> bool {
        if self.0.is_null() || other.0.is_null() {
            return false;
        }
        // SAFETY: the two parent Documents outlive this call. Jansson
        // treats both arguments as const and does not acquire ownership.
        unsafe { json_equal(self.0, other.0) != 0 }
    }
    pub fn has(self, key: &str) -> bool {
        !self.get(key).0.is_null()
    }
    pub fn get(self, key: &str) -> Self {
        if self.kind() != 0 {
            return Self(ptr::null_mut(), PhantomData);
        }
        // SAFETY: read-only object, borrowed child, explicit key length.
        Self(
            unsafe { json_object_getn(self.0, key.as_ptr(), key.len()) },
            PhantomData,
        )
    }
    pub fn is_array(self) -> bool {
        self.kind() == 1
    }
    pub fn array(self) -> impl ExactSizeIterator<Item = Self> {
        // SAFETY: values borrow the same immutable array and cannot escape 'a.
        let size = if self.is_array() {
            unsafe { json_array_size(self.0) }
        } else {
            0
        };
        (0..size).map(move |i| Self(unsafe { json_array_get(self.0, i) }, PhantomData))
    }
    pub fn text(self) -> Option<&'a str> {
        if self.kind() != 2 {
            return None;
        }
        // SAFETY: Jansson validates UTF-8. Its string storage remains valid
        // until the immutable parent is destroyed.
        let bytes = unsafe {
            std::slice::from_raw_parts(json_string_value(self.0), json_string_length(self.0))
        };
        std::str::from_utf8(bytes).ok()
    }
    pub fn number(self) -> Option<u64> {
        if self.kind() != 3 {
            return None;
        }
        // SAFETY: integer value in a live, validated document.
        unsafe { json_integer_value(self.0) }.try_into().ok()
    }
    pub fn truth(self) -> bool {
        self.kind() == 5
    }
}

pub fn quote(value: &str) -> String {
    use std::fmt::Write;
    let mut s = String::from("\"");
    for c in value.chars() {
        match c {
            '"' | '\\' => {
                s.push('\\');
                s.push(c)
            }
            '\0'..='\u{1f}' => write!(s, "\\u{:04x}", c as u32).unwrap(),
            _ => s.push(c),
        }
    }
    s.push('"');
    s
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn typed_reads_and_roundtrip() {
        let text = "кавычки \" индекс\\\n";
        let d = Document::parse(&format!(r#"{{"n":123,"b":true,"a":[{}]}}"#, quote(text))).unwrap();
        let r = d.root();
        assert_eq!(r.get("n").number(), Some(123));
        assert!(r.get("b").truth());
        assert_eq!(r.get("a").array().next().unwrap().text(), Some(text));
        assert!(!r.has("bad"));
        assert!(r.get("bad").get("key").number().is_none());
        for v in [r#"{"a":1,"a":2}"#, "[] junk", "null", "{"] {
            assert!(Document::parse(v).is_err())
        }
    }
}

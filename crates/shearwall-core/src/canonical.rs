//! RFC 8785 JSON Canonicalization Scheme (JCS) serialization and dual cryptographic
//! hashing (`BLAKE3` + `SHA-256`) implemented in pure `#![no_std]` + `alloc` Rust.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::CoreError;

/// Paired lowercase hexadecimal `BLAKE3` and `SHA-256` digests over identical bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DualDigest {
    /// Lowercase 64-character hexadecimal `BLAKE3` digest.
    pub blake3: String,
    /// Lowercase 64-character hexadecimal `SHA-256` digest.
    pub sha256: String,
}

impl DualDigest {
    /// Computes both `BLAKE3` and `SHA-256` digests over raw bytes.
    #[must_use]
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self {
            blake3: blake3_hex(bytes),
            sha256: sha256_hex(bytes),
        }
    }

    /// Canonicalizes `value` via RFC 8785 JCS and computes both `BLAKE3` and `SHA-256` digests.
    pub fn of_canonical_json<T: Serialize>(value: &T) -> Result<Self, CoreError> {
        let json = canonical_json(value)?;
        Ok(Self::of_bytes(json.as_bytes()))
    }
}

/// Computes a lowercase hexadecimal `BLAKE3` digest over `bytes`.
#[must_use]
pub fn blake3_hex(bytes: &[u8]) -> String {
    let hash = blake3::hash(bytes);
    hex::encode(hash.as_bytes())
}

/// Computes a lowercase hexadecimal `SHA-256` digest over `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    hex::encode(digest)
}

/// Computes a domain-separated, length-prefixed [`DualDigest`] over an ordered slice of parts.
///
/// Each part is framed as `u64_le(part.len()) || part` after the domain separator, preventing
/// canonicalization ambiguity across field boundaries.
#[must_use]
pub fn domain_digest(domain_sep: &[u8], parts: &[&[u8]]) -> DualDigest {
    let mut b3 = blake3::Hasher::new();
    let mut s256 = Sha256::new();

    b3.update(domain_sep);
    s256.update(domain_sep);

    for part in parts {
        let len_le = (part.len() as u64).to_le_bytes();
        b3.update(&len_le);
        b3.update(part);
        s256.update(len_le);
        s256.update(part);
    }

    DualDigest {
        blake3: hex::encode(b3.finalize().as_bytes()),
        sha256: hex::encode(s256.finalize()),
    }
}

/// Serializes any `Serialize` value into deterministic RFC 8785 JCS canonical JSON.
///
/// Object keys are sorted strictly by UTF-16 code unit order per RFC 8785 Section 3.2.3,
/// finite numbers are formatted via ECMAScript/`ryu-js` rules, non-finite floats (`NaN`,
/// `Infinity`) are rejected cleanly, and zero extraneous whitespace is emitted.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, CoreError> {
    let jcs_val = value
        .serialize(JcsSerializer)
        .map_err(|e| CoreError::CanonicalizationError(e.0))?;
    let mut out = String::new();
    write_jcs_value(&jcs_val, &mut out);
    Ok(out)
}

#[derive(Debug, Clone)]
enum JcsValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Array(Vec<JcsValue>),
    Object(Vec<(String, JcsValue)>),
}

#[derive(Debug, Clone)]
struct JcsSerError(String);

impl fmt::Display for JcsSerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for JcsSerError {}

impl ser::Error for JcsSerError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

struct JcsSerializer;

impl ser::Serializer for JcsSerializer {
    type Ok = JcsValue;
    type Error = JcsSerError;
    type SerializeSeq = JcsSeq;
    type SerializeTuple = JcsSeq;
    type SerializeTupleStruct = JcsSeq;
    type SerializeTupleVariant = JcsTupleVariant;
    type SerializeMap = JcsMap;
    type SerializeStruct = JcsStruct;
    type SerializeStructVariant = JcsStructVariant;

    fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Bool(v))
    }

    fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Int(i64::from(v)))
    }

    fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Int(i64::from(v)))
    }

    fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Int(i64::from(v)))
    }

    fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Int(v))
    }

    fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Uint(u64::from(v)))
    }

    fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Uint(u64::from(v)))
    }

    fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Uint(u64::from(v)))
    }

    fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Uint(v))
    }

    fn serialize_f32(self, v: f32) -> Result<Self::Ok, Self::Error> {
        let f = f64::from(v);
        if !f.is_finite() {
            return Err(JcsSerError(format!(
                "non-finite f32 cannot be canonicalized: {v}"
            )));
        }
        Ok(JcsValue::Float(if f == 0.0 { 0.0 } else { f }))
    }

    fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {
        if !v.is_finite() {
            return Err(JcsSerError(format!(
                "non-finite f64 cannot be canonicalized: {v}"
            )));
        }
        Ok(JcsValue::Float(if v == 0.0 { 0.0 } else { v }))
    }

    fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::String(v.to_string()))
    }

    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::String(v.to_string()))
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Array(
            v.iter().map(|&b| JcsValue::Uint(u64::from(b))).collect(),
        ))
    }

    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Null)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Null)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::String(variant.to_string()))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        let inner = value.serialize(self)?;
        Ok(JcsValue::Object(alloc::vec![(variant.to_string(), inner)]))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Ok(JcsSeq(Vec::with_capacity(len.unwrap_or(0))))
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Ok(JcsSeq(Vec::with_capacity(len)))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Ok(JcsSeq(Vec::with_capacity(len)))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Ok(JcsTupleVariant {
            variant: variant.to_string(),
            items: Vec::with_capacity(len),
        })
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Ok(JcsMap {
            entries: Vec::with_capacity(len.unwrap_or(0)),
            next_key: None,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(JcsStruct(Vec::with_capacity(len)))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Ok(JcsStructVariant {
            variant: variant.to_string(),
            entries: Vec::with_capacity(len),
        })
    }
}

struct JcsSeq(Vec<JcsValue>);

impl SerializeSeq for JcsSeq {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.push(value.serialize(JcsSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Array(self.0))
    }
}

impl SerializeTuple for JcsSeq {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.push(value.serialize(JcsSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Array(self.0))
    }
}

impl SerializeTupleStruct for JcsSeq {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.0.push(value.serialize(JcsSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Array(self.0))
    }
}

struct JcsTupleVariant {
    variant: String,
    items: Vec<JcsValue>,
}

impl SerializeTupleVariant for JcsTupleVariant {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.items.push(value.serialize(JcsSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Object(alloc::vec![(
            self.variant,
            JcsValue::Array(self.items)
        )]))
    }
}

struct JcsMap {
    entries: Vec<(String, JcsValue)>,
    next_key: Option<String>,
}

impl SerializeMap for JcsMap {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        let k = key.serialize(JcsSerializer)?;
        let key_str = match k {
            JcsValue::String(s) => s,
            JcsValue::Int(i) => i.to_string(),
            JcsValue::Uint(u) => u.to_string(),
            JcsValue::Bool(b) => b.to_string(),
            other => {
                return Err(JcsSerError(format!(
                    "JSON object keys must be strings or integers, found {other:?}"
                )));
            }
        };
        self.next_key = Some(key_str);
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        let Some(k) = self.next_key.take() else {
            return Err(JcsSerError(String::from(
                "serialize_value called without key",
            )));
        };
        let v = value.serialize(JcsSerializer)?;
        self.entries.push((k, v));
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Object(self.entries))
    }
}

struct JcsStruct(Vec<(String, JcsValue)>);

impl SerializeStruct for JcsStruct {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        let v = value.serialize(JcsSerializer)?;
        self.0.push((key.to_string(), v));
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Object(self.0))
    }
}

struct JcsStructVariant {
    variant: String,
    entries: Vec<(String, JcsValue)>,
}

impl SerializeStructVariant for JcsStructVariant {
    type Ok = JcsValue;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        let v = value.serialize(JcsSerializer)?;
        self.entries.push((key.to_string(), v));
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(JcsValue::Object(alloc::vec![(
            self.variant,
            JcsValue::Object(self.entries)
        )]))
    }
}

fn write_jcs_value(value: &JcsValue, out: &mut String) {
    match value {
        JcsValue::Null => out.push_str("null"),
        JcsValue::Bool(true) => out.push_str("true"),
        JcsValue::Bool(false) => out.push_str("false"),
        JcsValue::Int(i) => out.push_str(&i.to_string()),
        JcsValue::Uint(u) => out.push_str(&u.to_string()),
        JcsValue::Float(f) => {
            if *f == 0.0 {
                out.push('0');
            } else {
                let mut buf = ryu_js::Buffer::new();
                out.push_str(buf.format_finite(*f));
            }
        }
        JcsValue::String(s) => write_canonical_string(s, out),
        JcsValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out);
            }
            out.push(']');
        }
        JcsValue::Object(entries) => {
            let mut sorted: Vec<&(String, JcsValue)> = entries.iter().collect();
            sorted.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
            out.push('{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_string(k, out);
                out.push(':');
                write_jcs_value(v, out);
            }
            out.push('}');
        }
    }
}

fn write_canonical_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Compares two strings by their UTF-16 code unit sequences per RFC 8785 Section 3.2.3.
fn cmp_utf16(a: &str, b: &str) -> Ordering {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (Some(ca), Some(cb)) => match ca.cmp(&cb) {
                Ordering::Equal => continue,
                non_eq => return non_eq,
            },
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::string::String;

    use serde_json::json;

    use super::*;

    #[test]
    fn canonical_json_sorts_keys_and_escapes_control_chars() {
        let val = json!({
            "z": 1,
            "a": "line1\nline2\t\"quoted\"\\\u{0001}",
            "m": [true, false, null, 0]
        });
        let c = canonical_json(&val).unwrap();
        assert_eq!(
            c,
            r#"{"a":"line1\nline2\t\"quoted\"\\\u0001","m":[true,false,null,0],"z":1}"#
        );
    }

    #[test]
    fn canonical_json_normalizes_negative_zero() {
        let mut map = BTreeMap::new();
        map.insert(String::from("neg_zero"), -0.0_f64);
        map.insert(String::from("sample_val"), 12.75_f64);
        let c = canonical_json(&map).unwrap();
        assert_eq!(c, r#"{"neg_zero":0,"sample_val":12.75}"#);
    }

    #[test]
    fn canonical_json_rejects_nan_and_infinity() {
        assert!(matches!(
            canonical_json(&f64::NAN),
            Err(CoreError::CanonicalizationError(_))
        ));
        assert!(matches!(
            canonical_json(&f64::INFINITY),
            Err(CoreError::CanonicalizationError(_))
        ));
        assert!(matches!(
            canonical_json(&f32::NEG_INFINITY),
            Err(CoreError::CanonicalizationError(_))
        ));
    }

    #[test]
    fn domain_digest_separates_boundaries() {
        let d1 = domain_digest(b"domain\0", &[b"ab", b"c"]);
        let d2 = domain_digest(b"domain\0", &[b"a", b"bc"]);
        assert_ne!(d1.blake3, d2.blake3);
        assert_ne!(d1.sha256, d2.sha256);
    }
}

// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use crate::json::{is_float_number, parse_json};
use serde_json::{Number, Value};

pub use crate::json::has_float;

/// Parse one JSON document and return its RFC 8785 canonical bytes.
pub fn canonicalize_json(data: &[u8]) -> Result<Vec<u8>, String> {
    let value = parse_json(data)?;
    Ok(canon(&value))
}

pub fn canon(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canon(&mut out, v);
    out
}

fn write_canon(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::String(s) => write_json_string(out, s),
        Value::Number(n) => write_json_number(out, n),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canon(out, item);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            out.push(b'{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| compare_utf16(a, b));
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_json_string(out, key);
                out.push(b':');
                write_canon(out, &map[*key]);
            }
            out.push(b'}');
        }
    }
}

/// RFC 8785 §3.2.3: object keys are sorted by UTF-16 code units.
fn compare_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    let ua: Vec<u16> = a.encode_utf16().collect();
    let ub: Vec<u16> = b.encode_utf16().collect();
    ua.cmp(&ub)
}

fn write_json_number(out: &mut Vec<u8>, n: &Number) {
    let s = n.to_string();
    if !is_float_number(n) {
        if s == "-0" {
            out.extend_from_slice(b"0");
            return;
        }
        if let Ok(i) = s.parse::<i128>() {
            out.extend_from_slice(i.to_string().as_bytes());
            return;
        }
        out.extend_from_slice(s.as_bytes());
        return;
    }
    match s.parse::<f64>() {
        Ok(f) => out.extend_from_slice(es_number_to_string(f).as_bytes()),
        Err(_) => out.extend_from_slice(s.as_bytes()),
    }
}

/// ECMAScript `Number::toString` for finite IEEE-754 values (RFC 8785 §3.2.2.3).
fn es_number_to_string(f: f64) -> String {
    if f == 0.0 {
        return "0".to_string();
    }
    if !f.is_finite() {
        return f.to_string();
    }
    let mut buf = ryu::Buffer::new();
    let printed = buf.format_finite(f);
    rewrite_ryu_to_es(printed)
}

fn rewrite_ryu_to_es(printed: &str) -> String {
    // ryu emits the shortest round-trip decimal. RFC 8785 then applies the
    // ECMAScript Number::toString layout (no trailing .0, exponent form outside
    // the 1e-6 .. 1e21 window).
    let (sign, rest) = if let Some(r) = printed.strip_prefix('-') {
        ("-", r)
    } else {
        ("", printed)
    };
    if rest == "0" {
        return "0".to_string();
    }
    let (digits, exp) = split_decimal(rest);
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let k = digits.len() as i32;
    let n = exp;
    let rendered = if k <= n && n <= 21 {
        let mut s = digits.to_string();
        s.push_str(&"0".repeat((n - k) as usize));
        s
    } else if 0 < n && n <= 21 {
        let n = n as usize;
        format!("{}.{}", &digits[..n], &digits[n..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{}", "0".repeat((-n) as usize), digits)
    } else {
        let exp_out = n - 1;
        let mant = if digits.len() == 1 {
            digits.to_string()
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        if exp_out >= 0 {
            format!("{mant}e+{exp_out}")
        } else {
            format!("{mant}e{exp_out}")
        }
    };
    format!("{sign}{rendered}")
}

fn split_decimal(rest: &str) -> (String, i32) {
    if let Some((mant, exp_s)) = rest.split_once(['e', 'E']) {
        let exp: i32 = exp_s.parse().unwrap_or(0);
        if let Some((whole, frac)) = mant.split_once('.') {
            let digits = format!("{whole}{frac}");
            (digits, exp + whole.len() as i32)
        } else {
            (mant.to_string(), exp + mant.len() as i32)
        }
    } else if let Some((whole, frac)) = rest.split_once('.') {
        let digits = format!("{whole}{frac}");
        let n = if whole == "0" {
            let leading = frac.chars().take_while(|c| *c == '0').count() as i32;
            -leading
        } else {
            whole.len() as i32
        };
        let digits = digits.trim_start_matches('0');
        (
            if digits.is_empty() {
                "0".into()
            } else {
                digits.into()
            },
            n,
        )
    } else {
        (rest.to_string(), rest.len() as i32)
    }
}

fn write_json_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(br#"\""#),
            '\\' => out.extend_from_slice(br#"\\"#),
            '\u{0008}' => out.extend_from_slice(br#"\b"#),
            '\u{000c}' => out.extend_from_slice(br#"\f"#),
            '\n' => out.extend_from_slice(br#"\n"#),
            '\r' => out.extend_from_slice(br#"\r"#),
            '\t' => out.extend_from_slice(br#"\t"#),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

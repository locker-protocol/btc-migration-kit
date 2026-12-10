//! A small JSON Schema checker for the keywords `schema/exposure-report-1.schema.json`
//! uses. It refuses any keyword or pattern it does not implement, so that a
//! schema change can never be skipped silently.

use serde_json::Value;

fn check_pattern(pattern: &str, s: &str) -> Result<bool, String> {
    let hex = |s: &str, n: Option<usize>| {
        s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) && n.is_none_or(|n| s.len() == n)
    };
    Ok(match pattern {
        "^[0-9a-f]{8}$" => hex(s, Some(8)),
        "^[0-9a-f]{40}$" => hex(s, Some(40)),
        "^[0-9a-f]{64}$" => hex(s, Some(64)),
        "^sha256:[0-9a-f]{64}$" => s.strip_prefix("sha256:").is_some_and(|h| hex(h, Some(64))),
        "^[0-9a-f]{64}:[0-9]+$" => s
            .split_once(':')
            .is_some_and(|(t, v)| hex(t, Some(64)) && !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())),
        "^([0-9a-f]{2})*$" => hex(s, None) && s.len().is_multiple_of(2),
        "^[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{8}$" => {
            s.len() == 8 && s.chars().all(|c| "qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(c))
        }
        other => return Err(format!("the checker does not implement pattern {other}")),
    })
}

fn type_matches(name: &str, v: &Value) -> Result<bool, String> {
    Ok(match name {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "integer" => v.is_u64() || v.is_i64(),
        other => return Err(format!("the checker does not implement type {other}")),
    })
}

/// Checks `value` against `schema`; `root` resolves `#/$defs/...` references.
pub fn check(root: &Value, schema: &Value, value: &Value, path: &str, errors: &mut Vec<String>) {
    let Some(obj) = schema.as_object() else {
        errors.push(format!("{path}: schema is not an object"));
        return;
    };
    for (keyword, arg) in obj {
        match keyword.as_str() {
            "$schema" | "title" | "description" | "$defs" => {}
            "$ref" => {
                let name = arg.as_str().and_then(|r| r.strip_prefix("#/$defs/"));
                match name.and_then(|n| root["$defs"].get(n)) {
                    Some(target) => check(root, target, value, path, errors),
                    None => errors.push(format!("{path}: unresolved reference {arg}")),
                }
            }
            "type" => {
                let names: Vec<&str> = match arg {
                    Value::String(s) => vec![s.as_str()],
                    Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                    _ => vec![],
                };
                let mut any = false;
                for n in names {
                    match type_matches(n, value) {
                        Ok(true) => any = true,
                        Ok(false) => {}
                        Err(e) => errors.push(e),
                    }
                }
                if !any {
                    errors.push(format!("{path}: expected type {arg}, got {value}"));
                }
            }
            "const" => {
                if value != arg {
                    errors.push(format!("{path}: expected {arg}, got {value}"));
                }
            }
            "enum" => {
                if !arg.as_array().is_some_and(|a| a.contains(value)) {
                    errors.push(format!("{path}: {value} is not one of {arg}"));
                }
            }
            "pattern" => {
                if let Some(s) = value.as_str() {
                    match check_pattern(arg.as_str().unwrap_or(""), s) {
                        Ok(true) => {}
                        Ok(false) => errors.push(format!("{path}: {s:?} does not match {arg}")),
                        Err(e) => errors.push(e),
                    }
                }
            }
            "maxLength" => {
                if let (Some(s), Some(max)) = (value.as_str(), arg.as_u64()) {
                    if s.chars().count() as u64 > max {
                        errors.push(format!("{path}: longer than {max} characters"));
                    }
                }
            }
            "minimum" => {
                if let (Some(v), Some(min)) = (value.as_i64().or(value.as_u64().map(|u| u as i64)), arg.as_i64()) {
                    if v < min {
                        errors.push(format!("{path}: {v} is below {min}"));
                    }
                }
            }
            "required" => {
                if let Some(map) = value.as_object() {
                    for name in arg.as_array().into_iter().flatten().filter_map(Value::as_str) {
                        if !map.contains_key(name) {
                            errors.push(format!("{path}: missing {name}"));
                        }
                    }
                }
            }
            "properties" => {
                if let Some(map) = value.as_object() {
                    for (name, sub) in arg.as_object().into_iter().flatten() {
                        if let Some(v) = map.get(name) {
                            check(root, sub, v, &format!("{path}.{name}"), errors);
                        }
                    }
                }
            }
            "additionalProperties" => {
                if arg != &Value::Bool(false) {
                    errors.push(format!("{path}: the checker only implements additionalProperties: false"));
                } else if let Some(map) = value.as_object() {
                    let allowed = obj.get("properties").and_then(Value::as_object);
                    for name in map.keys() {
                        if !allowed.is_some_and(|a| a.contains_key(name)) {
                            errors.push(format!("{path}: unexpected member {name}"));
                        }
                    }
                }
            }
            "items" => {
                if let Some(items) = value.as_array() {
                    for (i, item) in items.iter().enumerate() {
                        check(root, arg, item, &format!("{path}[{i}]"), errors);
                    }
                }
            }
            "allOf" => {
                for sub in arg.as_array().into_iter().flatten() {
                    check(root, sub, value, path, errors);
                }
            }
            "if" => {
                let mut failed = Vec::new();
                check(root, arg, value, path, &mut failed);
                let branch = if failed.is_empty() { obj.get("then") } else { obj.get("else") };
                if let Some(branch) = branch {
                    check(root, branch, value, path, errors);
                }
            }
            // Applied by "if".
            "then" | "else" => {}
            "oneOf" => {
                let alternatives = arg.as_array().cloned().unwrap_or_default();
                let passing = alternatives
                    .iter()
                    .filter(|alt| {
                        let mut e = Vec::new();
                        check(root, alt, value, path, &mut e);
                        e.is_empty()
                    })
                    .count();
                if passing != 1 {
                    errors.push(format!("{path}: {passing} alternatives of oneOf match {value}"));
                }
            }
            other => errors.push(format!("{path}: the checker does not implement keyword {other}")),
        }
    }
}

/// All errors of `value` against the root schema.
pub fn errors(schema: &Value, value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    check(schema, schema, value, "$", &mut out);
    out
}

//! Pure Terraform functions evaluated statically on known values.
//!
//! Each function takes already evaluated arguments. It returns None when an
//! argument has the wrong shape, so the caller keeps the expression unknown.

use std::collections::BTreeMap;

use rustmaninoff_ir::Value;

/// Whether static evaluation implements this function name.
pub(crate) fn supported(name: &str) -> bool {
    matches!(
        name,
        "merge"
            | "lookup"
            | "length"
            | "format"
            | "concat"
            | "tostring"
            | "tonumber"
            | "tobool"
            | "coalesce"
            | "coalescelist"
            | "lower"
            | "upper"
            | "trimspace"
            | "join"
            | "split"
            | "keys"
            | "values"
            | "contains"
            | "compact"
            | "flatten"
            | "distinct"
            | "element"
            | "toset"
            | "tolist"
            | "tomap"
    )
}

/// Apply a supported function to known arguments.
pub(crate) fn call(name: &str, args: &[Value]) -> Option<Value> {
    if args.iter().any(|a| matches!(a, Value::Unknown { .. })) {
        return None;
    }
    match (name, args) {
        ("tolist" | "tomap", [v]) => Some(v.clone()),
        ("toset", [Value::Array(items)]) => Some(Value::Array(distinct(items))),
        ("toset", [v]) => Some(v.clone()),
        ("merge", _) => {
            let mut out = BTreeMap::new();
            for arg in args {
                match arg {
                    Value::Object(map) => out.extend(map.clone()),
                    Value::Null => {}
                    _ => return None,
                }
            }
            Some(Value::Object(out))
        }
        ("lookup", [Value::Object(map), key, rest @ ..]) if rest.len() <= 1 => {
            match map.get(&text(key)?) {
                Some(v) => Some(v.clone()),
                None => rest.first().cloned(),
            }
        }
        ("length", [Value::Array(items)]) => Some(Value::Number(items.len().into())),
        ("length", [Value::Object(map)]) => Some(Value::Number(map.len().into())),
        ("length", [Value::String(s)]) => Some(Value::Number(s.chars().count().into())),
        ("format", [fmt, rest @ ..]) => format(&text(fmt)?, rest).map(Value::string),
        ("concat", _) => {
            let mut out = Vec::new();
            for arg in args {
                let Value::Array(items) = arg else {
                    return None;
                };
                out.extend(items.iter().cloned());
            }
            Some(Value::Array(out))
        }
        ("tostring", [Value::Null]) => Some(Value::Null),
        ("tostring", [v]) => text(v).map(Value::string),
        ("tonumber", [Value::Number(n)]) => Some(Value::Number(n.clone())),
        ("tonumber", [Value::String(s)]) => number(s.trim()),
        ("tonumber", [Value::Null]) => Some(Value::Null),
        ("tobool", [Value::Bool(b)]) => Some(Value::Bool(*b)),
        ("tobool", [Value::String(s)]) => match s.as_str() {
            "true" => Some(Value::Bool(true)),
            "false" => Some(Value::Bool(false)),
            _ => None,
        },
        ("tobool", [Value::Null]) => Some(Value::Null),
        ("coalesce", _) => args
            .iter()
            .find(|v| !matches!(v, Value::Null) && !matches!(v, Value::String(s) if s.is_empty()))
            .cloned(),
        ("coalescelist", _) => args
            .iter()
            .find(|v| matches!(v, Value::Array(items) if !items.is_empty()))
            .cloned(),
        ("lower", [Value::String(s)]) => Some(Value::string(s.to_lowercase())),
        ("upper", [Value::String(s)]) => Some(Value::string(s.to_uppercase())),
        ("trimspace", [Value::String(s)]) => Some(Value::string(s.trim().to_string())),
        ("join", [sep, lists @ ..]) if !lists.is_empty() => {
            let sep = text(sep)?;
            let mut parts = Vec::new();
            for list in lists {
                let Value::Array(items) = list else {
                    return None;
                };
                for item in items {
                    parts.push(text(item)?);
                }
            }
            Some(Value::string(parts.join(&sep)))
        }
        ("split", [sep, Value::String(s)]) => {
            let sep = text(sep)?;
            if sep.is_empty() {
                return None;
            }
            Some(Value::Array(
                s.split(sep.as_str())
                    .map(|p| Value::String(p.to_string()))
                    .collect(),
            ))
        }
        ("keys", [Value::Object(map)]) => Some(Value::Array(
            map.keys().map(|k| Value::String(k.clone())).collect(),
        )),
        ("values", [Value::Object(map)]) => Some(Value::Array(map.values().cloned().collect())),
        ("contains", [Value::Array(items), v]) => Some(Value::Bool(items.contains(v))),
        ("compact", [Value::Array(items)]) => Some(Value::Array(
            items
                .iter()
                .filter(|v| {
                    !matches!(v, Value::Null) && !matches!(v, Value::String(s) if s.is_empty())
                })
                .cloned()
                .collect(),
        )),
        ("flatten", [Value::Array(items)]) => {
            let mut out = Vec::new();
            flatten_into(items, &mut out);
            Some(Value::Array(out))
        }
        ("distinct", [Value::Array(items)]) => Some(Value::Array(distinct(items))),
        ("element", [Value::Array(items), Value::Number(n)]) if !items.is_empty() => {
            let index = usize::try_from(n.as_u64()?).ok()? % items.len();
            Some(items[index].clone())
        }
        _ => None,
    }
}

fn distinct(items: &[Value]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for item in items {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

fn flatten_into(items: &[Value], out: &mut Vec<Value>) {
    for item in items {
        match item {
            Value::Array(inner) => flatten_into(inner, out),
            other => out.push(other.clone()),
        }
    }
}

fn number(s: &str) -> Option<Value> {
    if let Ok(i) = s.parse::<i64>() {
        return Some(Value::Number(i.into()));
    }
    serde_json::Number::from_f64(s.parse::<f64>().ok()?).map(Value::Number)
}

/// String form of a primitive, as Terraform converts it.
fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Terraform format with the verbs %s, %d, %v, %t, %q and %%. Flags, widths and
/// other verbs are not evaluated.
fn format(fmt: &str, args: &[Value]) -> Option<String> {
    let mut out = String::new();
    let mut next = args.iter();
    let mut chars = fmt.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        let verb = chars.next()?;
        if verb == '%' {
            out.push('%');
            continue;
        }
        let arg = next.next()?;
        match verb {
            's' | 'v' => out.push_str(&text(arg)?),
            'd' => match arg {
                Value::Number(n) => out.push_str(&n.as_i64()?.to_string()),
                Value::String(s) => out.push_str(&s.trim().parse::<i64>().ok()?.to_string()),
                _ => return None,
            },
            't' => match arg {
                Value::Bool(b) => out.push_str(&b.to_string()),
                _ => return None,
            },
            'q' => out.push_str(&serde_json::to_string(&text(arg)?).ok()?),
            _ => return None,
        }
    }
    if next.next().is_some() {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Value {
        Value::String(v.to_string())
    }
    fn n(v: i64) -> Value {
        Value::Number(v.into())
    }
    fn obj(pairs: &[(&str, Value)]) -> Value {
        Value::Object(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        )
    }

    #[test]
    fn merge_lookup_length() {
        let a = obj(&[("x", n(1)), ("y", n(2))]);
        let b = obj(&[("y", n(3))]);
        let merged = call("merge", &[a, b]).unwrap();
        assert_eq!(merged, obj(&[("x", n(1)), ("y", n(3))]));
        assert_eq!(call("lookup", &[merged.clone(), s("y")]), Some(n(3)));
        assert_eq!(
            call("lookup", &[merged.clone(), s("z"), s("d")]),
            Some(s("d"))
        );
        assert_eq!(call("lookup", &[merged.clone(), s("z")]), None);
        assert_eq!(call("length", &[merged]), Some(n(2)));
        assert_eq!(call("length", &[Value::Array(vec![n(1); 3])]), Some(n(3)));
        assert_eq!(call("length", &[s("abc")]), Some(n(3)));
    }

    #[test]
    fn format_verbs() {
        assert_eq!(
            call(
                "format",
                &[s("%s-%d-%v%%"), s("logs"), n(3), Value::Bool(true)]
            ),
            Some(s("logs-3-true%"))
        );
        assert_eq!(call("format", &[s("%q"), s("a")]), Some(s("\"a\"")));
        assert_eq!(call("format", &[s("%5s"), s("a")]), None);
        assert_eq!(call("format", &[s("%s %s"), s("a")]), None);
    }

    #[test]
    fn lists_and_conversions() {
        let l = |items: &[Value]| Value::Array(items.to_vec());
        assert_eq!(
            call("concat", &[l(&[n(1)]), l(&[n(2), n(3)])]),
            Some(l(&[n(1), n(2), n(3)]))
        );
        assert_eq!(call("tostring", &[n(5)]), Some(s("5")));
        assert_eq!(call("tonumber", &[s("42")]), Some(n(42)));
        assert_eq!(
            call("coalesce", &[Value::Null, s(""), s("b")]),
            Some(s("b"))
        );
        assert_eq!(
            call("coalescelist", &[l(&[]), l(&[n(1)])]),
            Some(l(&[n(1)]))
        );
        assert_eq!(
            call("join", &[s(","), l(&[s("a"), s("b")])]),
            Some(s("a,b"))
        );
        assert_eq!(
            call("compact", &[l(&[s("a"), s(""), Value::Null])]),
            Some(l(&[s("a")]))
        );
        assert_eq!(call("toset", &[l(&[s("a"), s("a")])]), Some(l(&[s("a")])));
        assert_eq!(call("element", &[l(&[s("a"), s("b")]), n(3)]), Some(s("b")));
        let unknown = Value::Unknown { expr: "x".into() };
        assert_eq!(call("concat", &[l(&[n(1)]), unknown]), None);
    }
}

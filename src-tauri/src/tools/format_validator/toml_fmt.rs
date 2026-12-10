//! TOML through the `toml` crate, which reports byte spans for errors and
//! rejects duplicate keys and tables itself.

use serde_json::{Map, Number, Value};

use super::core::{Collector, FvError, LineIndex, MAX_DEPTH};

fn parse(text: &str) -> Result<toml::Table, toml::de::Error> {
    toml::from_str::<toml::Table>(text)
}

/// Validate TOML text.
pub fn validate(text: &str, rep: &mut Collector, idx: &LineIndex) {
    match parse(text) {
        Err(e) => {
            let (l, c) = idx.pos(e.span().map_or(0, |s| s.start));
            rep.error(l, c, "syntax", e.message().trim().to_string());
        }
        Ok(table) => {
            let tables = table.values().filter(|v| v.is_table()).count();
            rep.stat("Top-level keys", table.len() - tables);
            rep.stat("Tables", tables);
            rep.outline_label = "Top-level keys and tables".into();
            for (k, v) in &table {
                if v.is_table() {
                    rep.outline(format!("[{k}]"));
                } else if matches!(v, toml::Value::Array(a) if a.iter().all(toml::Value::is_table) && !a.is_empty())
                {
                    rep.outline(format!("[[{k}]]"));
                } else {
                    rep.outline(k.clone());
                }
            }
        }
    }
}

fn invalid(e: toml::de::Error, text: &str) -> FvError {
    let (l, c) = LineIndex::new(text).pos(e.span().map_or(0, |s| s.start));
    FvError::Invalid(format!(
        "not valid TOML: {} (line {l}, column {c})",
        e.message().trim()
    ))
}

/// Re-emit TOML in the crate's pretty style.
pub fn pretty(text: &str) -> Result<String, FvError> {
    let table = parse(text).map_err(|e| invalid(e, text))?;
    toml::to_string_pretty(&table).map_err(|e| FvError::Invalid(e.to_string()))
}

fn value_to_json(v: &toml::Value) -> Value {
    match v {
        toml::Value::String(s) => Value::String(s.clone()),
        toml::Value::Integer(i) => Value::Number((*i).into()),
        toml::Value::Float(f) => {
            Number::from_f64(*f).map_or_else(|| Value::String(f.to_string()), Value::Number)
        }
        toml::Value::Boolean(b) => Value::Bool(*b),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
        toml::Value::Array(a) => Value::Array(a.iter().map(value_to_json).collect()),
        toml::Value::Table(t) => table_to_json(t),
    }
}

fn table_to_json(t: &toml::Table) -> Value {
    Value::Object(
        t.iter()
            .map(|(k, v)| (k.clone(), value_to_json(v)))
            .collect::<Map<_, _>>(),
    )
}

/// Parse TOML into a JSON value. Datetimes become strings.
pub fn to_json(text: &str) -> Result<Value, FvError> {
    Ok(table_to_json(&parse(text).map_err(|e| invalid(e, text))?))
}

fn json_to_value(v: &Value, path: &str, depth: usize) -> Result<toml::Value, FvError> {
    if depth > MAX_DEPTH {
        return Err(FvError::Invalid(format!(
            "nesting is deeper than {MAX_DEPTH} levels"
        )));
    }
    Ok(match v {
        Value::Null => {
            return Err(FvError::Unsupported(format!(
                "TOML has no null; `{}` is null",
                if path.is_empty() { "(root)" } else { path }
            )));
        }
        Value::Bool(b) => toml::Value::Boolean(*b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => toml::Value::Integer(i),
            None => toml::Value::Float(n.as_f64().unwrap_or(f64::NAN)),
        },
        Value::String(s) => toml::Value::String(s.clone()),
        Value::Array(a) => toml::Value::Array(
            a.iter()
                .enumerate()
                .map(|(i, x)| json_to_value(x, &format!("{path}[{i}]"), depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(m) => {
            let mut t = toml::Table::new();
            for (k, x) in m {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                t.insert(k.clone(), json_to_value(x, &p, depth + 1)?);
            }
            toml::Value::Table(t)
        }
    })
}

/// TOML text from a JSON value, which must be an object.
pub fn from_json(v: &Value) -> Result<String, FvError> {
    match json_to_value(v, "", 0)? {
        toml::Value::Table(t) => {
            toml::to_string_pretty(&t).map_err(|e| FvError::Invalid(e.to_string()))
        }
        _ => Err(FvError::Unsupported(
            "TOML needs a table (key/value mapping) at the top level".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::super::core::{Format, Options, validate as run};

    #[test]
    fn valid_toml_outline() {
        let v = run(
            "title = \"x\"\n[owner]\nname = \"a\"\n[[srv]]\nip = \"192.0.2.1\"\n",
            Format::Toml,
            &Options::default(),
        )
        .unwrap();
        assert!(v.valid);
        assert_eq!(v.outline, vec!["title", "[owner]", "[[srv]]"]);
    }

    #[test]
    fn duplicate_key_position() {
        let v = run("a = 1\nb = 2\na = 3\n", Format::Toml, &Options::default()).unwrap();
        assert!(!v.valid);
        assert_eq!(v.issues[0].line, 3);
        assert!(v.issues[0].message.contains("duplicate"));
    }

    #[test]
    fn bad_value_position() {
        let v = run(
            "[s]\nhost = example.com\n",
            Format::Toml,
            &Options::default(),
        )
        .unwrap();
        assert!(!v.valid);
        assert_eq!((v.issues[0].line, v.issues[0].column), (2, 8));
    }

    #[test]
    fn datetimes_convert_to_strings() {
        let j = super::to_json("d = 1979-05-27T07:32:00Z\n").unwrap();
        assert_eq!(j, serde_json::json!({"d": "1979-05-27T07:32:00Z"}));
    }
}

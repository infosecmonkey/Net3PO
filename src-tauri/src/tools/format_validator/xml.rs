//! XML well-formedness with `quick-xml`: matching tags, one root element,
//! attribute syntax and duplicates, entity references and stray text. No DTD
//! or schema validation, and external entities are never fetched.

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, Writer, XmlVersion};
use serde_json::{Map, Value};

use super::core::{Collector, FvError, LineIndex, MAX_DEPTH};

/// Entities every XML parser knows without a DTD.
const PREDEFINED: &[&str] = &["lt", "gt", "amp", "apos", "quot"];

/// Validate XML text.
pub fn validate(text: &str, rep: &mut Collector, idx: &LineIndex) {
    let mut reader = Reader::from_str(text);
    reader.config_mut().check_end_names = true;
    let mut stack: Vec<(String, usize)> = Vec::new();
    let mut roots = 0usize;
    let mut elements = 0usize;
    let mut max_depth = 0usize;
    let mut has_doctype = false;
    let mut root_name = String::new();
    let mut first_event = true;

    loop {
        let start = usize::try_from(reader.buffer_position()).unwrap_or(0);
        let ev = match reader.read_event() {
            Ok(ev) => ev,
            Err(e) => {
                let at = usize::try_from(reader.error_position()).unwrap_or(0);
                let (l, c) = idx.pos(at);
                rep.error(l, c, "syntax", e.to_string());
                return summarize(rep, elements, max_depth, &root_name);
            }
        };
        let (l, c) = idx.pos(start);
        let was_first = first_event;
        first_event = false;
        match ev {
            Event::Eof => break,
            Event::Start(ref e) | Event::Empty(ref e) => {
                elements += 1;
                let name = AsRef::<str>::as_ref(&e.name()).to_string();
                if stack.is_empty() {
                    roots += 1;
                    if roots == 1 {
                        root_name = name.clone();
                    } else if roots == 2 {
                        rep.error(
                            l,
                            c,
                            "multiple-roots",
                            format!("second root element <{name}>; XML allows exactly one"),
                        );
                    }
                } else if stack.len() == 1 {
                    rep.outline(name.clone());
                }
                for attr in e.attributes().with_checks(true) {
                    match attr {
                        Err(err) => {
                            rep.error(l, c, "attribute", format!("in <{name}>: {err}"));
                            break;
                        }
                        Ok(a) => {
                            if let Err(err) = a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                            {
                                rep.error(l, c, "entity", format!("in <{name}> attribute: {err}"));
                            }
                        }
                    }
                }
                if matches!(ev, Event::Start(_)) {
                    stack.push((name, start));
                    max_depth = max_depth.max(stack.len());
                    if stack.len() > MAX_DEPTH {
                        rep.error(
                            l,
                            c,
                            "depth",
                            format!("nesting is deeper than {MAX_DEPTH} levels"),
                        );
                        return summarize(rep, elements, max_depth, &root_name);
                    }
                }
            }
            Event::End(_) => {
                stack.pop();
            }
            Event::Text(t) => {
                if stack.is_empty() && !t.trim().is_empty() {
                    rep.error(l, c, "stray-text", "text outside the root element");
                }
            }
            Event::CData(_) if stack.is_empty() => {
                rep.error(l, c, "stray-text", "CDATA outside the root element");
            }
            Event::GeneralRef(r) => {
                if stack.is_empty() {
                    rep.error(
                        l,
                        c,
                        "stray-text",
                        "entity reference outside the root element",
                    );
                } else if r.is_char_ref() {
                    if let Err(e) = r.resolve_char_ref() {
                        rep.error(l, c, "entity", e.to_string());
                    } else if r.resolve_char_ref().ok().flatten().is_none() {
                        rep.error(
                            l,
                            c,
                            "entity",
                            format!("invalid character reference &{};", &*r),
                        );
                    }
                } else if !PREDEFINED.contains(&&*r) && !has_doctype {
                    rep.error(
                        l,
                        c,
                        "entity",
                        format!("undefined entity &{};  (only lt, gt, amp, apos and quot exist without a DTD)", &*r),
                    );
                }
            }
            Event::Decl(_) => {
                if !was_first || start != 0 {
                    rep.error(
                        l,
                        c,
                        "declaration",
                        "XML declaration must be the very first thing in the file",
                    );
                }
            }
            Event::DocType(_) => {
                has_doctype = true;
                rep.info(
                    l,
                    c,
                    "doctype",
                    "DOCTYPE present; the DTD is not loaded or checked",
                );
            }
            _ => {}
        }
    }
    if let Some((name, at)) = stack.first() {
        let (l, c) = idx.pos(*at);
        rep.error(l, c, "unclosed", format!("<{name}> is never closed"));
    }
    if roots == 0 {
        rep.error(1, 1, "no-root", "no root element");
    }
    summarize(rep, elements, max_depth, &root_name);
}

fn summarize(rep: &mut Collector, elements: usize, depth: usize, root: &str) {
    if !root.is_empty() {
        rep.stat("Root element", root);
    }
    rep.stat("Elements", elements);
    rep.stat("Max depth", depth);
    rep.outline_label = "Children of the root".into();
}

/// Re-indent (`Some(indent)`, 0 for tab) or minify (`None`) XML.
pub fn reformat(text: &str, indent: Option<u8>) -> Result<String, FvError> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut writer = match indent {
        Some(0) => Writer::new_with_indent(Vec::new(), b'\t', 1),
        Some(n) => Writer::new_with_indent(Vec::new(), b' ', usize::from(n.min(8))),
        None => Writer::new(Vec::new()),
    };
    let mut depth = 0usize;
    loop {
        let ev = reader.read_event().map_err(|e| {
            let at = usize::try_from(reader.error_position()).unwrap_or(0);
            let (l, c) = LineIndex::new(text).pos(at);
            FvError::Invalid(format!("not well-formed XML: {e} (line {l}, column {c})"))
        })?;
        match ev {
            Event::Eof => break,
            Event::Start(_) => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(FvError::Invalid(format!(
                        "nesting is deeper than {MAX_DEPTH} levels"
                    )));
                }
            }
            Event::End(_) => depth = depth.saturating_sub(1),
            _ => {}
        }
        writer
            .write_event(ev)
            .map_err(|e| FvError::Invalid(e.to_string()))?;
    }
    let mut out = String::from_utf8_lossy(&writer.into_inner()).into_owned();
    if indent.is_some() {
        out.push('\n');
    }
    Ok(out)
}

/// An element being built during XML to JSON conversion.
struct Frame {
    name: String,
    map: Map<String, Value>,
    text: String,
}

impl Frame {
    fn open(e: &BytesStart) -> Result<Self, FvError> {
        let name = AsRef::<str>::as_ref(&e.name()).to_string();
        let mut map = Map::new();
        for attr in e.attributes().with_checks(true) {
            let a = attr.map_err(|err| FvError::Invalid(format!("in <{name}>: {err}")))?;
            let key = AsRef::<str>::as_ref(&a.key).to_string();
            let val = a
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|err| FvError::Invalid(format!("in <{name}> attribute: {err}")))?;
            map.insert(format!("@{key}"), Value::String(val.into_owned()));
        }
        Ok(Frame {
            name,
            map,
            text: String::new(),
        })
    }

    /// Text only: a string (null when empty). Otherwise an object with the
    /// attributes, children and `#text`.
    fn into_value(mut self) -> (String, Value) {
        let text = self.text.trim();
        let v = if self.map.is_empty() {
            if text.is_empty() {
                Value::Null
            } else {
                Value::String(text.to_string())
            }
        } else {
            if !text.is_empty() {
                self.map
                    .insert("#text".into(), Value::String(text.to_string()));
            }
            Value::Object(self.map)
        };
        (self.name, v)
    }
}

/// Add a child to its parent; a repeated name turns into an array.
fn add_child(map: &mut Map<String, Value>, name: String, v: Value) {
    match map.get_mut(&name) {
        Some(Value::Array(a)) => a.push(v),
        Some(existing) => {
            let first = existing.take();
            *existing = Value::Array(vec![first, v]);
        }
        None => {
            map.insert(name, v);
        }
    }
}

/// Convert XML to JSON: `{"root": ...}` with attributes as `@name`, text as
/// `#text` when the element also has attributes or children, and repeated
/// elements as arrays. Comments, processing instructions and the DOCTYPE are
/// dropped. Nesting is limited to [`MAX_DEPTH`].
pub fn to_json(text: &str) -> Result<Value, FvError> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().check_end_names = true;
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Value> = None;
    let finish = |f: Frame, stack: &mut Vec<Frame>, root: &mut Option<Value>| {
        let (name, v) = f.into_value();
        match stack.last_mut() {
            Some(p) => add_child(&mut p.map, name, v),
            None => {
                if root.is_some() {
                    return Err(FvError::Invalid(format!(
                        "second root element <{name}>; XML allows exactly one"
                    )));
                }
                let mut m = Map::new();
                m.insert(name, v);
                *root = Some(Value::Object(m));
            }
        }
        Ok(())
    };
    loop {
        let ev = reader.read_event().map_err(|e| {
            let at = usize::try_from(reader.error_position()).unwrap_or(0);
            let (l, c) = LineIndex::new(text).pos(at);
            FvError::Invalid(format!("not well-formed XML: {e} (line {l}, column {c})"))
        })?;
        match ev {
            Event::Eof => break,
            Event::Start(e) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(FvError::Invalid(format!(
                        "nesting is deeper than {MAX_DEPTH} levels"
                    )));
                }
                stack.push(Frame::open(&e)?);
            }
            Event::Empty(e) => finish(Frame::open(&e)?, &mut stack, &mut root)?,
            Event::End(_) => {
                let f = stack
                    .pop()
                    .ok_or_else(|| FvError::Invalid("closing tag without an opening tag".into()))?;
                finish(f, &mut stack, &mut root)?;
            }
            Event::Text(t) => {
                if let Some(f) = stack.last_mut() {
                    f.text.push_str(&t.xml_content(XmlVersion::Implicit1_0));
                }
            }
            Event::CData(c) => {
                if let Some(f) = stack.last_mut() {
                    f.text.push_str(&c.into_inner());
                }
            }
            Event::GeneralRef(r) => {
                if let Some(f) = stack.last_mut() {
                    if r.is_char_ref() {
                        if let Ok(Some(ch)) = r.resolve_char_ref() {
                            f.text.push(ch);
                        }
                    } else {
                        match &*r {
                            "lt" => f.text.push('<'),
                            "gt" => f.text.push('>'),
                            "amp" => f.text.push('&'),
                            "apos" => f.text.push('\''),
                            "quot" => f.text.push('"'),
                            other => {
                                f.text.push('&');
                                f.text.push_str(other);
                                f.text.push(';');
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(f) = stack.last() {
        return Err(FvError::Invalid(format!("<{}> is never closed", f.name)));
    }
    root.ok_or_else(|| FvError::Invalid("there is no root element".into()))
}

#[cfg(test)]
mod tests {
    use super::super::core::{Format, Options, Validation, validate as run};

    fn check(t: &str) -> Validation {
        run(t, Format::Xml, &Options::default()).unwrap()
    }

    #[test]
    fn valid_xml_outline() {
        let v = check("<?xml version=\"1.0\"?>\n<cfg><a x=\"1\"/><b>t &amp; u</b></cfg>\n");
        assert!(v.valid, "{:?}", v.issues);
        assert_eq!(v.outline, vec!["a", "b"]);
    }

    #[test]
    fn mismatched_tag() {
        let v = check("<a>\n  <b></c>\n</a>");
        assert!(!v.valid);
        assert_eq!(v.issues[0].line, 2);
    }

    #[test]
    fn unclosed_and_multiple_roots() {
        let v = check("<a></a>\n<b>");
        assert!(!v.valid);
        let r: Vec<_> = v.issues.iter().map(|i| i.rule).collect();
        assert!(r.contains(&"multiple-roots"), "{r:?}");
    }

    #[test]
    fn duplicate_attribute_and_bad_entity() {
        let v = check("<a x=\"1\" x=\"2\"/>");
        assert!(!v.valid);
        assert_eq!(v.issues[0].rule, "attribute");
        let v = check("<a>&nbsp;</a>");
        assert!(!v.valid);
        assert_eq!(v.issues[0].rule, "entity");
        assert_eq!(v.issues[0].column, 4);
    }

    #[test]
    fn stray_text_and_late_declaration() {
        let v = check("<a/>junk");
        assert_eq!(v.issues[0].rule, "stray-text");
        let v = check("\n<?xml version=\"1.0\"?><a/>");
        assert_eq!(v.issues[0].rule, "declaration");
    }

    #[test]
    fn reformat_and_minify() {
        let src = "<a><b x=\"1\">t</b>\n   <c/></a>";
        assert_eq!(
            super::reformat(src, Some(2)).unwrap(),
            "<a>\n  <b x=\"1\">t</b>\n  <c/>\n</a>\n"
        );
        assert_eq!(
            super::reformat(src, None).unwrap(),
            "<a><b x=\"1\">t</b><c/></a>"
        );
        assert!(super::reformat("<a><b></a>", Some(2)).is_err());
    }

    #[test]
    fn xml_to_json_shapes() {
        let v = super::to_json(
            "<?xml version=\"1.0\"?>\n<!-- c --><hosts site=\"lab\"><host id=\"1\">fw &amp; vpn</host><host id=\"2\"/><note>a &#65;<![CDATA[<b>]]></note><empty/></hosts>",
        )
        .unwrap();
        let h = &v["hosts"];
        assert_eq!(h["@site"], "lab");
        assert_eq!(h["host"][0]["@id"], "1");
        assert_eq!(h["host"][0]["#text"], "fw & vpn");
        assert_eq!(h["host"][1]["@id"], "2");
        assert_eq!(h["note"], "a A<b>");
        assert!(h["empty"].is_null());
    }

    #[test]
    fn xml_to_json_errors() {
        assert!(super::to_json("<a><b></a>").is_err());
        assert!(
            super::to_json("<a/><b/>")
                .unwrap_err()
                .to_string()
                .contains("second root")
        );
        assert!(super::to_json("<a>").is_err());
        assert!(super::to_json("  ").is_err());
        let deep = "<a>".repeat(600) + &"</a>".repeat(600);
        assert!(
            super::to_json(&deep)
                .unwrap_err()
                .to_string()
                .contains("deeper")
        );
    }
}

//! MIB browser: a tolerant SMIv1/SMIv2 parser and a store that places every
//! definition in the OID tree across modules. Pure logic, no file or network
//! I/O. MIB files are untrusted input: sizes, token counts, name lengths and
//! resolution passes are bounded, and parsing never panics.
//!
//! This is not a full ASN.1 compiler. It reads what a browser needs: module
//! names and imports, OID assignments, and the clauses of OBJECT-TYPE,
//! NOTIFICATION-TYPE, TRAP-TYPE, MODULE-IDENTITY, OBJECT-IDENTITY, the
//! conformance macros and TEXTUAL-CONVENTION.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;

/// Largest MIB file accepted.
pub const MAX_FILE: usize = 4 * 1024 * 1024;
const MAX_TOKENS: usize = 1_000_000;
const MAX_IDENT: usize = 128;
const MAX_STRING: usize = 64 * 1024;
const MAX_OID_LEN: usize = 128;
const MAX_ENUMS: usize = 512;
const MAX_CLAUSE_TOKENS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Num(String),
    Str(String),
    Sym(&'static str),
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    /// Byte offset of the token's first character.
    pos: usize,
    /// Byte offset just past the token.
    end: usize,
}

/// Split MIB text into tokens, dropping `--` comments. Errors only when the
/// file is too large or has too many tokens.
fn tokenize(text: &str) -> Result<Vec<Token>, String> {
    if text.len() > MAX_FILE {
        return Err("file larger than 4 MB".into());
    }
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comment: to the end of the line or the next "--" on the line.
        if c == b'-' && b.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
                if b[i] == b'-' && b.get(i + 1) == Some(&b'-') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        let start = i;
        let tok = if c == b'"' {
            i += 1;
            let s = i;
            while i < b.len() && b[i] != b'"' {
                i += 1;
            }
            let body = &text[s..i.min(b.len())];
            i += 1; // closing quote (or past the end)
            let mut body = body.to_string();
            if body.len() > MAX_STRING {
                let mut cut = MAX_STRING;
                while !body.is_char_boundary(cut) {
                    cut -= 1;
                }
                body.truncate(cut);
            }
            Tok::Str(body)
        } else if c == b'\'' {
            // Hex or binary string: 'ff'H / '0101'B; kept as one token.
            i += 1;
            while i < b.len() && b[i] != b'\'' {
                i += 1;
            }
            i += 1;
            if i < b.len() && (b[i] == b'H' || b[i] == b'h' || b[i] == b'B' || b[i] == b'b') {
                i += 1;
            }
            Tok::Num(text[start..i.min(b.len())].to_string())
        } else if c == b':' && b.get(i + 1) == Some(&b':') && b.get(i + 2) == Some(&b'=') {
            i += 3;
            Tok::Sym("::=")
        } else if c == b'.' && b.get(i + 1) == Some(&b'.') {
            i += 2;
            Tok::Sym("..")
        } else if c.is_ascii_digit()
            || (c == b'-' && b.get(i + 1).is_some_and(|d| d.is_ascii_digit()))
        {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            Tok::Num(text[start..i].to_string())
        } else if c.is_ascii_alphabetic() {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'-' || b[i] == b'_') {
                // A "--" inside starts a comment, not part of the name.
                if b[i] == b'-' && b.get(i + 1) == Some(&b'-') {
                    break;
                }
                i += 1;
            }
            let mut s = text[start..i].trim_end_matches('-').to_string();
            s.truncate(MAX_IDENT);
            Tok::Ident(s)
        } else {
            i += 1;
            match c {
                b'{' => Tok::Sym("{"),
                b'}' => Tok::Sym("}"),
                b'(' => Tok::Sym("("),
                b')' => Tok::Sym(")"),
                b',' => Tok::Sym(","),
                b';' => Tok::Sym(";"),
                b'|' => Tok::Sym("|"),
                b'[' => Tok::Sym("["),
                b']' => Tok::Sym("]"),
                b'.' => Tok::Sym("."),
                // Anything else (non-ASCII, stray punctuation) is skipped.
                _ => {
                    // Step over a whole UTF-8 sequence.
                    while i < b.len() && (b[i] & 0xc0) == 0x80 {
                        i += 1;
                    }
                    continue;
                }
            }
        };
        out.push(Token {
            tok,
            pos: start,
            end: i.min(b.len()),
        });
        if out.len() > MAX_TOKENS {
            return Err("too many tokens; not a MIB file".into());
        }
    }
    Ok(out)
}

/// One component of an OID value: `iso`, `3`, or `org(3)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidPart {
    Name(String),
    Num(u32),
    Named(String, u32),
}

/// A definition as written in the module.
#[derive(Debug, Clone, Default)]
pub struct Def {
    pub name: String,
    /// OBJECT IDENTIFIER, OBJECT-TYPE, NOTIFICATION-TYPE, TRAP-TYPE, ...
    pub kind: String,
    pub value: Vec<OidPart>,
    pub syntax: String,
    pub enums: Vec<(i64, String)>,
    pub access: String,
    pub status: String,
    pub units: String,
    pub description: String,
    pub reference: String,
    pub index: Vec<String>,
    pub augments: String,
    pub objects: Vec<String>,
    pub defval: String,
    pub display_hint: String,
}

/// A textual convention: (syntax, named values, display hint).
pub type Tc = (String, Vec<(i64, String)>, String);

/// A parsed module.
#[derive(Debug, Clone, Default)]
pub struct Module {
    pub name: String,
    /// (module, symbols imported from it)
    pub imports: Vec<(String, Vec<String>)>,
    pub defs: Vec<Def>,
    /// Textual conventions: name -> (syntax, enums, display hint).
    pub tcs: HashMap<String, Tc>,
    /// Byte range of the module in the source text (name to END).
    pub span: (usize, usize),
}

const MACROS: &[&str] = &[
    "OBJECT-TYPE",
    "MODULE-IDENTITY",
    "OBJECT-IDENTITY",
    "NOTIFICATION-TYPE",
    "TRAP-TYPE",
    "OBJECT-GROUP",
    "NOTIFICATION-GROUP",
    "MODULE-COMPLIANCE",
    "AGENT-CAPABILITIES",
];

const CLAUSES: &[&str] = &[
    "SYNTAX",
    "UNITS",
    "MAX-ACCESS",
    "ACCESS",
    "MIN-ACCESS",
    "STATUS",
    "DESCRIPTION",
    "REFERENCE",
    "INDEX",
    "AUGMENTS",
    "DEFVAL",
    "OBJECTS",
    "ENTERPRISE",
    "VARIABLES",
    "LAST-UPDATED",
    "ORGANIZATION",
    "CONTACT-INFO",
    "REVISION",
    "DISPLAY-HINT",
    "NOTIFICATIONS",
    "MODULE",
    "MANDATORY-GROUPS",
    "GROUP",
    "OBJECT",
    "WRITE-SYNTAX",
    "PRODUCT-RELEASE",
    "SUPPORTS",
    "INCLUDES",
    "VARIATION",
    "CREATION-REQUIRES",
];

struct Parser<'a> {
    t: &'a [Token],
    i: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self, k: usize) -> Option<&'a Tok> {
        self.t.get(self.i + k).map(|t| &t.tok)
    }

    fn ident(&self, k: usize) -> Option<&'a str> {
        match self.peek(k) {
            Some(Tok::Ident(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    fn is_sym(&self, k: usize, s: &str) -> bool {
        matches!(self.peek(k), Some(Tok::Sym(x)) if *x == s)
    }

    fn is_clause_start(&self, k: usize) -> bool {
        match self.ident(k) {
            // "OBJECT IDENTIFIER" inside SYNTAX is a type, not the
            // MODULE-COMPLIANCE "OBJECT" clause.
            Some("OBJECT") => self.ident(k + 1) != Some("IDENTIFIER"),
            Some(s) => CLAUSES.contains(&s),
            None => false,
        }
    }

    /// Does a new definition (or the module's END) start at `k`? Used to end
    /// a TEXTUAL-CONVENTION, which has no closing `::=`.
    fn is_def_start(&self, k: usize) -> bool {
        match self.ident(k) {
            Some("END") => true,
            Some(_) => {
                self.ident(k + 1)
                    .is_some_and(|m| MACROS.contains(&m) || m == "MACRO")
                    || (self.ident(k + 1) == Some("OBJECT")
                        && self.ident(k + 2) == Some("IDENTIFIER"))
                    || self.is_sym(k + 1, "::=")
            }
            None => false,
        }
    }

    /// Skip a balanced `{ ... }` starting at the current `{`.
    fn skip_braces(&mut self) {
        let mut depth = 0usize;
        while let Some(t) = self.peek(0) {
            self.i += 1;
            match t {
                Tok::Sym("{") => depth += 1,
                Tok::Sym("}") => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return;
                    }
                }
                _ => {}
            }
        }
    }

    /// Tokens of a clause value: up to the next clause keyword or `::=`.
    fn clause_tokens(&mut self, tc: bool) -> Vec<&'a Tok> {
        let mut out = Vec::new();
        let mut depth = 0usize;
        while let Some(t) = self.peek(0) {
            if depth == 0
                && (self.is_sym(0, "::=")
                    || self.is_clause_start(0)
                    || (tc && self.is_def_start(0)))
            {
                break;
            }
            match t {
                Tok::Sym("{") | Tok::Sym("(") => depth += 1,
                Tok::Sym("}") | Tok::Sym(")") => depth = depth.saturating_sub(1),
                _ => {}
            }
            if out.len() < MAX_CLAUSE_TOKENS {
                out.push(t);
            }
            self.i += 1;
        }
        out
    }

    /// Parse `{ a b(1) 2 }` at the current `{`.
    fn oid_value(&mut self) -> Vec<OidPart> {
        let mut parts = Vec::new();
        if !self.is_sym(0, "{") {
            return parts;
        }
        self.i += 1;
        while let Some(t) = self.peek(0) {
            match t {
                Tok::Sym("}") => {
                    self.i += 1;
                    break;
                }
                Tok::Ident(name) => {
                    if self.is_sym(1, "(")
                        && let (Some(Tok::Num(n)), true) = (self.peek(2), self.is_sym(3, ")"))
                    {
                        if let Ok(n) = n.parse() {
                            parts.push(OidPart::Named(name.clone(), n));
                        }
                        self.i += 4;
                        continue;
                    }
                    parts.push(OidPart::Name(name.clone()));
                    self.i += 1;
                }
                Tok::Num(n) => {
                    if let Ok(n) = n.parse() {
                        parts.push(OidPart::Num(n));
                    }
                    self.i += 1;
                }
                // A nested brace or anything odd: not an OID value.
                Tok::Sym("{") => {
                    self.skip_braces();
                    return Vec::new();
                }
                _ => self.i += 1,
            }
            if parts.len() > MAX_OID_LEN {
                return Vec::new();
            }
        }
        parts
    }
}

fn render(tokens: &[&Tok]) -> String {
    let mut s = String::new();
    let mut prev: Option<&Tok> = None;
    for t in tokens {
        let text = match t {
            Tok::Ident(x) | Tok::Num(x) => x.clone(),
            Tok::Str(x) => format!("\"{x}\""),
            Tok::Sym(x) => x.to_string(),
        };
        let glue = match (prev, t) {
            (None, _) => true,
            (_, Tok::Sym(")" | "," | ".." | "]")) => true,
            (Some(Tok::Sym("(" | ".." | "[")), _) => true,
            // Named numbers: up(1)
            (Some(Tok::Ident(p)), Tok::Sym("(")) => p.starts_with(|c: char| c.is_ascii_lowercase()),
            _ => false,
        };
        if !glue {
            s.push(' ');
        }
        s.push_str(&text);
        prev = Some(t);
    }
    s
}

/// Enumerations from a SYNTAX like `INTEGER { up(1), down(2) }` or BITS.
fn enums_of(tokens: &[&Tok]) -> Vec<(i64, String)> {
    let mut out = Vec::new();
    let Some(open) = tokens.iter().position(|t| matches!(t, Tok::Sym("{"))) else {
        return out;
    };
    let mut k = open + 1;
    while k + 3 < tokens.len() + 1 && out.len() < MAX_ENUMS {
        match (
            tokens.get(k),
            tokens.get(k + 1),
            tokens.get(k + 2),
            tokens.get(k + 3),
        ) {
            (Some(Tok::Ident(n)), Some(Tok::Sym("(")), Some(Tok::Num(v)), Some(Tok::Sym(")"))) => {
                if let Ok(v) = v.parse() {
                    out.push((v, n.clone()));
                }
                k += 4;
            }
            (Some(Tok::Sym("}")), ..) | (None, ..) => break,
            _ => k += 1,
        }
    }
    out
}

fn first_str(tokens: &[&Tok]) -> String {
    tokens
        .iter()
        .find_map(|t| match t {
            Tok::Str(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

fn first_ident(tokens: &[&Tok]) -> String {
    tokens
        .iter()
        .find_map(|t| match t {
            Tok::Ident(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

fn idents(tokens: &[&Tok]) -> Vec<String> {
    tokens
        .iter()
        .filter_map(|t| match t {
            Tok::Ident(s) if s != "IMPLIED" => Some(s.clone()),
            _ => None,
        })
        .take(64)
        .collect()
}

/// Read clauses up to `::=`, filling `def`. Returns the clause tokens of
/// TRAP-TYPE's ENTERPRISE for the caller.
fn read_clauses(p: &mut Parser, def: &mut Def, tc: bool) -> String {
    let mut enterprise = String::new();
    let mut seen_syntax = false;
    while p.peek(0).is_some() && !p.is_sym(0, "::=") {
        if tc && !p.is_clause_start(0) && p.is_def_start(0) {
            break;
        }
        let Some(kw) = p.ident(0) else {
            p.i += 1;
            continue;
        };
        if !p.is_clause_start(0) {
            p.i += 1;
            continue;
        }
        p.i += 1;
        let v = p.clause_tokens(tc);
        match kw {
            // The first SYNTAX is the object's; MODULE-COMPLIANCE and
            // AGENT-CAPABILITIES refine others with later ones.
            "SYNTAX" if !seen_syntax => {
                seen_syntax = true;
                def.syntax = render(&v);
                def.enums = enums_of(&v);
            }
            "UNITS" => def.units = first_str(&v),
            "MAX-ACCESS" | "ACCESS" if def.access.is_empty() => def.access = first_ident(&v),
            "STATUS" if def.status.is_empty() => def.status = first_ident(&v),
            "DESCRIPTION" if def.description.is_empty() => def.description = first_str(&v),
            "REFERENCE" if def.reference.is_empty() => def.reference = first_str(&v),
            "INDEX" => def.index = idents(&v),
            "AUGMENTS" => def.augments = first_ident(&v),
            "OBJECTS" | "VARIABLES" | "NOTIFICATIONS" if def.objects.is_empty() => {
                def.objects = idents(&v)
            }
            "DEFVAL" => {
                def.defval = render(&v)
                    .trim_start_matches('{')
                    .trim_end_matches('}')
                    .trim()
                    .to_string()
            }
            "DISPLAY-HINT" => def.display_hint = first_str(&v),
            "ENTERPRISE" => enterprise = first_ident(&v),
            _ => {}
        }
    }
    enterprise
}

/// Parse every module in a file.
pub fn parse(text: &str) -> Result<Vec<Module>, String> {
    let tokens = tokenize(text)?;
    let mut p = Parser { t: &tokens, i: 0 };
    let mut modules = Vec::new();
    while p.peek(0).is_some() {
        // Module header: Name [ { oid } ] DEFINITIONS [tags] ::= BEGIN
        let Some(name) = p.ident(0) else {
            p.i += 1;
            continue;
        };
        let start = p.t[p.i].pos;
        let mut k = 1;
        if p.is_sym(1, "{") {
            let save = p.i;
            p.i += 1;
            p.skip_braces();
            k = p.i - save;
            p.i = save;
        }
        if p.ident(k) != Some("DEFINITIONS") {
            p.i += 1;
            continue;
        }
        // Allow "DEFINITIONS IMPLICIT TAGS ::= BEGIN".
        let mut j = k + 1;
        while p.ident(j).is_some() && j < k + 4 {
            j += 1;
        }
        if !(p.is_sym(j, "::=") && p.ident(j + 1) == Some("BEGIN")) {
            p.i += 1;
            continue;
        }
        let mut m = Module {
            name: name.to_string(),
            ..Default::default()
        };
        p.i += j + 2;
        let end = parse_body(&mut p, &mut m);
        m.span = (start, end);
        if modules.len() < 64 {
            modules.push(m);
        }
    }
    Ok(modules)
}

/// Parse definitions until the module's END. Returns the byte offset after END.
fn parse_body(p: &mut Parser, m: &mut Module) -> usize {
    while let Some(t) = p.peek(0) {
        match t {
            Tok::Ident(s) if s == "END" => {
                let end = p.t[p.i].end;
                p.i += 1;
                return end;
            }
            Tok::Ident(s) if s == "IMPORTS" => {
                p.i += 1;
                let mut syms = Vec::new();
                while let Some(t) = p.peek(0) {
                    p.i += 1;
                    match t {
                        Tok::Sym(";") => break,
                        Tok::Ident(f) if f == "FROM" => {
                            if let Some(module) = p.ident(0) {
                                m.imports
                                    .push((module.to_string(), std::mem::take(&mut syms)));
                                p.i += 1;
                            }
                        }
                        Tok::Ident(s) if syms.len() < 512 => syms.push(s.clone()),
                        _ => {}
                    }
                }
            }
            Tok::Ident(name) => {
                let name = name.clone();
                // A macro definition (inside SNMPv2-SMI): skip to its END.
                if p.ident(1) == Some("MACRO") {
                    p.i += 2;
                    while let Some(t) = p.peek(0) {
                        p.i += 1;
                        if matches!(t, Tok::Ident(s) if s == "END") {
                            break;
                        }
                    }
                    continue;
                }
                // name OBJECT IDENTIFIER ::= { ... }
                if p.ident(1) == Some("OBJECT")
                    && p.ident(2) == Some("IDENTIFIER")
                    && p.is_sym(3, "::=")
                {
                    p.i += 4;
                    let value = p.oid_value();
                    if !value.is_empty() {
                        m.defs.push(Def {
                            name,
                            kind: "OBJECT IDENTIFIER".into(),
                            value,
                            ..Default::default()
                        });
                    }
                    continue;
                }
                // name MACRO clauses ::= value
                if let Some(kind) = p.ident(1).filter(|k| MACROS.contains(k)) {
                    p.i += 2;
                    let mut def = Def {
                        name,
                        kind: kind.to_string(),
                        ..Default::default()
                    };
                    let enterprise = read_clauses(p, &mut def, false);
                    if p.is_sym(0, "::=") {
                        p.i += 1;
                        if kind == "TRAP-TYPE" {
                            // SMIv1: ::= <number>, under <enterprise>.0
                            if let Some(Tok::Num(n)) = p.peek(0) {
                                if let (Ok(n), false) = (n.parse::<u32>(), enterprise.is_empty()) {
                                    def.value = vec![
                                        OidPart::Name(enterprise),
                                        OidPart::Num(0),
                                        OidPart::Num(n),
                                    ];
                                }
                                p.i += 1;
                            }
                        } else {
                            def.value = p.oid_value();
                        }
                    }
                    if !def.value.is_empty() && m.defs.len() < 100_000 {
                        m.defs.push(def);
                    }
                    continue;
                }
                // Name ::= TEXTUAL-CONVENTION ... / Name ::= <type>
                if p.is_sym(1, "::=") {
                    if p.ident(2) == Some("TEXTUAL-CONVENTION") {
                        p.i += 3;
                        let mut def = Def::default();
                        read_clauses(p, &mut def, true);
                        m.tcs
                            .insert(name, (def.syntax, def.enums, def.display_hint));
                        continue;
                    }
                    // A plain type: keep INTEGER enums as a TC so objects
                    // using it get their names.
                    p.i += 2;
                    let save = p.i;
                    let mut toks: Vec<&Tok> = Vec::new();
                    let mut depth = 0usize;
                    while let Some(t) = p.peek(0) {
                        match t {
                            Tok::Sym("{") | Tok::Sym("(") => depth += 1,
                            Tok::Sym("}") | Tok::Sym(")") => depth = depth.saturating_sub(1),
                            _ => {}
                        }
                        if depth == 0
                            && !toks.is_empty()
                            && matches!(t, Tok::Ident(_))
                            && (p.is_sym(1, "::=")
                                || p.ident(1)
                                    .is_some_and(|k| MACROS.contains(&k) || k == "OBJECT")
                                || matches!(t, Tok::Ident(s) if s == "END"))
                        {
                            break;
                        }
                        if toks.len() < MAX_CLAUSE_TOKENS {
                            toks.push(t);
                        }
                        p.i += 1;
                    }
                    if p.i == save {
                        p.i += 1;
                    }
                    let enums = enums_of(&toks);
                    if !enums.is_empty()
                        && matches!(toks.first(), Some(Tok::Ident(s)) if s == "INTEGER" || s == "BITS")
                    {
                        m.tcs.insert(name, (render(&toks), enums, String::new()));
                    }
                    continue;
                }
                p.i += 1;
            }
            _ => p.i += 1,
        }
    }
    p.t.last().map(|t| t.end).unwrap_or(0)
}

// ---- the store ----

/// Names every module may use without loading SNMPv2-SMI / RFC1155-SMI.
const ROOTS: &[(&str, &[u32])] = &[
    ("ccitt", &[0]),
    ("iso", &[1]),
    ("joint-iso-ccitt", &[2]),
    ("org", &[1, 3]),
    ("dod", &[1, 3, 6]),
    ("internet", &[1, 3, 6, 1]),
    ("directory", &[1, 3, 6, 1, 1]),
    ("mgmt", &[1, 3, 6, 1, 2]),
    ("mib-2", &[1, 3, 6, 1, 2, 1]),
    ("transmission", &[1, 3, 6, 1, 2, 1, 10]),
    ("experimental", &[1, 3, 6, 1, 3]),
    ("private", &[1, 3, 6, 1, 4]),
    ("enterprises", &[1, 3, 6, 1, 4, 1]),
    ("security", &[1, 3, 6, 1, 5]),
    ("snmpV2", &[1, 3, 6, 1, 6]),
    ("snmpDomains", &[1, 3, 6, 1, 6, 1]),
    ("snmpProxys", &[1, 3, 6, 1, 6, 2]),
    ("snmpModules", &[1, 3, 6, 1, 6, 3]),
    ("zeroDotZero", &[0, 0]),
];

/// Modules that only define the SMI itself; importing from them never
/// counts as missing.
const BASE_MODULES: &[&str] = &[
    "SNMPv2-SMI",
    "SNMPv2-TC",
    "SNMPv2-CONF",
    "RFC1155-SMI",
    "RFC-1212",
    "RFC-1215",
    "RFC1065-SMI",
];

/// Common textual conventions with named values.
fn builtin_tcs() -> HashMap<String, Tc> {
    let mut m = HashMap::new();
    m.insert(
        "TruthValue".into(),
        (
            "INTEGER { true(1), false(2) }".into(),
            vec![(1, "true".into()), (2, "false".into())],
            String::new(),
        ),
    );
    m.insert(
        "RowStatus".into(),
        (
            "INTEGER { active(1), notInService(2), notReady(3), createAndGo(4), createAndWait(5), destroy(6) }".into(),
            vec![(1, "active".into()), (2, "notInService".into()), (3, "notReady".into()), (4, "createAndGo".into()), (5, "createAndWait".into()), (6, "destroy".into())],
            String::new(),
        ),
    );
    m.insert(
        "StorageType".into(),
        (
            "INTEGER { other(1), volatile(2), nonVolatile(3), permanent(4), readOnly(5) }".into(),
            vec![
                (1, "other".into()),
                (2, "volatile".into()),
                (3, "nonVolatile".into()),
                (4, "permanent".into()),
                (5, "readOnly".into()),
            ],
            String::new(),
        ),
    );
    m.insert(
        "DisplayString".into(),
        ("OCTET STRING (SIZE (0..255))".into(), vec![], "255a".into()),
    );
    m.insert(
        "PhysAddress".into(),
        ("OCTET STRING".into(), vec![], "1x:".into()),
    );
    m.insert(
        "MacAddress".into(),
        ("OCTET STRING (SIZE (6))".into(), vec![], "1x:".into()),
    );
    m
}

/// Where a resolved node came from: (module index, def index).
type NodeRef = (usize, usize);

/// Every loaded module, and the OID tree built from them.
#[derive(Default)]
pub struct MibStore {
    pub modules: Vec<Module>,
    /// Source file name per module (for the library list).
    pub files: Vec<String>,
    tree: BTreeMap<Vec<u32>, NodeRef>,
    by_name: HashMap<String, Vec<u32>>,
    unresolved: Vec<usize>,
}

/// A row in the tree or in search results.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeItem {
    pub name: String,
    pub oid: String,
    pub kind: String,
    pub access: String,
    pub module: String,
    pub has_children: bool,
}

/// Everything known about one node.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeDetail {
    pub name: String,
    pub oid: String,
    /// `iso.org.dod...` with names where known.
    pub path: String,
    pub module: String,
    pub kind: String,
    pub syntax: String,
    /// The textual convention's own syntax, when SYNTAX names one.
    pub base_syntax: String,
    pub display_hint: String,
    pub enums: Vec<EnumValue>,
    pub access: String,
    pub status: String,
    pub units: String,
    pub description: String,
    pub reference: String,
    pub index: Vec<String>,
    pub augments: String,
    pub objects: Vec<String>,
    pub defval: String,
    /// Scalar (walk `.0`), column, table, entry, notification or node.
    pub role: String,
    pub children: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnumValue {
    pub value: i64,
    pub name: String,
}

/// Library view of one module.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleInfo {
    pub name: String,
    pub file: String,
    pub nodes: usize,
    pub unplaced: usize,
    /// Imported modules that are not loaded.
    pub missing: Vec<String>,
}

pub fn dotted(oid: &[u32]) -> String {
    oid.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

pub fn parse_dotted(s: &str) -> Option<Vec<u32>> {
    let s = s.trim().trim_start_matches('.');
    if s.is_empty() {
        return None;
    }
    let v: Option<Vec<u32>> = s.split('.').map(|p| p.parse().ok()).collect();
    v.filter(|v| v.len() <= MAX_OID_LEN)
}

impl MibStore {
    /// Add (or replace, by module name) modules and rebuild the tree.
    #[cfg(test)]
    pub fn add(&mut self, modules: Vec<Module>, file: &str) {
        self.add_quiet(modules, file);
        self.rebuild();
    }

    /// Add without rebuilding; call [`MibStore::rebuild_now`] after a batch.
    pub fn add_quiet(&mut self, modules: Vec<Module>, file: &str) {
        for m in modules {
            if let Some(i) = self.modules.iter().position(|x| x.name == m.name) {
                self.modules[i] = m;
                self.files[i] = file.to_string();
            } else {
                self.modules.push(m);
                self.files.push(file.to_string());
            }
        }
    }

    pub fn rebuild_now(&mut self) {
        self.rebuild();
    }

    /// Remove a module by name. Returns its file name.
    pub fn remove(&mut self, name: &str) -> Option<String> {
        let i = self.modules.iter().position(|m| m.name == name)?;
        self.modules.remove(i);
        let f = self.files.remove(i);
        self.rebuild();
        Some(f)
    }

    fn def(&self, r: NodeRef) -> &Def {
        &self.modules[r.0].defs[r.1]
    }

    /// Place every definition: fixed-point resolution across modules.
    fn rebuild(&mut self) {
        self.tree.clear();
        self.by_name.clear();
        // Per module, the names it can see: its own, then imports.
        let mut resolved: HashMap<(usize, String), Vec<u32>> = HashMap::new();
        let module_index: HashMap<&str, usize> = self
            .modules
            .iter()
            .enumerate()
            .map(|(i, m)| (m.name.as_str(), i))
            .collect();
        let roots: HashMap<&str, &[u32]> = ROOTS.iter().copied().collect();
        let mut pending: Vec<NodeRef> = self
            .modules
            .iter()
            .enumerate()
            .flat_map(|(mi, m)| (0..m.defs.len()).map(move |di| (mi, di)))
            .collect();

        let lookup = |resolved: &HashMap<(usize, String), Vec<u32>>,
                      mi: usize,
                      name: &str|
         -> Option<Vec<u32>> {
            if let Some(o) = resolved.get(&(mi, name.to_string())) {
                return Some(o.clone());
            }
            for (from, syms) in &self.modules[mi].imports {
                if syms.iter().any(|s| s == name)
                    && let Some(&fi) = module_index.get(from.as_str())
                    && let Some(o) = resolved.get(&(fi, name.to_string()))
                {
                    return Some(o.clone());
                }
            }
            if let Some(o) = roots.get(name) {
                return Some(o.to_vec());
            }
            // Loosely written MIBs use names they never import.
            resolved
                .iter()
                .find(|((_, n), _)| n == name)
                .map(|(_, o)| o.clone())
        };

        for _ in 0..64 {
            let mut progressed = false;
            let mut still = Vec::new();
            for r in pending {
                let def = &self.modules[r.0].defs[r.1];
                let mut oid: Vec<u32> = Vec::new();
                let mut ok = true;
                for (k, part) in def.value.iter().enumerate() {
                    match part {
                        OidPart::Num(n) => oid.push(*n),
                        OidPart::Named(_, n) => oid.push(*n),
                        OidPart::Name(n) if k == 0 => match lookup(&resolved, r.0, n) {
                            Some(base) => oid = base,
                            None => {
                                ok = false;
                                break;
                            }
                        },
                        OidPart::Name(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && !oid.is_empty() && oid.len() <= MAX_OID_LEN {
                    resolved.insert((r.0, def.name.clone()), oid.clone());
                    self.tree.entry(oid.clone()).or_insert(r);
                    self.by_name.entry(def.name.clone()).or_insert(oid);
                    progressed = true;
                } else {
                    still.push(r);
                }
            }
            pending = still;
            if !progressed || pending.is_empty() {
                break;
            }
        }
        self.unresolved = pending.iter().map(|r| r.0).collect();
    }

    /// Every placed (name, OID), for the shared name registry.
    pub fn names(&self) -> impl Iterator<Item = (&str, &[u32])> {
        self.tree
            .iter()
            .map(|(oid, r)| (self.def(*r).name.as_str(), oid.as_slice()))
    }

    /// Named values per OID, for decoding walk and trap values.
    pub fn enum_map(&self) -> HashMap<Vec<u32>, Vec<(i64, String)>> {
        let mut out = HashMap::new();
        for (oid, r) in &self.tree {
            let e = self.enums_for(*r);
            if !e.is_empty() {
                out.insert(oid.clone(), e);
            }
        }
        out
    }

    pub fn node_count(&self) -> usize {
        self.tree.len()
    }

    /// A TC looked up the same way as names: own module, imports, any, builtin.
    fn tc(&self, mi: usize, name: &str) -> Option<Tc> {
        if let Some(t) = self.modules[mi].tcs.get(name) {
            return Some(t.clone());
        }
        for m in &self.modules {
            if let Some(t) = m.tcs.get(name) {
                return Some(t.clone());
            }
        }
        builtin_tcs().remove(name)
    }

    fn tc_name(syntax: &str) -> Option<&str> {
        let first = syntax.split([' ', '(', '{']).next()?;
        (first.chars().next()?.is_ascii_uppercase()
            && !matches!(
                first,
                "INTEGER"
                    | "OCTET"
                    | "OBJECT"
                    | "BITS"
                    | "SEQUENCE"
                    | "Integer32"
                    | "Unsigned32"
                    | "Counter32"
                    | "Counter64"
                    | "Gauge32"
                    | "TimeTicks"
                    | "IpAddress"
                    | "Opaque"
                    | "Counter"
                    | "Gauge"
                    | "NetworkAddress"
            ))
        .then_some(first)
    }

    fn enums_for(&self, r: NodeRef) -> Vec<(i64, String)> {
        let d = self.def(r);
        if !d.enums.is_empty() {
            return d.enums.clone();
        }
        Self::tc_name(&d.syntax)
            .and_then(|t| self.tc(r.0, t))
            .map(|t| t.1)
            .unwrap_or_default()
    }

    fn children_of(&self, oid: &[u32]) -> Vec<Vec<u32>> {
        let mut out: Vec<Vec<u32>> = Vec::new();
        let depth = oid.len();
        for (k, _) in self.tree.range(oid.to_vec()..) {
            if !k.starts_with(oid) {
                break;
            }
            if k.len() <= depth {
                continue;
            }
            let child = k[..depth + 1].to_vec();
            if out.last() != Some(&child) {
                out.push(child);
            }
        }
        out
    }

    fn item(&self, oid: &[u32]) -> TreeItem {
        // Descendants sort right after a node in the BTreeMap.
        let has_children = self
            .tree
            .range(oid.to_vec()..)
            .find(|(k, _)| k.as_slice() != oid)
            .is_some_and(|(k, _)| k.starts_with(oid));
        match self.tree.get(oid) {
            Some(r) => {
                let d = self.def(*r);
                TreeItem {
                    name: d.name.clone(),
                    oid: dotted(oid),
                    kind: d.kind.clone(),
                    access: d.access.clone(),
                    module: self.modules[r.0].name.clone(),
                    has_children,
                }
            }
            None => TreeItem {
                name: ROOTS
                    .iter()
                    .find(|(_, o)| *o == oid)
                    .map(|(n, _)| n.to_string())
                    .unwrap_or_else(|| oid.last().map(|n| n.to_string()).unwrap_or_default()),
                oid: dotted(oid),
                kind: String::new(),
                access: String::new(),
                module: String::new(),
                has_children,
            },
        }
    }

    /// Children of a node (or the roots for an empty OID), sorted by arc.
    pub fn children(&self, oid: &[u32]) -> Vec<TreeItem> {
        let kids = if oid.is_empty() {
            let mut roots: Vec<Vec<u32>> = self.tree.keys().map(|k| k[..1].to_vec()).collect();
            roots.dedup();
            if roots.is_empty() {
                roots.push(vec![1]);
            }
            roots
        } else {
            self.children_of(oid)
        };
        kids.iter().take(5000).map(|k| self.item(k)).collect()
    }

    /// Name path from the root, `iso.org.dod.internet...`.
    fn path(&self, oid: &[u32]) -> String {
        (1..=oid.len())
            .map(|n| {
                let o = &oid[..n];
                self.tree
                    .get(o)
                    .map(|r| self.def(*r).name.clone())
                    .or_else(|| {
                        ROOTS
                            .iter()
                            .find(|(_, x)| *x == o)
                            .map(|(n, _)| n.to_string())
                    })
                    .unwrap_or_else(|| o[n - 1].to_string())
            })
            .collect::<Vec<_>>()
            .join(".")
    }

    /// Resolve user input: dotted OID, a name, or `name.1.2`.
    pub fn resolve(&self, input: &str) -> Option<Vec<u32>> {
        let s = input.trim().trim_start_matches('.');
        if let Some(o) = parse_dotted(s) {
            return Some(o);
        }
        let (name, rest) = s.split_once('.').unwrap_or((s, ""));
        // "MODULE::name" as Net-SNMP writes it.
        let name = name.rsplit("::").next().unwrap_or(name);
        let mut oid = self.by_name.get(name).cloned().or_else(|| {
            ROOTS
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, o)| o.to_vec())
        })?;
        if !rest.is_empty() {
            for p in rest.split('.') {
                oid.push(p.parse().ok()?);
            }
        }
        Some(oid)
    }

    /// Details for an OID. An instance OID (`ifDescr.3`) reports its object.
    pub fn detail(&self, oid: &[u32]) -> Option<NodeDetail> {
        // Built-in roots (iso, enterprises, ...) when SNMPv2-SMI is not loaded.
        if !self.tree.contains_key(oid)
            && let Some((name, _)) = ROOTS.iter().find(|(_, o)| *o == oid)
        {
            return Some(NodeDetail {
                name: name.to_string(),
                oid: dotted(oid),
                path: self.path(oid),
                module: "SNMPv2-SMI (built in)".into(),
                kind: "OBJECT IDENTIFIER".into(),
                syntax: String::new(),
                base_syntax: String::new(),
                display_hint: String::new(),
                enums: Vec::new(),
                access: String::new(),
                status: String::new(),
                units: String::new(),
                description: String::new(),
                reference: String::new(),
                index: Vec::new(),
                augments: String::new(),
                objects: Vec::new(),
                defval: String::new(),
                role: "node".into(),
                children: self.children_of(oid).len(),
            });
        }
        let (key, r) = (1..=oid.len())
            .rev()
            .find_map(|n| self.tree.get(&oid[..n]).map(|r| (&oid[..n], *r)))?;
        let d = self.def(r);
        let tc = Self::tc_name(&d.syntax).and_then(|t| self.tc(r.0, t));
        let children = self.children_of(key).len();
        let role = if d.kind == "NOTIFICATION-TYPE" || d.kind == "TRAP-TYPE" {
            "notification"
        } else if d.kind != "OBJECT-TYPE" {
            "node"
        } else if d.syntax.starts_with("SEQUENCE OF") {
            "table"
        } else if !d.index.is_empty() || !d.augments.is_empty() {
            "entry"
        } else {
            // A column sits under an entry; anything else is a scalar.
            let parent = &key[..key.len().saturating_sub(1)];
            match self.tree.get(parent).map(|p| self.def(*p)) {
                Some(p) if !p.index.is_empty() || !p.augments.is_empty() => "column",
                _ => "scalar",
            }
        };
        Some(NodeDetail {
            name: d.name.clone(),
            oid: dotted(key),
            path: self.path(key),
            module: self.modules[r.0].name.clone(),
            kind: d.kind.clone(),
            syntax: d.syntax.clone(),
            base_syntax: tc.as_ref().map(|t| t.0.clone()).unwrap_or_default(),
            display_hint: if d.display_hint.is_empty() {
                tc.as_ref().map(|t| t.2.clone()).unwrap_or_default()
            } else {
                d.display_hint.clone()
            },
            enums: self
                .enums_for(r)
                .into_iter()
                .map(|(value, name)| EnumValue { value, name })
                .collect(),
            access: d.access.clone(),
            status: d.status.clone(),
            units: d.units.clone(),
            description: d.description.clone(),
            reference: d.reference.clone(),
            index: d.index.clone(),
            augments: d.augments.clone(),
            objects: d.objects.clone(),
            defval: d.defval.clone(),
            role: role.into(),
            children,
        })
    }

    /// Search names, OIDs and (optionally) descriptions. Best matches first.
    pub fn search(&self, query: &str, descriptions: bool, limit: usize) -> Vec<TreeItem> {
        let q = query.trim();
        if q.is_empty() {
            return Vec::new();
        }
        let ql = q.to_ascii_lowercase();
        let mut scored: Vec<(u8, &Vec<u32>)> = Vec::new();
        let exact = self.resolve(q);
        for (oid, r) in &self.tree {
            let d = self.def(*r);
            let name = d.name.to_ascii_lowercase();
            let score = if exact.as_deref() == Some(oid.as_slice()) {
                0
            } else if name == ql {
                1
            } else if name.starts_with(&ql) {
                2
            } else if name.contains(&ql) {
                3
            } else if dotted(oid).starts_with(q.trim_start_matches('.')) && q.contains('.') {
                4
            } else if descriptions && d.description.to_ascii_lowercase().contains(&ql) {
                5
            } else {
                continue;
            };
            scored.push((score, oid));
        }
        scored.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then(a.1.len().cmp(&b.1.len()))
                .then(a.1.cmp(b.1))
        });
        scored
            .into_iter()
            .take(limit)
            .map(|(_, o)| self.item(o))
            .collect()
    }

    /// Library list: nodes placed and problems per module.
    pub fn modules_info(&self) -> Vec<ModuleInfo> {
        let loaded: HashSet<&str> = self.modules.iter().map(|m| m.name.as_str()).collect();
        let mut placed = vec![0usize; self.modules.len()];
        for r in self.tree.values() {
            placed[r.0] += 1;
        }
        let mut unplaced = vec![0usize; self.modules.len()];
        for &mi in &self.unresolved {
            unplaced[mi] += 1;
        }
        let mut out: Vec<ModuleInfo> = self
            .modules
            .iter()
            .enumerate()
            .map(|(i, m)| ModuleInfo {
                name: m.name.clone(),
                file: self.files[i].clone(),
                nodes: placed[i],
                unplaced: unplaced[i],
                missing: m
                    .imports
                    .iter()
                    .map(|(f, _)| f.clone())
                    .filter(|f| !loaded.contains(f.as_str()) && !BASE_MODULES.contains(&f.as_str()))
                    .collect(),
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A made-up module under the documentation enterprise number (RFC 5612).
    const TEST_MIB: &str = r#"
NET3PO-TEST-MIB DEFINITIONS ::= BEGIN

IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE, NOTIFICATION-TYPE, Integer32, enterprises
        FROM SNMPv2-SMI          -- base
    DisplayString, TruthValue, TEXTUAL-CONVENTION
        FROM SNMPv2-TC
    ifIndex FROM IF-MIB;

n3Test MODULE-IDENTITY
    LAST-UPDATED "202612190000Z"
    ORGANIZATION "Example"
    CONTACT-INFO "none"
    DESCRIPTION  "A test module -- not a comment inside a string."
    ::= { enterprises 32473 1 }

N3Mode ::= TEXTUAL-CONVENTION
    STATUS current
    DESCRIPTION "Operating mode."
    SYNTAX INTEGER { off(0), standby(1), active(2) }

n3Objects OBJECT IDENTIFIER ::= { n3Test 1 }

n3Name OBJECT-TYPE
    SYNTAX      DisplayString (SIZE (0..64))
    MAX-ACCESS  read-write
    STATUS      current
    DESCRIPTION "Device name."
    DEFVAL      { "" }
    ::= { n3Objects 1 }

n3Mode OBJECT-TYPE
    SYNTAX      N3Mode
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "Current mode."
    ::= { n3Objects 2 }

n3PortTable OBJECT-TYPE
    SYNTAX      SEQUENCE OF N3PortEntry
    MAX-ACCESS  not-accessible
    STATUS      current
    DESCRIPTION "Ports."
    ::= { n3Objects 3 }

n3PortEntry OBJECT-TYPE
    SYNTAX      N3PortEntry
    MAX-ACCESS  not-accessible
    STATUS      current
    DESCRIPTION "A port."
    INDEX       { ifIndex }
    ::= { n3PortTable 1 }

N3PortEntry ::= SEQUENCE {
    n3PortState  INTEGER,
    n3PortBytes  Counter64
}

n3PortState OBJECT-TYPE
    SYNTAX      INTEGER { up(1), down(2), testing(3) }
    UNITS       "state"
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "Port state."
    ::= { n3PortEntry 1 }

n3Enabled OBJECT-TYPE
    SYNTAX      TruthValue
    MAX-ACCESS  read-write
    STATUS      current
    DESCRIPTION "Enabled."
    ::= { n3Objects 4 }

n3Notifications OBJECT IDENTIFIER ::= { n3Test 0 }

n3PortDown NOTIFICATION-TYPE
    OBJECTS     { ifIndex, n3PortState }
    STATUS      current
    DESCRIPTION "A port went down."
    ::= { n3Notifications 1 }

END
"#;

    const V1_MIB: &str = r#"
N3-V1-MIB DEFINITIONS ::= BEGIN
IMPORTS enterprises FROM RFC1155-SMI
        TRAP-TYPE FROM RFC-1215
        OBJECT-TYPE FROM RFC-1212;
n3v1 OBJECT IDENTIFIER ::= { enterprises 32473 2 }
n3v1Temp OBJECT-TYPE
    SYNTAX INTEGER
    ACCESS read-only
    STATUS mandatory
    DESCRIPTION "Temperature."
    ::= { n3v1 1 }
n3v1Hot TRAP-TYPE
    ENTERPRISE n3v1
    VARIABLES { n3v1Temp }
    DESCRIPTION "Too hot."
    ::= 7
END
"#;

    fn store(texts: &[&str]) -> MibStore {
        let mut s = MibStore::default();
        for (i, t) in texts.iter().enumerate() {
            s.add(parse(t).unwrap(), &format!("f{i}.mib"));
        }
        s
    }

    fn oid(s: &str) -> Vec<u32> {
        parse_dotted(s).unwrap()
    }

    #[test]
    fn parses_module() {
        let m = &parse(TEST_MIB).unwrap()[0];
        assert_eq!(m.name, "NET3PO-TEST-MIB");
        assert_eq!(m.imports.len(), 3);
        assert_eq!(
            m.imports[2],
            ("IF-MIB".to_string(), vec!["ifIndex".to_string()])
        );
        assert!(m.tcs.contains_key("N3Mode"));
        let names: Vec<&str> = m.defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "n3Test",
                "n3Objects",
                "n3Name",
                "n3Mode",
                "n3PortTable",
                "n3PortEntry",
                "n3PortState",
                "n3Enabled",
                "n3Notifications",
                "n3PortDown"
            ]
        );
        let test = &m.defs[0];
        assert_eq!(
            test.description,
            "A test module -- not a comment inside a string."
        );
        assert_eq!(&TEST_MIB[m.span.0..m.span.0 + 15], "NET3PO-TEST-MIB");
        assert!(TEST_MIB[..m.span.1].ends_with("END"));
    }

    #[test]
    fn places_nodes_and_details() {
        let s = store(&[TEST_MIB]);
        assert_eq!(s.resolve("n3Name"), Some(oid("1.3.6.1.4.1.32473.1.1.1")));
        let d = s.detail(&oid("1.3.6.1.4.1.32473.1.1.1")).unwrap();
        assert_eq!(d.syntax, "DisplayString (SIZE (0..64))");
        assert_eq!(d.access, "read-write");
        assert_eq!(d.role, "scalar");
        assert_eq!(d.display_hint, "255a");
        assert_eq!(d.defval, "\"\"");
        assert_eq!(
            d.path,
            "iso.org.dod.internet.private.enterprises.32473.n3Test.n3Objects.n3Name"
        );

        let mode = s.detail(&s.resolve("n3Mode").unwrap()).unwrap();
        assert_eq!(
            mode.enums
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            ["off", "standby", "active"]
        );
        assert_eq!(
            mode.base_syntax,
            "INTEGER { off(0), standby(1), active(2) }"
        );

        assert_eq!(
            s.detail(&s.resolve("n3PortTable").unwrap()).unwrap().role,
            "table"
        );
        let entry = s.detail(&s.resolve("n3PortEntry").unwrap()).unwrap();
        assert_eq!(
            (entry.role.as_str(), entry.index.clone()),
            ("entry", vec!["ifIndex".to_string()])
        );
        let col = s.detail(&s.resolve("n3PortState").unwrap()).unwrap();
        assert_eq!(col.role, "column");
        assert_eq!(col.units, "state");
        assert_eq!(col.enums.len(), 3);
        // An instance OID reports its object.
        let inst = s.detail(&oid("1.3.6.1.4.1.32473.1.1.3.1.1.7")).unwrap();
        assert_eq!(inst.name, "n3PortState");

        // TruthValue from the builtin TCs.
        assert_eq!(
            s.detail(&s.resolve("n3Enabled").unwrap())
                .unwrap()
                .enums
                .len(),
            2
        );

        let n = s.detail(&s.resolve("n3PortDown").unwrap()).unwrap();
        assert_eq!(n.role, "notification");
        assert_eq!(n.objects, ["ifIndex", "n3PortState"]);
    }

    #[test]
    fn tree_and_search() {
        let s = store(&[TEST_MIB]);
        let ent = s.detail(&oid("1.3.6.1.4.1")).unwrap();
        assert_eq!((ent.name.as_str(), ent.children), ("enterprises", 1));
        let roots = s.children(&[]);
        assert_eq!(roots[0].name, "iso");
        let ent = s.children(&oid("1.3.6.1.4.1"));
        assert_eq!(ent.len(), 1);
        assert_eq!(ent[0].oid, "1.3.6.1.4.1.32473");
        assert!(ent[0].has_children);
        let kids = s.children(&oid("1.3.6.1.4.1.32473.1"));
        assert_eq!(
            kids.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(),
            ["n3Notifications", "n3Objects"]
        );
        let leaf = s.children(&oid("1.3.6.1.4.1.32473.1.1"));
        assert!(
            !leaf
                .iter()
                .find(|k| k.name == "n3Name")
                .unwrap()
                .has_children
        );

        let hits = s.search("port", false, 10);
        assert_eq!(hits[0].name, "n3PortDown");
        assert!(hits.iter().any(|h| h.name == "n3PortState"));
        assert!(s.search("went down", false, 10).is_empty());
        assert_eq!(s.search("went down", true, 10)[0].name, "n3PortDown");
        assert_eq!(
            s.search("1.3.6.1.4.1.32473.1.1.2", false, 5)[0].name,
            "n3Mode"
        );
        assert_eq!(
            s.search("NET3PO-TEST-MIB::n3Mode", false, 5)[0].name,
            "n3Mode"
        );
    }

    #[test]
    fn smiv1_and_traps() {
        let s = store(&[V1_MIB]);
        let t = s.detail(&s.resolve("n3v1Hot").unwrap()).unwrap();
        assert_eq!(t.oid, "1.3.6.1.4.1.32473.2.0.7");
        assert_eq!(t.objects, ["n3v1Temp"]);
        assert_eq!(
            s.detail(&s.resolve("n3v1Temp").unwrap()).unwrap().access,
            "read-only"
        );
    }

    #[test]
    fn cross_module_and_missing_imports() {
        let child = r#"
N3-CHILD-MIB DEFINITIONS ::= BEGIN
IMPORTS n3Objects FROM NET3PO-TEST-MIB OBJECT-TYPE FROM SNMPv2-SMI;
n3Extra OBJECT IDENTIFIER ::= { n3Objects 99 }
END
"#;
        // Child first: unplaced until its parent module loads.
        let mut s = store(&[child]);
        let info = s.modules_info();
        assert_eq!(info[0].missing, ["NET3PO-TEST-MIB"]);
        assert_eq!(info[0].unplaced, 1);
        s.add(parse(TEST_MIB).unwrap(), "t.mib");
        assert_eq!(s.resolve("n3Extra"), Some(oid("1.3.6.1.4.1.32473.1.1.99")));
        let info = s.modules_info();
        let c = info.iter().find(|m| m.name == "N3-CHILD-MIB").unwrap();
        assert!(c.missing.is_empty() && c.unplaced == 0);
        // IF-MIB is still missing for the test module.
        assert_eq!(
            info.iter()
                .find(|m| m.name == "NET3PO-TEST-MIB")
                .unwrap()
                .missing,
            ["IF-MIB"]
        );
        // Removing the parent unplaces the child again.
        assert_eq!(s.remove("NET3PO-TEST-MIB").as_deref(), Some("t.mib"));
        assert!(s.resolve("n3Extra").is_none());
    }

    #[test]
    fn several_modules_in_one_file_and_macros_skipped() {
        let text = format!(
            "SNMPv2-SMI-LIKE DEFINITIONS ::= BEGIN\nOBJECT-TYPE MACRO ::= BEGIN TYPE NOTATION ::= \"SYNTAX\" VALUE NOTATION ::= value(VALUE ObjectName) END\nn3x OBJECT IDENTIFIER ::= {{ enterprises 32473 9 }}\nEND\n{TEST_MIB}"
        );
        let mods = parse(&text).unwrap();
        assert_eq!(mods.len(), 2);
        assert_eq!(mods[0].defs.len(), 1);
        let s = store(&[&text]);
        assert!(s.resolve("n3x").is_some() && s.resolve("n3Mode").is_some());
        assert!(
            s.enum_map()
                .contains_key(&s.resolve("n3PortState").unwrap())
        );
    }

    #[test]
    fn hostile_input() {
        assert!(parse(&"x".repeat(MAX_FILE + 1)).is_err());
        assert!(parse("").unwrap().is_empty());
        assert!(parse("not a mib at all { { { ::= ").unwrap().is_empty());
        // Unterminated string and braces.
        let _ = parse("A DEFINITIONS ::= BEGIN a OBJECT-TYPE DESCRIPTION \"never ends");
        let _ = parse("A DEFINITIONS ::= BEGIN a OBJECT IDENTIFIER ::= { b { { { ");
        // A cycle never resolves and does not loop.
        let s = store(&[
            "A DEFINITIONS ::= BEGIN a OBJECT IDENTIFIER ::= { b 1 } b OBJECT IDENTIFIER ::= { a 1 } END",
        ]);
        assert_eq!(s.node_count(), 0);
        assert_eq!(s.modules_info()[0].unplaced, 2);
        // Every prefix of the test MIB parses without panicking.
        for cut in (0..TEST_MIB.len()).step_by(7) {
            if TEST_MIB.is_char_boundary(cut) {
                let _ = parse(&TEST_MIB[..cut]);
            }
        }
        // Non-ASCII outside strings is skipped.
        assert_eq!(
            parse("A DEFINITIONS ::= BEGIN \u{00e9}\u{2014} a OBJECT IDENTIFIER ::= { iso 9 } END")
                .unwrap()[0]
                .defs
                .len(),
            1
        );
    }
}

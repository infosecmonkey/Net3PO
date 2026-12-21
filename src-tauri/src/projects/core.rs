//! Projects: named collections of tool results (reports) that export together
//! as one combined report. Each project is one JSON file, `<id>.json`, in a
//! directory the caller chooses (normally `<app data>/projects`).
//!
//! Ids are generated here and validated as short lowercase hex before any path
//! is built, so the UI cannot name arbitrary files. Writes are atomic and
//! sizes are capped. Time is passed in by the caller so tests are
//! deterministic.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::report::core::{self as report, Block, KeyValue, NoteEntry, Report, Section};
use crate::store::core::write_atomic;

/// Largest project file accepted, on load and on save.
pub const MAX_PROJECT_BYTES: usize = 25_000_000;
/// Most results in one project.
pub const MAX_ITEMS: usize = 500;
/// Most projects kept.
pub const MAX_PROJECTS: usize = 1000;
/// Longest project or result name, in characters.
pub const MAX_NAME: usize = 200;
/// Longest notes field, in characters.
pub const MAX_NOTE: usize = 20_000;
/// Most timestamped tool notes in one project.
pub const MAX_TOOL_NOTES: usize = 2000;
/// Longest id accepted.
const MAX_ID: usize = 32;
/// Most checklists in one project.
pub const MAX_CHECKLISTS: usize = 50;
/// Most steps in one checklist.
pub const MAX_STEPS: usize = 100;
/// Longest step text.
pub const MAX_STEP: usize = 500;
/// Longest step hint or step note.
pub const MAX_HINT: usize = 4000;
/// On-disk format version.
const VERSION: u32 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProjectError {
    #[error("invalid project or item id")]
    InvalidId,
    #[error("project not found")]
    NotFound,
    #[error("name is too long (limit {MAX_NAME} characters)")]
    NameTooLong,
    #[error("notes are too long (limit {MAX_NOTE} characters)")]
    NoteTooLong,
    #[error("too many notes in this project (limit {MAX_TOOL_NOTES})")]
    TooManyNotes,
    #[error("a note needs some text")]
    EmptyNote,
    #[error("project is full (limit {MAX_ITEMS} results)")]
    TooManyItems,
    #[error("too many projects (limit {MAX_PROJECTS}); delete some first")]
    TooManyProjects,
    #[error("project would be too large ({0} bytes; limit {MAX_PROJECT_BYTES})")]
    TooLarge(usize),
    #[error("project file is unreadable: {0}")]
    Corrupt(String),
    #[error("{0}")]
    Report(#[from] report::ReportError),
    #[error("too many checklists in this project (limit {MAX_CHECKLISTS})")]
    TooManyChecklists,
    #[error("a checklist can have at most {MAX_STEPS} steps")]
    TooManySteps,
    #[error("step text is too long (limit {MAX_STEP} characters)")]
    StepTooLong,
    #[error("a step needs some text")]
    EmptyStep,
    #[error("{0}")]
    Io(String),
}

/// One step of a checklist: what to check, how, and which tool verifies it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Step {
    pub id: String,
    pub text: String,
    #[serde(default)]
    pub hint: String,
    /// Tool id (`dig`, `port-scanner`), or empty for a manual step.
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub done: bool,
    /// Local time the step was ticked, set by the UI.
    #[serde(default)]
    pub done_label: String,
    #[serde(default)]
    pub note: String,
    /// Value the step's tool opens with (a field value such as the peer address).
    #[serde(default)]
    pub send: String,
}

/// A value given when the checklist was started from a template.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FieldValue {
    pub label: String,
    pub value: String,
}

/// Most field values kept per checklist.
pub const MAX_FIELDS: usize = 20;

/// A checklist in a project, copied from a runbook template.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Checklist {
    pub id: String,
    pub name: String,
    /// Name of the template it came from.
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    pub added_label: String,
    /// Values given at start (peer address, tunnel name ...).
    #[serde(default)]
    pub fields: Vec<FieldValue>,
    pub steps: Vec<Step>,
}

impl Checklist {
    fn done(&self) -> usize {
        self.steps.iter().filter(|s| s.done).count()
    }
}

fn too_long(s: &str, max: usize) -> bool {
    s.chars().count() > max
}

/// Check a checklist from the UI, trimming names.
fn clean_checklist(mut c: Checklist) -> Result<Checklist, ProjectError> {
    if !valid_id(&c.id) {
        return Err(ProjectError::InvalidId);
    }
    c.name = clean_name(&c.name, "Checklist")?;
    if too_long(&c.template, MAX_NAME) || too_long(&c.added_label, MAX_NAME) {
        return Err(ProjectError::NameTooLong);
    }
    if c.steps.len() > MAX_STEPS {
        return Err(ProjectError::TooManySteps);
    }
    c.fields.truncate(MAX_FIELDS);
    for f in &mut c.fields {
        if too_long(&f.label, MAX_NAME) || too_long(&f.value, MAX_NAME) {
            return Err(ProjectError::NameTooLong);
        }
        f.value = f.value.trim().to_string();
    }
    c.fields.retain(|f| !f.value.is_empty());
    for st in &mut c.steps {
        if !valid_id(&st.id) {
            return Err(ProjectError::InvalidId);
        }
        st.text = st.text.trim().to_string();
        if st.text.is_empty() {
            return Err(ProjectError::EmptyStep);
        }
        if too_long(&st.text, MAX_STEP) {
            return Err(ProjectError::StepTooLong);
        }
        if too_long(&st.hint, MAX_HINT) || too_long(&st.note, MAX_HINT) {
            return Err(ProjectError::NoteTooLong);
        }
        let tool_ok = st.tool.len() <= 64
            && st
                .tool
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !tool_ok {
            st.tool.clear();
        }
        if too_long(&st.done_label, MAX_NAME) || too_long(&st.send, MAX_NAME) {
            return Err(ProjectError::NameTooLong);
        }
        st.send = st.send.trim().to_string();
        if !st.done {
            st.done_label.clear();
        }
    }
    Ok(c)
}

/// One saved result: a tool's report plus the user's title and note.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub id: String,
    pub tool: String,
    pub title: String,
    #[serde(default)]
    pub note: String,
    /// Unix seconds.
    pub added: u64,
    /// When it was added, in the user's locale, for reports.
    #[serde(default)]
    pub added_label: String,
    pub report: Report,
}

/// A timestamped, plain-text note about one tool's work in a project. The
/// project and tool are fixed when the note is started; edits keep the
/// original creation time and record the last edit separately.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ToolNote {
    /// Generated by the UI when the draft starts, so saving twice updates
    /// the same note instead of adding a duplicate.
    pub id: String,
    /// Tool display name, as it appears in reports.
    pub tool: String,
    /// Tool registry id, for filtering in the UI.
    #[serde(default)]
    pub tool_id: String,
    pub text: String,
    /// Unix milliseconds.
    pub created: u64,
    /// Creation time with time zone, in the user's locale.
    pub created_label: String,
    /// IANA time zone at creation, e.g. America/New_York.
    #[serde(default)]
    pub time_zone: String,
    #[serde(default)]
    pub edited: Option<u64>,
    #[serde(default)]
    pub edited_label: String,
    /// Optional link to one saved result in the same project.
    #[serde(default)]
    pub item_id: Option<String>,
}

/// What the UI sends to save a note.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteInput {
    pub id: String,
    pub tool: String,
    #[serde(default)]
    pub tool_id: String,
    pub text: String,
    pub created: u64,
    pub created_label: String,
    #[serde(default)]
    pub time_zone: String,
    #[serde(default)]
    pub item_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub version: u32,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub notes: String,
    /// Unix seconds.
    pub created: u64,
    pub updated: u64,
    pub items: Vec<Item>,
    #[serde(default)]
    pub tool_notes: Vec<ToolNote>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checklists: Vec<Checklist>,
}

/// List entry, without the item contents.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSummary {
    pub id: String,
    pub name: String,
    pub created: u64,
    pub updated: u64,
    pub items: usize,
}

/// An item as the panel shows it: metadata and section titles only.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ItemView {
    pub id: String,
    pub tool: String,
    pub title: String,
    pub note: String,
    pub added: u64,
    pub added_label: String,
    pub sections: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProjectView {
    pub id: String,
    pub name: String,
    pub notes: String,
    pub created: u64,
    pub updated: u64,
    pub items: Vec<ItemView>,
    pub tool_notes: Vec<ToolNote>,
    pub checklists: Vec<Checklist>,
}

/// The panel's edit of one item. The order of edits is the new item order;
/// items left out are removed.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemEdit {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub note: String,
}

/// Just enough of a project file to list it, skipping item contents.
#[derive(Deserialize)]
struct Head {
    id: String,
    name: String,
    created: u64,
    updated: u64,
    items: Vec<IgnoredAny>,
}

/// Lowercase hex, 1 to 32 characters.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A new id from a nanosecond timestamp and a process-wide counter.
pub fn new_id(now_nanos: u128) -> String {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed) & 0xffff;
    format!("{:x}{n:04x}", now_nanos & 0xffff_ffff_ffff_ffff)
}

fn clean_name(name: &str, fallback: &str) -> Result<String, ProjectError> {
    let name = name.trim();
    if name.chars().count() > MAX_NAME {
        return Err(ProjectError::NameTooLong);
    }
    Ok(if name.is_empty() {
        fallback.to_string()
    } else {
        name.to_string()
    })
}

fn check_note(note: &str) -> Result<(), ProjectError> {
    if note.chars().count() > MAX_NOTE {
        Err(ProjectError::NoteTooLong)
    } else {
        Ok(())
    }
}

impl Project {
    fn summary(&self) -> ProjectSummary {
        ProjectSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            created: self.created,
            updated: self.updated,
            items: self.items.len(),
        }
    }

    fn view(&self) -> ProjectView {
        ProjectView {
            id: self.id.clone(),
            name: self.name.clone(),
            notes: self.notes.clone(),
            created: self.created,
            updated: self.updated,
            items: self
                .items
                .iter()
                .map(|i| ItemView {
                    id: i.id.clone(),
                    tool: i.tool.clone(),
                    title: i.title.clone(),
                    note: i.note.clone(),
                    added: i.added,
                    added_label: i.added_label.clone(),
                    sections: i.report.sections.iter().map(|s| s.title.clone()).collect(),
                })
                .collect(),
            tool_notes: self.tool_notes.clone(),
            checklists: self.checklists.clone(),
        }
    }
}

/// Project files in one directory.
pub struct ProjectStore {
    dir: PathBuf,
}

impl ProjectStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Ids of every project file present.
    fn ids(&self) -> Result<Vec<String>, ProjectError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(ProjectError::Io(format!(
                    "could not read {}: {e}",
                    self.dir.display()
                )));
            }
        };
        Ok(entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let id = name.strip_suffix(".json")?;
                valid_id(id).then(|| id.to_string())
            })
            .collect())
    }

    fn read_bytes(&self, id: &str) -> Result<Vec<u8>, ProjectError> {
        if !valid_id(id) {
            return Err(ProjectError::InvalidId);
        }
        let path = self.path(id);
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ProjectError::NotFound);
            }
            Err(e) => {
                return Err(ProjectError::Io(format!(
                    "could not read {}: {e}",
                    path.display()
                )));
            }
        };
        if meta.len() > MAX_PROJECT_BYTES as u64 {
            return Err(ProjectError::TooLarge(meta.len() as usize));
        }
        fs::read(&path)
            .map_err(|e| ProjectError::Io(format!("could not read {}: {e}", path.display())))
    }

    fn read(&self, id: &str) -> Result<Project, ProjectError> {
        let bytes = self.read_bytes(id)?;
        serde_json::from_slice(&bytes).map_err(|e| ProjectError::Corrupt(e.to_string()))
    }

    fn write(&self, p: &Project) -> Result<(), ProjectError> {
        let bytes = serde_json::to_vec(p).map_err(|e| ProjectError::Io(e.to_string()))?;
        if bytes.len() > MAX_PROJECT_BYTES {
            return Err(ProjectError::TooLarge(bytes.len()));
        }
        write_atomic(&self.dir, &format!("{}.json", p.id), &bytes).map_err(ProjectError::Io)
    }

    /// Every readable project, most recently updated first. Unreadable files
    /// are skipped, not deleted.
    pub fn list(&self) -> Result<Vec<ProjectSummary>, ProjectError> {
        let mut out = Vec::new();
        for id in self.ids()? {
            let Ok(bytes) = self.read_bytes(&id) else {
                continue;
            };
            let Ok(h) = serde_json::from_slice::<Head>(&bytes) else {
                continue;
            };
            if h.id != id {
                continue;
            }
            out.push(ProjectSummary {
                id: h.id,
                name: h.name,
                created: h.created,
                updated: h.updated,
                items: h.items.len(),
            });
        }
        out.sort_by(|a, b| b.updated.cmp(&a.updated).then_with(|| a.name.cmp(&b.name)));
        Ok(out)
    }

    pub fn create(&self, name: &str, id: String, now: u64) -> Result<ProjectSummary, ProjectError> {
        if !valid_id(&id) {
            return Err(ProjectError::InvalidId);
        }
        if self.ids()?.len() >= MAX_PROJECTS {
            return Err(ProjectError::TooManyProjects);
        }
        let p = Project {
            version: VERSION,
            id,
            name: clean_name(name, "Untitled project")?,
            notes: String::new(),
            created: now,
            updated: now,
            items: Vec::new(),
            tool_notes: Vec::new(),
            checklists: Vec::new(),
        };
        self.write(&p)?;
        Ok(p.summary())
    }

    pub fn get(&self, id: &str) -> Result<ProjectView, ProjectError> {
        Ok(self.read(id)?.view())
    }

    /// Apply the panel's edits: name, notes, and item order, titles and notes.
    pub fn update(
        &self,
        id: &str,
        name: &str,
        notes: &str,
        edits: &[ItemEdit],
        now: u64,
    ) -> Result<ProjectView, ProjectError> {
        let mut p = self.read(id)?;
        p.name = clean_name(name, "Untitled project")?;
        check_note(notes)?;
        p.notes = notes.to_string();

        let mut old = std::mem::take(&mut p.items);
        for edit in edits {
            check_note(&edit.note)?;
            let Some(pos) = old.iter().position(|i| i.id == edit.id) else {
                continue;
            };
            let mut item = old.swap_remove(pos);
            item.title = clean_name(&edit.title, &item.report.title)?;
            item.note = edit.note.clone();
            p.items.push(item);
        }
        // Notes linked to a removed result keep their text, without the link.
        for n in &mut p.tool_notes {
            if n.item_id
                .as_ref()
                .is_some_and(|iid| !p.items.iter().any(|i| &i.id == iid))
            {
                n.item_id = None;
            }
        }
        p.updated = now;
        self.write(&p)?;
        Ok(p.view())
    }

    pub fn delete(&self, id: &str) -> Result<(), ProjectError> {
        if !valid_id(id) {
            return Err(ProjectError::InvalidId);
        }
        match fs::remove_file(self.path(id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(ProjectError::NotFound),
            Err(e) => Err(ProjectError::Io(e.to_string())),
        }
    }

    /// Add a tool's report to a project.
    pub fn add(
        &self,
        id: &str,
        item_id: String,
        tool: &str,
        added_label: &str,
        report: Report,
        now: u64,
    ) -> Result<ProjectSummary, ProjectError> {
        if !valid_id(&item_id) {
            return Err(ProjectError::InvalidId);
        }
        report::validate(&report)?;
        let mut p = self.read(id)?;
        if p.items.len() >= MAX_ITEMS {
            return Err(ProjectError::TooManyItems);
        }
        let title = clean_name(&report.title, "Untitled result")
            .unwrap_or_else(|_| report.title.chars().take(MAX_NAME).collect());
        p.items.push(Item {
            id: item_id,
            tool: tool.to_string(),
            title,
            note: String::new(),
            added: now,
            added_label: added_label.to_string(),
            report,
        });
        p.updated = now;
        self.write(&p)?;
        Ok(p.summary())
    }

    /// Save a tool note: add it, or update the text and link of the note with
    /// the same id. The tool and creation time of an existing note never
    /// change. Saving unchanged text is a no-op, so repeated saves do not
    /// bump the edit time.
    pub fn save_note(
        &self,
        id: &str,
        input: NoteInput,
        edited_label: &str,
        now_ms: u64,
    ) -> Result<ToolNote, ProjectError> {
        if !valid_id(&input.id) {
            return Err(ProjectError::InvalidId);
        }
        if input.text.trim().is_empty() {
            return Err(ProjectError::EmptyNote);
        }
        check_note(&input.text)?;
        if input.tool.chars().count() > MAX_NAME
            || input.tool_id.chars().count() > MAX_NAME
            || input.created_label.chars().count() > MAX_NAME
            || input.time_zone.chars().count() > MAX_NAME
            || edited_label.chars().count() > MAX_NAME
        {
            return Err(ProjectError::NameTooLong);
        }
        let mut p = self.read(id)?;
        // A link to a result that is not in this project is dropped.
        let item_id = input
            .item_id
            .filter(|iid| p.items.iter().any(|i| &i.id == iid));

        let saved = if let Some(n) = p.tool_notes.iter_mut().find(|n| n.id == input.id) {
            if n.text == input.text && n.item_id == item_id {
                return Ok(n.clone());
            }
            n.text = input.text;
            n.item_id = item_id;
            n.edited = Some(now_ms);
            n.edited_label = edited_label.to_string();
            n.clone()
        } else {
            if p.tool_notes.len() >= MAX_TOOL_NOTES {
                return Err(ProjectError::TooManyNotes);
            }
            let note = ToolNote {
                id: input.id,
                tool: clean_name(&input.tool, "Notes")?,
                tool_id: input.tool_id,
                text: input.text,
                created: input.created,
                created_label: input.created_label,
                time_zone: input.time_zone,
                edited: None,
                edited_label: String::new(),
                item_id,
            };
            p.tool_notes.push(note.clone());
            note
        };
        p.updated = now_ms / 1000;
        self.write(&p)?;
        Ok(saved)
    }

    /// Delete one tool note. Deleting a note that is already gone is fine.
    pub fn delete_note(&self, id: &str, note_id: &str, now: u64) -> Result<(), ProjectError> {
        if !valid_id(note_id) {
            return Err(ProjectError::InvalidId);
        }
        let mut p = self.read(id)?;
        let before = p.tool_notes.len();
        p.tool_notes.retain(|n| n.id != note_id);
        if p.tool_notes.len() != before {
            p.updated = now;
            self.write(&p)?;
        }
        Ok(())
    }

    /// Add a checklist, or replace the one with the same id.
    pub fn save_checklist(
        &self,
        id: &str,
        checklist: Checklist,
        now: u64,
    ) -> Result<Checklist, ProjectError> {
        let c = clean_checklist(checklist)?;
        let mut p = self.read(id)?;
        if let Some(old) = p.checklists.iter_mut().find(|x| x.id == c.id) {
            if *old == c {
                return Ok(c);
            }
            *old = c.clone();
        } else {
            if p.checklists.len() >= MAX_CHECKLISTS {
                return Err(ProjectError::TooManyChecklists);
            }
            p.checklists.push(c.clone());
        }
        p.updated = now;
        self.write(&p)?;
        Ok(c)
    }

    /// Remove a checklist. Removing one that is already gone is fine.
    pub fn delete_checklist(
        &self,
        id: &str,
        checklist_id: &str,
        now: u64,
    ) -> Result<(), ProjectError> {
        if !valid_id(checklist_id) {
            return Err(ProjectError::InvalidId);
        }
        let mut p = self.read(id)?;
        let before = p.checklists.len();
        p.checklists.retain(|c| c.id != checklist_id);
        if p.checklists.len() != before {
            p.updated = now;
            self.write(&p)?;
        }
        Ok(())
    }

    /// The combined report for a project.
    pub fn report(&self, id: &str, generated: &str) -> Result<Report, ProjectError> {
        Ok(combined_report(&self.read(id)?, generated))
    }
}

/// Heading shown above one note in reports.
fn note_heading(n: &ToolNote, p: &Project) -> String {
    let mut parts = vec![n.created_label.clone()];
    if !n.time_zone.is_empty() && !n.created_label.contains(&n.time_zone) {
        parts[0] = format!("{} ({})", n.created_label, n.time_zone);
    }
    if n.edited.is_some() && !n.edited_label.is_empty() {
        parts.push(format!("edited {}", n.edited_label));
    }
    if let Some(iid) = &n.item_id
        && let Some((pos, item)) = p.items.iter().enumerate().find(|(_, i)| &i.id == iid)
    {
        parts.push(format!("about result {}: {}", pos + 1, item.title));
    }
    parts.join(" | ")
}

/// A tool's notes, oldest first, as one report section.
fn notes_section(p: &Project, tool: &str) -> Option<Section> {
    let mut notes: Vec<&ToolNote> = p.tool_notes.iter().filter(|n| n.tool == tool).collect();
    if notes.is_empty() {
        return None;
    }
    notes.sort_by_key(|n| n.created);
    Some(Section {
        title: format!("Notes: {tool}"),
        subtitle: format!(
            "{} note{}",
            notes.len(),
            if notes.len() == 1 { "" } else { "s" }
        ),
        blocks: vec![Block::Notes {
            items: notes
                .iter()
                .map(|n| NoteEntry {
                    heading: note_heading(n, p),
                    text: n.text.trim_end().to_string(),
                })
                .collect(),
        }],
        part: false,
    })
}

/// A checklist as a report section: one row per step.
fn checklist_section(c: &Checklist) -> Section {
    let mut sub = vec![format!("{} of {} steps done", c.done(), c.steps.len())];
    if !c.template.is_empty() && c.template != c.name {
        sub.push(format!("from {}", c.template));
    }
    if !c.added_label.is_empty() {
        sub.push(format!("added {}", c.added_label));
    }
    let rows = c
        .steps
        .iter()
        .enumerate()
        .map(|(n, st)| {
            vec![
                (n + 1).to_string(),
                if st.done {
                    "Done".into()
                } else {
                    "Open".into()
                },
                st.text.clone(),
                st.done_label.clone(),
                st.note.trim().to_string(),
            ]
        })
        .collect();
    let mut blocks = Vec::new();
    if !c.fields.is_empty() {
        blocks.push(Block::KeyValues {
            items: c
                .fields
                .iter()
                .map(|f| KeyValue {
                    key: f.label.clone(),
                    value: f.value.clone(),
                })
                .collect(),
        });
    }
    blocks.push(Block::Table {
        headers: vec![
            "#".into(),
            "Status".into(),
            "Step".into(),
            "Done at".into(),
            "Note".into(),
        ],
        rows,
    });
    Section {
        title: format!("Checklist: {}", c.name),
        subtitle: sub.join(" | "),
        blocks,
        part: false,
    }
}

/// Build one report from every item: optional notes, a contents table, then a
/// part heading per item followed by that item's sections. Each tool's notes
/// follow the last result from that tool; tools with notes but no saved
/// result get their own labeled part at the end.
pub fn combined_report(p: &Project, generated: &str) -> Report {
    let mut sections = Vec::new();
    // Tools with notes but no saved result, in order of their first note.
    let mut notes_only: Vec<&str> = Vec::new();
    let mut by_time: Vec<&ToolNote> = p.tool_notes.iter().collect();
    by_time.sort_by_key(|n| n.created);
    for n in by_time {
        if !p.items.iter().any(|i| i.tool == n.tool) && !notes_only.contains(&n.tool.as_str()) {
            notes_only.push(&n.tool);
        }
    }

    let mut overview = vec![Block::KeyValues {
        items: vec![
            KeyValue {
                key: "Project".to_string(),
                value: p.name.clone(),
            },
            KeyValue {
                key: "Results".to_string(),
                value: p.items.len().to_string(),
            },
            KeyValue {
                key: "Notes".to_string(),
                value: p.tool_notes.len().to_string(),
            },
        ],
    }];
    if !p.checklists.is_empty() {
        let steps: usize = p.checklists.iter().map(|c| c.steps.len()).sum();
        let done: usize = p.checklists.iter().map(Checklist::done).sum();
        if let Some(Block::KeyValues { items }) = overview.first_mut() {
            items.push(KeyValue {
                key: "Checklists".to_string(),
                value: format!("{} ({done} of {steps} steps done)", p.checklists.len()),
            });
        }
    }
    if !p.notes.trim().is_empty() {
        overview.push(Block::Paragraph {
            text: p.notes.trim().to_string(),
        });
    }
    if !p.items.is_empty() || !notes_only.is_empty() {
        let mut rows: Vec<Vec<String>> = p
            .items
            .iter()
            .enumerate()
            .map(|(n, i)| {
                vec![
                    (n + 1).to_string(),
                    i.title.clone(),
                    i.tool.clone(),
                    i.added_label.clone(),
                ]
            })
            .collect();
        for (k, tool) in notes_only.iter().enumerate() {
            rows.push(vec![
                (p.items.len() + k + 1).to_string(),
                "Notes only (no saved output)".to_string(),
                tool.to_string(),
                String::new(),
            ]);
        }
        overview.push(Block::Table {
            headers: vec!["#".into(), "Result".into(), "Tool".into(), "Added".into()],
            rows,
        });
    }
    sections.push(Section {
        title: "Overview".to_string(),
        blocks: overview,
        ..Default::default()
    });
    sections.extend(p.checklists.iter().map(checklist_section));

    for (n, item) in p.items.iter().enumerate() {
        let mut sub = vec![item.tool.clone()];
        if !item.added_label.is_empty() {
            sub.push(item.added_label.clone());
        }
        let mut blocks = Vec::new();
        if !item.report.subtitle.is_empty() {
            blocks.push(Block::Paragraph {
                text: item.report.subtitle.clone(),
            });
        }
        if !item.note.trim().is_empty() {
            blocks.push(Block::Paragraph {
                text: format!("Note: {}", item.note.trim()),
            });
        }
        sections.push(Section {
            title: format!("{}. {}", n + 1, item.title),
            subtitle: sub.join(" | "),
            blocks,
            part: true,
        });
        sections.extend(item.report.sections.iter().cloned().map(|mut s| {
            s.part = false;
            s
        }));
        let last_of_tool = !p.items[n + 1..].iter().any(|i| i.tool == item.tool);
        if last_of_tool && let Some(s) = notes_section(p, &item.tool) {
            sections.push(s);
        }
    }

    for (k, tool) in notes_only.iter().enumerate() {
        sections.push(Section {
            title: format!("{}. {tool}", p.items.len() + k + 1),
            subtitle: "Notes only, no saved output".to_string(),
            blocks: Vec::new(),
            part: true,
        });
        if let Some(s) = notes_section(p, tool) {
            sections.push(s);
        }
    }

    Report {
        title: p.name.clone(),
        subtitle: {
            let plural = |n: usize| if n == 1 { "" } else { "s" };
            let mut sub = format!("{} result{}", p.items.len(), plural(p.items.len()));
            if !p.tool_notes.is_empty() {
                sub.push_str(&format!(
                    ", {} note{}",
                    p.tool_notes.len(),
                    plural(p.tool_notes.len())
                ));
            }
            sub
        },
        generated: generated.to_string(),
        tool: "Projects".to_string(),
        sections,
    }
}

/// Directory for project files under the app data dir.
pub fn projects_dir(app_data: &Path) -> PathBuf {
    app_data.join("projects")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::core::Format;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "omnipacket-projects-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn rep(title: &str) -> Report {
        Report {
            title: title.to_string(),
            subtitle: "sub".to_string(),
            tool: "Port Scanner".to_string(),
            sections: vec![Section {
                title: "Summary".to_string(),
                blocks: vec![Block::Paragraph {
                    text: "x".to_string(),
                }],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn store(tag: &str) -> ProjectStore {
        ProjectStore::new(temp_dir(tag))
    }

    fn note(id: &str, tool: &str, text: &str, created: u64) -> NoteInput {
        NoteInput {
            id: id.to_string(),
            tool: tool.to_string(),
            tool_id: tool.to_lowercase().replace(' ', "-"),
            text: text.to_string(),
            created,
            created_label: format!("t{created} EST"),
            time_zone: "America/New_York".to_string(),
            item_id: None,
        }
    }

    fn checklist(id: &str, steps: &[(&str, &str, bool)]) -> Checklist {
        Checklist {
            id: id.into(),
            name: " Branch VPN down ".into(),
            template: "Branch VPN down".into(),
            added_label: "Dec 20, 2026, 9:00 AM EST".into(),
            fields: vec![FieldValue {
                label: "Peer address".into(),
                value: " 203.0.113.20 ".into(),
            }],
            steps: steps
                .iter()
                .enumerate()
                .map(|(n, (text, tool, done))| Step {
                    id: format!("{:x}", n + 10),
                    text: text.to_string(),
                    hint: String::new(),
                    tool: tool.to_string(),
                    done: *done,
                    done_label: if *done {
                        "9:05 AM".into()
                    } else {
                        "stale".into()
                    },
                    note: String::new(),
                    send: if tool.is_empty() {
                        String::new()
                    } else {
                        "203.0.113.20".into()
                    },
                })
                .collect(),
        }
    }

    #[test]
    fn checklists_save_replace_delete_and_export() {
        let st = store("checklists");
        let p = st.create("Acme", "c1".into(), 100).unwrap();
        let c = checklist(
            "cc1",
            &[
                ("Resolve the peer", "dig", true),
                ("Check the tunnel", "", false),
            ],
        );
        let saved = st.save_checklist(&p.id, c.clone(), 200).unwrap();
        assert_eq!(saved.name, "Branch VPN down");
        assert_eq!(
            saved.steps[1].done_label, "",
            "open steps carry no done time"
        );

        let mut c2 = saved.clone();
        c2.steps[1].done = true;
        c2.steps[1].done_label = "9:10 AM".into();
        c2.steps[1].note = "tunnel up after rekey".into();
        st.save_checklist(&p.id, c2, 300).unwrap();
        let v = st.get(&p.id).unwrap();
        assert_eq!(v.checklists.len(), 1);
        assert!(v.checklists[0].steps[1].done);

        let r = st.report(&p.id, "now").unwrap();
        let sec = r
            .sections
            .iter()
            .find(|s| s.title == "Checklist: Branch VPN down")
            .unwrap();
        assert!(sec.subtitle.starts_with("2 of 2 steps done"));
        let Block::KeyValues { items } = &sec.blocks[0] else {
            panic!()
        };
        assert_eq!(items[0].value, "203.0.113.20");
        assert_eq!(v.checklists[0].steps[0].send, "203.0.113.20");
        let Block::Table { rows, .. } = &sec.blocks[1] else {
            panic!()
        };
        assert_eq!(
            rows[1],
            [
                "2",
                "Done",
                "Check the tunnel",
                "9:10 AM",
                "tunnel up after rekey"
            ]
        );
        let Block::KeyValues { items } = &r.sections[0].blocks[0] else {
            panic!()
        };
        assert!(
            items
                .iter()
                .any(|kv| kv.key == "Checklists" && kv.value == "1 (2 of 2 steps done)")
        );

        st.delete_checklist(&p.id, "cc1", 400).unwrap();
        st.delete_checklist(&p.id, "cc1", 500).unwrap();
        assert!(st.get(&p.id).unwrap().checklists.is_empty());
    }

    #[test]
    fn checklists_validate_input() {
        let st = store("checklists-bad");
        let p = st.create("Acme", "c2".into(), 100).unwrap();
        let bad_id = checklist("../x", &[("a", "", false)]);
        assert_eq!(
            st.save_checklist(&p.id, bad_id, 1),
            Err(ProjectError::InvalidId)
        );
        let empty = checklist("cc2", &[("  ", "", false)]);
        assert_eq!(
            st.save_checklist(&p.id, empty, 1),
            Err(ProjectError::EmptyStep)
        );
        let long = checklist("cc3", &[(&"x".repeat(MAX_STEP + 1), "", false)]);
        assert_eq!(
            st.save_checklist(&p.id, long, 1),
            Err(ProjectError::StepTooLong)
        );
        let many: Vec<(&str, &str, bool)> = vec![("a", "", false); MAX_STEPS + 1];
        assert_eq!(
            st.save_checklist(&p.id, checklist("cc4", &many), 1),
            Err(ProjectError::TooManySteps)
        );
        // A tool id that is not a plain id is dropped, not rejected.
        let odd = st
            .save_checklist(&p.id, checklist("cc5", &[("a", "../../x", false)]), 1)
            .unwrap();
        assert_eq!(odd.steps[0].tool, "");
        for n in 1..MAX_CHECKLISTS {
            st.save_checklist(&p.id, checklist(&format!("d{n:x}"), &[("a", "", false)]), 1)
                .unwrap();
        }
        assert_eq!(
            st.save_checklist(&p.id, checklist("ffff", &[("a", "", false)]), 1),
            Err(ProjectError::TooManyChecklists)
        );
    }

    #[test]
    fn notes_save_edit_and_delete() {
        let st = store("notes");
        let p = st.create("Acme", "a1".into(), 100).unwrap();

        let n = st
            .save_note(&p.id, note("e1", "Port Scanner", "first", 1_000), "", 2_000)
            .unwrap();
        assert_eq!(n.created, 1_000);
        assert_eq!(n.edited, None);

        // Saving the same draft again does not duplicate or bump the edit time.
        st.save_note(&p.id, note("e1", "Port Scanner", "first", 1_000), "", 3_000)
            .unwrap();
        let v = st.get(&p.id).unwrap();
        assert_eq!(v.tool_notes.len(), 1);
        assert_eq!(v.tool_notes[0].edited, None);

        // An edit keeps creation time and tool, and records the edit.
        let mut edit = note("e1", "Dig", "first, revised", 9_999);
        edit.created_label = "ignored".into();
        let n = st.save_note(&p.id, edit, "later EST", 4_000).unwrap();
        assert_eq!(n.text, "first, revised");
        assert_eq!(n.tool, "Port Scanner");
        assert_eq!(n.created, 1_000);
        assert_eq!(n.created_label, "t1000 EST");
        assert_eq!(n.edited, Some(4_000));
        assert_eq!(n.edited_label, "later EST");

        st.delete_note(&p.id, "e1", 5).unwrap();
        st.delete_note(&p.id, "e1", 5).unwrap();
        assert!(st.get(&p.id).unwrap().tool_notes.is_empty());
    }

    #[test]
    fn notes_validate_input() {
        let st = store("notes-bad");
        let p = st.create("Acme", "a2".into(), 100).unwrap();
        assert_eq!(
            st.save_note(&p.id, note("../x", "Dig", "x", 1), "", 1),
            Err(ProjectError::InvalidId)
        );
        assert_eq!(
            st.save_note(&p.id, note("e2", "Dig", "  \n ", 1), "", 1),
            Err(ProjectError::EmptyNote)
        );
        assert_eq!(
            st.save_note(
                &p.id,
                note("e3", "Dig", &"x".repeat(MAX_NOTE + 1), 1),
                "",
                1
            ),
            Err(ProjectError::NoteTooLong)
        );
        assert_eq!(
            st.save_note("ffff", note("e4", "Dig", "x", 1), "", 1),
            Err(ProjectError::NotFound)
        );
    }

    #[test]
    fn note_links_must_point_into_the_project() {
        let st = store("notes-link");
        let p = st.create("Acme", "a3".into(), 100).unwrap();
        st.add(&p.id, "b1".into(), "Port Scanner", "", rep("Scan"), 101)
            .unwrap();
        let mut n = note("e5", "Port Scanner", "about the scan", 1);
        n.item_id = Some("b1".into());
        assert_eq!(
            st.save_note(&p.id, n, "", 1).unwrap().item_id.as_deref(),
            Some("b1")
        );
        let mut n = note("e6", "Port Scanner", "dangling", 2);
        n.item_id = Some("c9".into());
        assert_eq!(st.save_note(&p.id, n, "", 2).unwrap().item_id, None);

        // Removing the result keeps the note but drops the link.
        st.update(&p.id, "Acme", "", &[], 200).unwrap();
        let v = st.get(&p.id).unwrap();
        assert_eq!(v.tool_notes.len(), 2);
        assert!(v.tool_notes.iter().all(|n| n.item_id.is_none()));
    }

    #[test]
    fn notes_sit_after_their_tools_results_in_reports() {
        let st = store("notes-report");
        let p = st.create("Acme", "a4".into(), 100).unwrap();
        st.add(&p.id, "b1".into(), "Port Scanner", "", rep("Scan 1"), 101)
            .unwrap();
        let mut dns = rep("Audit");
        dns.tool = "DNS Analyzer".into();
        st.add(&p.id, "b2".into(), "DNS Analyzer", "", dns, 102)
            .unwrap();
        st.add(&p.id, "b3".into(), "Port Scanner", "", rep("Scan 2"), 103)
            .unwrap();
        // Saved out of order: the report lists them oldest first.
        st.save_note(&p.id, note("e2", "Port Scanner", "second <b>", 20), "", 1)
            .unwrap();
        let mut linked = note("e1", "Port Scanner", "first", 10);
        linked.item_id = Some("b3".into());
        st.save_note(&p.id, linked, "", 1).unwrap();
        st.save_note(&p.id, note("e3", "Wake-on-LAN", "woke lab box", 30), "", 1)
            .unwrap();

        let r = st.report(&p.id, "now").unwrap();
        let titles: Vec<&str> = r.sections.iter().map(|s| s.title.as_str()).collect();
        let scan2 = titles.iter().position(|t| *t == "3. Scan 2").unwrap();
        let notes = titles
            .iter()
            .position(|t| *t == "Notes: Port Scanner")
            .unwrap();
        assert!(notes > scan2, "{titles:?}");
        assert_eq!(
            titles
                .iter()
                .filter(|t| t.starts_with("Notes: Port"))
                .count(),
            1
        );
        let wol = titles.iter().position(|t| *t == "4. Wake-on-LAN").unwrap();
        assert!(r.sections[wol].part);
        assert_eq!(r.sections[wol].subtitle, "Notes only, no saved output");
        assert_eq!(titles[wol + 1], "Notes: Wake-on-LAN");

        let Block::Notes { items } = &r.sections[notes].blocks[0] else {
            panic!("expected notes block");
        };
        assert_eq!(items[0].text, "first");
        assert!(items[0].heading.contains("(America/New_York)"));
        assert!(items[0].heading.contains("about result 3: Scan 2"));
        assert_eq!(items[1].text, "second <b>");

        // The HTML export escapes note text.
        let html = String::from_utf8(report::render(&r, Format::Html).unwrap()).unwrap();
        assert!(html.contains("second &lt;b&gt;"));
    }

    #[test]
    fn id_validation() {
        assert!(valid_id("0af9"));
        assert!(!valid_id(""));
        assert!(!valid_id("../etc"));
        assert!(!valid_id("ABC"));
        assert!(!valid_id(&"a".repeat(33)));
        let a = new_id(123);
        let b = new_id(123);
        assert!(valid_id(&a) && valid_id(&b) && a != b);
    }

    #[test]
    fn create_list_get_delete() {
        let s = store("crud");
        assert!(s.list().unwrap().is_empty());
        s.create("  Branch audit  ", "a1".into(), 10).unwrap();
        s.create("", "b2".into(), 20).unwrap();
        let list = s.list().unwrap();
        assert_eq!(list.len(), 2);
        // Most recently updated first; empty name gets a default.
        assert_eq!(list[0].name, "Untitled project");
        assert_eq!(list[1].name, "Branch audit");
        assert_eq!(s.get("a1").unwrap().name, "Branch audit");
        s.delete("a1").unwrap();
        assert_eq!(s.get("a1"), Err(ProjectError::NotFound));
        assert_eq!(s.delete("a1"), Err(ProjectError::NotFound));
    }

    #[test]
    fn rejects_bad_ids_before_touching_disk() {
        let s = store("ids");
        assert_eq!(s.get("../x"), Err(ProjectError::InvalidId));
        assert_eq!(s.delete("x/y"), Err(ProjectError::InvalidId));
        assert_eq!(s.create("p", "Z".into(), 1), Err(ProjectError::InvalidId));
    }

    #[test]
    fn add_and_view_items() {
        let s = store("add");
        s.create("P", "a1".into(), 1).unwrap();
        let sum = s
            .add(
                "a1",
                "c1".into(),
                "Port Scanner",
                "Oct 29",
                rep("Port scan: 10.0.0.0/24"),
                5,
            )
            .unwrap();
        assert_eq!(sum.items, 1);
        assert_eq!(sum.updated, 5);
        let v = s.get("a1").unwrap();
        assert_eq!(v.items[0].title, "Port scan: 10.0.0.0/24");
        assert_eq!(v.items[0].sections, ["Summary"]);
        assert_eq!(s.list().unwrap()[0].items, 1);
    }

    #[test]
    fn add_rejects_empty_report() {
        let s = store("empty");
        s.create("P", "a1".into(), 1).unwrap();
        let r = Report::default();
        assert!(matches!(
            s.add("a1", "c1".into(), "t", "", r, 2),
            Err(ProjectError::Report(_))
        ));
    }

    #[test]
    fn update_reorders_renames_and_removes() {
        let s = store("update");
        s.create("P", "a1".into(), 1).unwrap();
        for (i, t) in ["one", "two", "three"].iter().enumerate() {
            s.add("a1", format!("c{i}"), "t", "", rep(t), 2).unwrap();
        }
        let edits = vec![
            ItemEdit {
                id: "c2".into(),
                title: "Third first".into(),
                note: "check this".into(),
            },
            ItemEdit {
                id: "c0".into(),
                title: "".into(),
                note: String::new(),
            },
            ItemEdit {
                id: "zz".into(),
                title: "ignored".into(),
                note: String::new(),
            },
        ];
        let v = s.update("a1", "Renamed", "notes", &edits, 9).unwrap();
        let titles: Vec<_> = v.items.iter().map(|i| i.title.as_str()).collect();
        // c1 was left out, so it is removed; an empty title falls back to the report title.
        assert_eq!(titles, ["Third first", "one"]);
        assert_eq!(v.items[0].note, "check this");
        assert_eq!(v.name, "Renamed");
        assert_eq!(v.updated, 9);
    }

    #[test]
    fn limits() {
        let s = store("limits");
        assert_eq!(
            s.create(&"n".repeat(MAX_NAME + 1), "a1".into(), 1),
            Err(ProjectError::NameTooLong)
        );
        s.create("P", "a1".into(), 1).unwrap();
        assert_eq!(
            s.update("a1", "P", &"n".repeat(MAX_NOTE + 1), &[], 2),
            Err(ProjectError::NoteTooLong)
        );
    }

    #[test]
    fn corrupt_files_are_skipped_in_list() {
        let s = store("corrupt");
        s.create("Good", "a1".into(), 1).unwrap();
        fs::write(s.dir.join("b2.json"), b"{not json").unwrap();
        fs::write(s.dir.join("notes.txt"), b"ignored").unwrap();
        let list = s.list().unwrap();
        assert_eq!(list.len(), 1);
        assert!(matches!(s.get("b2"), Err(ProjectError::Corrupt(_))));
    }

    #[test]
    fn combined_report_structure() {
        let s = store("combined");
        s.create("Site audit", "a1".into(), 1).unwrap();
        s.add(
            "a1",
            "c1".into(),
            "Port Scanner",
            "Oct 29, 9:00 AM",
            rep("Port scan"),
            2,
        )
        .unwrap();
        s.add(
            "a1",
            "c2".into(),
            "DNS Analyzer",
            "Oct 29, 9:05 AM",
            rep("DNS audit"),
            3,
        )
        .unwrap();
        s.update(
            "a1",
            "Site audit",
            "Quarterly review",
            &[
                ItemEdit {
                    id: "c1".into(),
                    title: "Port scan".into(),
                    note: "two hosts down".into(),
                },
                ItemEdit {
                    id: "c2".into(),
                    title: "DNS audit".into(),
                    note: String::new(),
                },
            ],
            4,
        )
        .unwrap();
        let r = s.report("a1", "now").unwrap();
        assert_eq!(r.title, "Site audit");
        assert_eq!(r.subtitle, "2 results");
        let titles: Vec<_> = r
            .sections
            .iter()
            .map(|s| (s.title.as_str(), s.part))
            .collect();
        assert_eq!(
            titles,
            [
                ("Overview", false),
                ("1. Port scan", true),
                ("Summary", false),
                ("2. DNS audit", true),
                ("Summary", false),
            ]
        );
        assert_eq!(r.sections[1].subtitle, "Port Scanner | Oct 29, 9:00 AM");
        assert!(
            matches!(&r.sections[1].blocks[1], Block::Paragraph { text } if text == "Note: two hosts down")
        );
        for f in [Format::Html, Format::Pdf, Format::Markdown, Format::Text] {
            assert!(!report::render(&r, f).unwrap().is_empty());
        }
    }
}

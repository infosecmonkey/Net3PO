# Format Validator

> Check YAML, JSON, TOML, XML, CSV/TSV, INI and .env files for syntax errors with exact line and column, catch YAML values that silently change type, and pretty-print, minify or convert: YAML, JSON and TOML both ways, CSV, TSV and XML to JSON or YAML, and JSON or YAML to CSV or TSV.

**Sidebar group:** Analysis · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- A Docker Compose, Kubernetes, Ansible or GitHub Actions file fails to load and the error from the tool is vague.
- You want to know before deploying whether a YAML value such as `NO`, `on`, `08` or `1.10` will be read as a boolean or number by some parsers.
- An API returned JSON, or someone sent an XML or TOML file, and you need to confirm it is well formed and read it indented.
- A CSV export will not import because some rows have the wrong number of fields or a broken quote.
- You need the same data in another format: a YAML file as JSON for an API, a CSV inventory as JSON or YAML for an automation tool, an API's JSON array as CSV for a spreadsheet, or an XML export as JSON.

## Quick start

1. Open **Format Validator** from the Analysis group.
2. Paste text into the editor, click **Open file**, or drop a file on the panel.
3. The type is detected from the file extension and the content. **type** shows **Auto (YAML)** or similar; pick a type to override it.
4. Validation runs as you type. Read the badge: **Valid** or **Invalid**, with error and warning counts.
5. Click an issue to jump to it: the line is selected in the editor and highlighted.
6. Use **Format** (with **indent**) to pretty-print, **Minify** for JSON or XML, or **convert to** and **Convert** to get the data in another format in an output box.
7. **Copy** or **Save as** the result, or **Export** a report of the findings.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| Editor | The text to check. Line numbers on the left; lines with issues are tinted (red for errors, amber for warnings). | Up to 20 MB. Files that are not valid UTF-8 are loaded with the bad bytes replaced, and the panel says so. |
| type | The format to validate as. **Auto** detects it from the file name, then the content. | Auto, YAML, JSON, JSON with comments, TOML, XML, CSV, TSV, INI, .env |
| Open file | Native file dialog. Dropping a file on the panel does the same. | Any file up to 20 MB |
| Validate | Runs the check now instead of waiting for the typing pause. | |
| indent | Indent for **Format** and **Convert**. Tab is not offered for YAML, which forbids tabs in indentation. | 2 spaces (default), 4 spaces, tab |
| Format | Pretty-prints in the same format and replaces the editor text. **Undo** restores the previous text. | YAML, JSON, JSON with comments, TOML, XML |
| Minify | Removes all optional whitespace. | JSON, JSON with comments, XML |
| convert to / Convert | Converts the data and shows it in an output box with **Use as input**, **Copy** and **Save as**. | See the conversion table below |
| rows as arrays | CSV and TSV only: each row becomes an array of fields, header row included, instead of an object keyed by the header. | Off |
| type warnings | YAML: warn on plain values that some parsers read as another type. | On |
| indent warnings | YAML: warn when the indentation step changes through the file. | On |
| trailing spaces | Warn on lines that end in spaces or tabs (any format). | Off |

### Conversions

| From | To | How the data maps |
|---|---|---|
| YAML, JSON, JSON with comments | JSON, YAML, TOML | Rebuilt from the parsed data (see below). |
| TOML | JSON, YAML | Rebuilt from the parsed data. |
| CSV, TSV | JSON, YAML | An array with one object per row, keyed by the header row. All values stay strings, so ZIP codes, serial numbers and port lists with leading zeros are kept. An empty column name becomes `column N`, a repeated one `name_2`; a short row gets null for the missing fields; extra fields get keys `column N`. With **rows as arrays**, an array of arrays. |
| XML | JSON, YAML | `{"root": ...}`. Attributes become `@name` keys. An element with only text becomes a string (null when empty); with attributes or child elements its text is `#text`. A repeated child element becomes an array; a child that appears once is not an array. All values are strings. Comments, processing instructions and the DOCTYPE are dropped. Nesting is limited to 512 levels. |
| JSON, JSON with comments, YAML | CSV, TSV | An array of objects gives one row per object, with a header from every key in the order first seen (missing keys are empty cells). An array of arrays is written row by row; an array of plain values becomes one `value` column; a single object becomes one row. Nested objects and arrays are written as compact JSON in their cell. Several YAML documents become one row each. |

CSV output quotes fields that hold a comma (tab for TSV), a quote or a line break. A cell that starts with `=`, `+`, `-`, `@` or a tab and is not a number gets a leading `'`, so a spreadsheet shows it as text instead of running it as a formula (`-5` stays as it is). The note above the output says when this happened.

Example: this JSON

```json
[{"host": "fw1", "ip": "192.0.2.1", "tags": ["edge"]}, {"host": "sw1", "ip": "192.0.2.2"}]
```

converts to this CSV:

```
host,ip,tags
fw1,192.0.2.1,"[""edge""]"
sw1,192.0.2.2,
```

## Reading the results

The summary line shows the badge, error and warning counts, the line count and format facts such as document count, root type, nesting depth, anchors and aliases (YAML), delimiter and columns (CSV), or sections and keys (INI).

Each issue shows severity, `line:column`, the message and a short rule name. Only errors make a file **Invalid**; warnings and info do not.

Below the issues, the outline lists the top-level keys (YAML, JSON, TOML), the root's child elements (XML), the column names (CSV/TSV), the sections (INI) or the variables (.env).

Worked example, a Compose file:

```yaml
services:
  web:
    image: nginx
    ports:
      - 22:22
    environment:
      DEBUG: yes
  web:
    image: example.com/app
```

The result is **Invalid** with:

- `5:9` warning **type-change**: `22:22` is a base 60 number in YAML 1.1 (it becomes 1342). Quote it: `"22:22"`.
- `7:14` warning **type-change**: `yes` is a boolean in YAML 1.1 but a string in YAML 1.2. Quote it if the app expects the text.
- `8:3` error **duplicate-key**: `web` is defined twice (first at line 2). Many parsers silently keep only the last one.

### Checks per format

| Format | Errors | Warnings and info |
|---|---|---|
| YAML | Syntax (from a YAML 1.2 parser), tabs in indentation, duplicate keys, unknown aliases, nesting deeper than 512 | Values that change type (`yes`/`no`/`on`/`off`/`y`/`n`, leading zeros like `08`, exponent numbers like `1e3`, base 60 like `22:22`, versions like `1.10`), `key:value` missing a space, mixed indentation steps, trailing spaces, multi-document streams |
| JSON | Syntax, comments, trailing commas | Duplicate keys (most parsers keep the last) |
| JSON with comments | Syntax, unclosed block comment. `//` and `/* */` comments and trailing commas are allowed | Duplicate keys |
| TOML | Syntax, duplicate keys and tables, invalid values (from the `toml` parser) | |
| XML | Well-formedness: mismatched or unclosed tags, more than one root, duplicate or malformed attributes, undefined entities, text outside the root, a late XML declaration | DOCTYPE present (the DTD is not loaded) |
| CSV / TSV | Rows whose field count differs from the header, unclosed quotes, text after a closing quote | Bare quotes in unquoted fields, blank lines, duplicate column names. The CSV delimiter (comma, semicolon, pipe or tab) is detected from the first line |
| INI | Section headers without `]`, lines that are not `key = value`, `[section]` or a comment | Duplicate sections, duplicate keys in a section |
| .env | Invalid variable names, missing `=`, unclosed quotes | Spaces around `=`, unquoted values with spaces, variables set twice |

## What the results do and do not tell you

- This checks syntax and the common pitfalls above. It does not validate against a schema (Compose, Kubernetes, XSD, JSON Schema), so a file can be valid YAML and still be rejected by the app that reads it.
- YAML is checked as YAML 1.2. The type warnings exist because many tools (PyYAML, Ansible, older Go and Ruby libraries) still follow YAML 1.1 rules.
- The YAML parser stops at the first syntax error, so issues after it appear once it is fixed. JSON and TOML also report their first syntax error; comment, trailing comma, CSV, INI and .env checks list every problem.
- XML is checked for well-formedness only. DTDs and external entities are never loaded or fetched.
- **Format** and **Convert** rebuild YAML and TOML from the parsed data: comments are dropped, YAML anchors are expanded and merge keys (`<<`) are applied. Strings that could be misread are quoted in YAML output. TOML has no null, so JSON or YAML with nulls cannot convert to TOML. Several YAML documents convert to one JSON array.
- XML **Format** and **Minify** trim whitespace around text content.
- Up to 500 issues are listed. Very large inputs are checked after a longer typing pause.

## Online activity and privacy

Nothing leaves this computer. Parsing runs locally in the app. The editor text is kept in memory while the app is open, so it survives switching tools, and is not saved to disk unless you click **Save as**.

## Export and projects

With **Keep results between sessions** on in [Settings](settings.md#results), the text (up to 512 KB), file name and options are saved and come back at the next launch.

**Export** builds a report with the source name, format, result, summary facts, every listed issue with its position, and the outline. It does not include the file content. Available as HTML, PDF, Markdown or text, or added to a project.

## Platform notes

Same on macOS, Windows and Linux. Files with Windows line endings (CRLF) are fine.

## Troubleshooting

**"input is too large".** The text is over 20 MB. Split the file or check a part of it.

**"File is not valid UTF-8".** The file uses another encoding (for example Latin-1 or UTF-16). Bad bytes were replaced with the Unicode replacement character; convert the file to UTF-8 for exact results.

**"not valid YAML / JSON / TOML" when clicking Format or Convert.** Formatting needs a valid document. Fix the errors listed first.

**"CSV needs an array of objects or arrays" or "the array mixes objects, arrays and plain values".** CSV is a table. Convert an array whose items are all objects, all arrays or all plain values; for a nested document, pick the array inside it first.

**"line N, column N: quoted field is never closed" or "unexpected character after a closing quote".** Conversion from CSV needs valid quoting. The validation list shows the same problem; fix it first.

**"not well-formed XML ... (line N, column N)".** Fix the XML errors in the list before converting.

**CSV or TSV to TOML is not offered.** TOML must start with a table, and a CSV converts to an array. Convert to JSON or YAML instead.

**"TOML has no null".** A value in the source is null. Replace it or leave the key out before converting to TOML.

**"aliases expand to more than 2000000 nodes".** The YAML uses aliases that multiply into a huge document (an alias bomb). Validation still works; only conversion refuses.

**Type was detected wrong.** Content sniffing is a guess for short or ambiguous text. Pick the type in **type**.

## Related tools

[Config Diff](config-diff.md) · [Encoder Workbench](encoder-workbench.md) · [Regex Builder](regex-builder.md)

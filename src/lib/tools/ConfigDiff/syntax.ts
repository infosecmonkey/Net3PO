// Syntax colors for Config Diff. highlight.js (BSD-3-Clause) does the
// tokenizing; only the languages listed here are bundled. Output is turned into
// plain {text, cls} tokens per line, so nothing is ever inserted as HTML.

import hljs from "highlight.js/lib/core";
import type { HLJSApi, Language } from "highlight.js";
import bash from "highlight.js/lib/languages/bash";
import csharp from "highlight.js/lib/languages/csharp";
import css from "highlight.js/lib/languages/css";
import go from "highlight.js/lib/languages/go";
import ini from "highlight.js/lib/languages/ini";
import java from "highlight.js/lib/languages/java";
import javascript from "highlight.js/lib/languages/javascript";
import json from "highlight.js/lib/languages/json";
import markdown from "highlight.js/lib/languages/markdown";
import nginx from "highlight.js/lib/languages/nginx";
import php from "highlight.js/lib/languages/php";
import powershell from "highlight.js/lib/languages/powershell";
import python from "highlight.js/lib/languages/python";
import rust from "highlight.js/lib/languages/rust";
import sql from "highlight.js/lib/languages/sql";
import typescript from "highlight.js/lib/languages/typescript";
import xml from "highlight.js/lib/languages/xml";
import yaml from "highlight.js/lib/languages/yaml";

/** FortiOS CLI config (`show full-configuration`, backups). */
function fortios(): Language {
  return {
    name: "FortiOS",
    contains: [
      { scope: "comment", begin: /^\s*#/, end: /$/ },
      {
        match: [/^\s*config/, /\s+/, /.+$/],
        scope: { 1: "keyword", 3: "section" },
      },
      {
        match: [/^\s*edit/, /\s+/, /.+$/],
        scope: { 1: "keyword", 3: "title" },
      },
      {
        match: [/^\s*(?:set|unset|append|select|unselect)/, /\s+/, /[\w.-]+/],
        scope: { 1: "keyword", 3: "attr" },
      },
      { scope: "keyword", match: /^\s*(?:next|end)\b/ },
      { scope: "string", begin: /"/, end: /"/, contains: [{ match: /\\./ }] },
      { scope: "number", match: /\b\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?\b/ },
      { scope: "literal", match: /\b(?:enable|disable|accept|deny|all|any|none)\b/ },
      { scope: "number", match: /\b\d+\b/ },
    ],
  };
}

/** Cisco IOS, IOS-XE, ASA and NX-OS running configs. */
function cisco(): Language {
  return {
    name: "Cisco",
    contains: [
      { scope: "comment", begin: /^\s*!/, end: /$/ },
      {
        match: [
          /^(?:interface|router|line|vlan|class-map|policy-map|crypto map|object-group|object|ip access-list|ipv6 access-list|route-map|track|vrf definition|tunnel-group|group-policy)/,
          /\s+/,
          /.+$/,
        ],
        scope: { 1: "keyword", 3: "section" },
      },
      { match: [/\bdescription/, /.*$/], scope: { 1: "keyword", 2: "string" } },
      { match: [/^\s*hostname/, /\s+/, /\S+/], scope: { 1: "keyword", 3: "title" } },
      { scope: "keyword", match: /^\s*no\b/ },
      {
        scope: "literal",
        match: /\b(?:permit|deny|shutdown|any|host|eq|access|trunk|enable|disable)\b/,
      },
      { scope: "number", match: /\b\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?\b/ },
      { scope: "number", match: /\b\d+\b/ },
    ],
  };
}

const REGISTERED: [string, (h: HLJSApi) => Language][] = [
  ["bash", bash],
  ["csharp", csharp],
  ["css", css],
  ["go", go],
  ["ini", ini],
  ["java", java],
  ["javascript", javascript],
  ["json", json],
  ["markdown", markdown],
  ["nginx", nginx],
  ["php", php],
  ["powershell", powershell],
  ["python", python],
  ["rust", rust],
  ["sql", sql],
  ["typescript", typescript],
  ["xml", xml],
  ["yaml", yaml],
  ["fortios", fortios],
  ["cisco", cisco],
];
for (const [name, lang] of REGISTERED) hljs.registerLanguage(name, lang);

export interface SyntaxLang {
  id: string;
  label: string;
  exts: string[];
}

/** Languages offered in the Syntax menu, in menu order. */
export const LANGS: SyntaxLang[] = [
  { id: "fortios", label: "FortiOS config", exts: [] },
  { id: "cisco", label: "Cisco config", exts: [] },
  { id: "xml", label: "HTML / XML", exts: ["html", "htm", "xhtml", "xml", "svg", "plist", "xsd", "xsl"] },
  { id: "css", label: "CSS", exts: ["css", "scss", "less"] },
  { id: "javascript", label: "JavaScript", exts: ["js", "mjs", "cjs", "jsx"] },
  { id: "typescript", label: "TypeScript", exts: ["ts", "tsx", "mts", "cts"] },
  { id: "json", label: "JSON", exts: ["json", "jsonc", "geojson"] },
  { id: "yaml", label: "YAML", exts: ["yaml", "yml"] },
  { id: "python", label: "Python", exts: ["py", "pyw"] },
  { id: "bash", label: "Shell", exts: ["sh", "bash", "zsh", "ksh"] },
  { id: "powershell", label: "PowerShell", exts: ["ps1", "psm1", "psd1"] },
  { id: "sql", label: "SQL", exts: ["sql"] },
  { id: "ini", label: "INI / TOML", exts: ["ini", "toml", "properties"] },
  { id: "nginx", label: "nginx", exts: [] },
  { id: "markdown", label: "Markdown", exts: ["md", "markdown"] },
  { id: "go", label: "Go", exts: ["go"] },
  { id: "rust", label: "Rust", exts: ["rs"] },
  { id: "java", label: "Java", exts: ["java"] },
  { id: "csharp", label: "C#", exts: ["cs"] },
  { id: "php", label: "PHP", exts: ["php"] },
];

/** Every extension with a language, for the Open file dialog. */
export const CODE_EXTS: string[] = [...new Set(LANGS.flatMap((l) => l.exts))];

export function langLabel(id: string): string {
  return LANGS.find((l) => l.id === id)?.label ?? "Plain text";
}

function byExtension(name: string): string | null {
  const dot = name.lastIndexOf(".");
  if (dot < 0) return null;
  const ext = name.slice(dot + 1).toLowerCase();
  return LANGS.find((l) => l.exts.includes(ext))?.id ?? null;
}

// Content checks for the formats a file extension cannot tell apart
// (.conf and .txt backups are FortiOS, Cisco or INI).
function byContent(text: string): string | null {
  const head = text.slice(0, 20000);
  if (/^#config-version=/m.test(head) || (/^config \S/m.test(head) && /^\s+(?:edit|set) /m.test(head))) {
    return "fortios";
  }
  if (/^(?:interface \S|hostname \S|version \d+\.\d+)/m.test(head) && /^!\s*$/m.test(head)) return "cisco";
  if (/^\s*<(?:!doctype html|html|\?xml|svg)\b/i.test(head)) return "xml";
  if (/^\s*[{[]/.test(head)) {
    try {
      JSON.parse(text);
      return "json";
    } catch {
      // not JSON; fall through
    }
  }
  if (/^#!.*\b(?:python|python3)\b/.test(head) || /^(?:def \w+\(|from [\w.]+ import |import \w+)/m.test(head)) {
    return "python";
  }
  if (/^#!.*\b(?:ba|z|k)?sh\b/.test(head)) return "bash";
  return null;
}

/** Pick a language from the file names first, then from the content. */
export function detectLang(names: string[], texts: string[]): string {
  for (const n of names) {
    const byExt = n ? byExtension(n) : null;
    if (byExt) return byExt;
  }
  for (const t of texts) {
    const byText = t ? byContent(t) : null;
    if (byText) return byText;
  }
  return "plain";
}

export interface Token {
  text: string;
  /** Space-separated `hljs-*` classes, empty for plain text. */
  cls: string;
}

/** Larger inputs are shown without colors to keep the view responsive. */
export const MAX_HIGHLIGHT_CHARS = 2_000_000;

const ENTITIES: Record<string, string> = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&#x27;": "'",
  "&#39;": "'",
};

function unescape(s: string): string {
  return s.replace(/&(?:amp|lt|gt|quot|#x27|#39);/g, (m) => ENTITIES[m] ?? m);
}

/**
 * Highlight a whole document and return its tokens line by line, so strings
 * and comments that span lines keep their color. Returns null for plain text,
 * unknown languages or input over the size limit.
 */
export function highlightLines(text: string, lang: string): Token[][] | null {
  if (lang === "plain" || !hljs.getLanguage(lang) || text.length > MAX_HIGHLIGHT_CHARS) return null;
  const src = text.replace(/\r\n?/g, "\n");
  let html: string;
  try {
    html = hljs.highlight(src, { language: lang, ignoreIllegals: true }).value;
  } catch {
    return null;
  }
  // highlight.js output is only escaped text and <span class="..."> wrappers.
  const lines: Token[][] = [[]];
  const stack: string[] = [];
  const re = /<span class="([^"]*)">|<\/span>|[^<]+/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) {
    if (m[1] !== undefined) {
      stack.push(m[1]);
    } else if (m[0] === "</span>") {
      stack.pop();
    } else {
      const cls = stack.length ? stack[stack.length - 1] : "";
      const parts = unescape(m[0]).split("\n");
      parts.forEach((part, i) => {
        if (i > 0) lines.push([]);
        if (part) lines[lines.length - 1].push({ text: part, cls });
      });
    }
  }
  return lines;
}

export interface Piece {
  text: string;
  /** Inside a changed span (word-level change highlight). */
  hi: boolean;
  cls: string;
}

/**
 * Combine syntax tokens with the changed ranges of a line. Spans are code
 * point offsets. Without tokens the line is one plain token.
 */
export function mergePieces(
  text: string,
  spans: { start: number; end: number }[],
  tokens: Token[] | null,
): Piece[] {
  const toks = tokens ?? [{ text, cls: "" }];
  const out: Piece[] = [];
  let pos = 0; // code point offset of the current token
  let si = 0;
  for (const t of toks) {
    const cps = [...t.text];
    let i = 0;
    while (i < cps.length) {
      const abs = pos + i;
      while (si < spans.length && spans[si].end <= abs) si++;
      const span = spans[si];
      const inSpan = span !== undefined && span.start <= abs && abs < span.end;
      const limit = inSpan ? span.end : span !== undefined ? span.start : Infinity;
      const take = Math.max(1, Math.min(cps.length - i, limit - abs));
      const piece = cps.slice(i, i + take).join("");
      const last = out[out.length - 1];
      if (last && last.hi === inSpan && last.cls === t.cls) last.text += piece;
      else out.push({ text: piece, hi: inSpan, cls: t.cls });
      i += take;
    }
    pos += cps.length;
  }
  return out;
}

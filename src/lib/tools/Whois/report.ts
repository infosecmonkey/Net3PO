// Export report for a WHOIS / RDAP lookup.

import type { Block, KeyValue, Report, Section } from "$lib/report/types";
import { day, rpkiLabel, type LookupResult, type RdapContact } from "./types";

const kv = (key: string, value: string | undefined | null): KeyValue[] => (value ? [{ key, value }] : []);

function contactRows(list: RdapContact[]): string[][] {
  return list.map((c) => [c.roles.join(", "), c.name, c.emails.join(", "), c.phones.join(", "), c.handle]);
}

function contactsBlock(list: RdapContact[]): Block[] {
  return list.length ? [{ type: "table", headers: ["Role", "Name", "Email", "Phone", "Handle"], rows: contactRows(list) }] : [];
}

export function buildWhoisReport(r: LookupResult): Report {
  const sections: Section[] = [];
  const reg = r.registration;
  const net = r.network;

  if (reg) {
    sections.push({
      title: r.kind === "asn" ? "AS registration" : "Domain registration",
      blocks: [
        {
          type: "keyValues",
          items: [
            ...kv("Name", reg.name || reg.handle),
            ...kv("Range", reg.range),
            ...kv("Holder", reg.owner),
            ...kv("Country", reg.country),
            ...kv("Registrar", reg.registrar + (reg.registrarIanaId ? ` (IANA ID ${reg.registrarIanaId})` : "")),
            ...kv("Registered", day(reg.registered)),
            ...kv("Expires", day(reg.expires)),
            ...kv("Last changed", day(reg.lastChanged)),
            ...kv("Status", reg.status.join(", ")),
            ...kv("Name servers", reg.nameservers.join(", ")),
            ...kv("DNSSEC", reg.dnssec === null ? "" : reg.dnssec ? "signed delegation" : "not signed"),
          ],
        },
        ...(reg.remarks.length ? [{ type: "code" as const, text: reg.remarks.join("\n") }] : []),
      ],
    });
    if (reg.abuse.length || reg.contacts.length) {
      sections.push({ title: "Contacts", blocks: contactsBlock([...reg.abuse, ...reg.contacts]) });
    }
  }

  if (net) {
    sections.push({
      title: "Network registration",
      blocks: [
        {
          type: "keyValues",
          items: [
            ...kv("Name", net.name),
            ...kv("Handle", net.handle),
            ...kv("Range", net.range),
            ...kv("CIDR", net.cidrs.join(", ")),
            ...kv("Owner", net.owner),
            ...kv("Country", net.country),
            ...kv("Type", net.netType),
            ...kv("Registered", day(net.registered)),
            ...kv("Last changed", day(net.lastChanged)),
          ],
        },
        ...contactsBlock(net.abuse),
      ],
    });
  }

  if (r.whois) {
    sections.push({ title: `WHOIS (${r.whoisServer})`, blocks: [{ type: "code", text: r.whois }] });
  }

  const rt = r.routing;
  if (rt) {
    const blocks: Block[] = [
      {
        type: "keyValues",
        items: [
          ...kv("Announced prefix", rt.prefix),
          ...kv("Origin AS", rt.origins.map((a) => `AS${a}`).join(", ")),
          ...kv("AS name", rt.asName),
          ...kv("Announced", rt.announced === null ? "" : rt.announced ? "yes" : "no"),
          ...(rt.visibility
            ? kv("Seen by RIS peers", `${rt.visibility.peersSeeing} of ${rt.visibility.totalPeers}`)
            : []),
          ...kv("First seen", rt.visibility ? `${day(rt.visibility.firstSeen)}${rt.visibility.firstOrigin ? ` (AS${rt.visibility.firstOrigin})` : ""}` : ""),
          ...(rt.neighbours
            ? kv("Neighbours", `${rt.neighbours.upstreamCount} upstream, ${rt.neighbours.downstreamCount} downstream`)
            : []),
        ],
      },
    ];
    if (rt.note) blocks.push({ type: "paragraph", text: rt.note });
    if (rt.rpki.length) {
      blocks.push({
        type: "findings",
        items: rt.rpki.map((p) => {
          const l = rpkiLabel(p.status);
          return {
            severity: l.tone === "ok" ? "pass" : l.tone === "bad" ? "fail" : "warn",
            category: "RPKI",
            title: `${p.prefix} from AS${p.origin}: ${l.text}`,
            detail: p.roas.map((x) => `ROA ${x.prefix} max /${x.maxLength ?? "?"} AS${x.origin}`).join("; "),
          };
        }),
      });
    }
    const ups = rt.bgp?.upstreams ?? rt.neighbours?.upstreams ?? [];
    if (ups.length) {
      blocks.push({
        type: "table",
        headers: [rt.bgp ? "Adjacent AS" : "Upstream AS", rt.bgp ? "Peers seeing it" : "Power"],
        rows: ups.map((u) => [`AS${u.asn}`, String(u.count)]),
      });
    }
    if (rt.bgp?.paths.length) blocks.push({ type: "code", text: rt.bgp.paths.join("\n") });
    if (rt.errors.length) blocks.push({ type: "paragraph", text: rt.errors.join("; ") });
    sections.push({ title: "Routing (RIPEstat)", blocks });
  }

  sections.push({
    title: "Sources",
    blocks: [
      { type: "keyValues", items: [...kv("Queried", r.sourceUrl), ...kv("Looked up", new Date(r.lookedUpMs).toISOString())] },
      { type: "paragraph", text: r.sources.join(", ") },
      ...(r.errors.length ? [{ type: "paragraph" as const, text: `Errors: ${r.errors.join("; ")}` }] : []),
    ],
  });

  return {
    title: `WHOIS / RDAP: ${r.query}`,
    subtitle: reg?.owner || net?.owner || rt?.asName || reg?.registrar || "",
    tool: "WHOIS / RDAP",
    sections,
  };
}

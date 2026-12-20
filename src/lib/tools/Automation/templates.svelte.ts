// Config Templates state and the saved template library. State lives in this
// module so work survives switching tools.

import { loadCollection, saveCollection } from "$lib/store";

export type RowsFormat = "csv" | "yaml" | "json";

export interface Problem { message: string; line: number | null }
export interface RowOut { index: number; fileName: string; output: string; error: Problem | null }
export interface RenderResult {
  templateError: Problem | null;
  rows: RowOut[];
  used: string[];
  commonKeys: string[];
  available: string[];
  missing: string[];
  unused: string[];
  oddNames: string[];
  notes: string[];
  failed: number;
}

/** A template saved in the app. */
export interface Saved {
  id: string;
  name: string;
  template: string;
  namePattern: string;
  updated: number;
}

export interface Example {
  name: string;
  template: string;
  rows: string;
  rowsFormat: RowsFormat;
  common: string;
  namePattern: string;
}

export const EXAMPLES: Example[] = [
  {
    name: "Cisco IOS access ports",
    rowsFormat: "csv",
    namePattern: "{{ hostname }}.txt",
    common: "ntp: 192.0.2.123\nsyslog: 192.0.2.50\n",
    rows: "hostname,ports,data_vlan,voice_vlan,mgmt_vlan,mgmt_ip\nsw-floor1,Gi1/0/1;Gi1/0/2;Gi1/0/3,10,20,99,192.0.2.11/24\nsw-floor2,Gi1/0/1;Gi1/0/2,10,20,99,192.0.2.12/24\n",
    template: `hostname {{ hostname }}
!
{% for p in ports | split(";") %}
interface {{ p }}
 description {{ description | default("user port") }}
 switchport mode access
 switchport access vlan {{ data_vlan }}
 switchport voice vlan {{ voice_vlan }}
 spanning-tree portfast
!
{% endfor %}
interface Vlan{{ mgmt_vlan }}
 ip address {{ mgmt_ip | address }} {{ mgmt_ip | netmask }}
!
ip default-gateway {{ mgmt_ip | nthhost(1) }}
ntp server {{ ntp }}
logging host {{ syslog }}
`,
  },
  {
    name: "Cisco ACL with wildcards",
    rowsFormat: "csv",
    namePattern: "{{ name }}.txt",
    common: "",
    rows: "name,permit\nMGMT-IN,192.0.2.0/24;198.51.100.0/25\n",
    template: `ip access-list extended {{ name }}
{% for n in permit | split(";") %}
 permit ip {{ n | network }} {{ n | wildcard }} any
{% endfor %}
 deny ip any any log
`,
  },
  {
    name: "FortiGate interfaces and address objects",
    rowsFormat: "yaml",
    namePattern: "{{ hostname }}.conf",
    common: "",
    rows: `- hostname: fgt-branch1
  interfaces:
    - {port: port2, alias: LAN, ip: 192.0.2.1/24}
    - {port: port3, alias: VOICE, ip: 198.51.100.1/25}
  networks:
    - {name: LAN-net, subnet: 192.0.2.0/24}
    - {name: VOICE-net, subnet: 198.51.100.0/25}
`,
    template: `config system interface
{% for i in interfaces %}
    edit "{{ i.port }}"
        set alias "{{ i.alias }}"
        set ip {{ i.ip | address }} {{ i.ip | netmask }}
        set allowaccess ping https ssh
    next
{% endfor %}
end
config firewall address
{% for n in networks %}
    edit "{{ n.name }}"
        set subnet {{ n.subnet | network }} {{ n.subnet | netmask }}
    next
{% endfor %}
end
`,
  },
];

class TemplateState {
  template = $state("");
  rows = $state("");
  rowsFormat = $state<RowsFormat>("csv");
  common = $state("");
  strict = $state(true);
  trimBlocks = $state(true);
  namePattern = $state("");
  separator = $state("");
  result = $state.raw<RenderResult | null>(null);
  error = $state("");
  selected = $state(1);
  /** Library entry the editor came from, if any. */
  savedId = $state<string | null>(null);
  library = $state<Saved[]>([]);
  libraryLoaded = false;

  request() {
    return {
      template: this.template,
      rows: this.rows,
      rowsFormat: this.rowsFormat,
      common: this.common,
      strict: this.strict,
      namePattern: this.namePattern,
      trimBlocks: this.trimBlocks,
      lstripBlocks: this.trimBlocks,
    };
  }

  async loadLibrary() {
    if (this.libraryLoaded) return;
    this.libraryLoaded = true;
    try {
      const l = await loadCollection<Saved>("config_templates");
      this.library = l.items.filter((s) => typeof s?.template === "string" && typeof s?.name === "string");
    } catch {
      this.library = [];
    }
  }

  async saveLibrary() {
    await saveCollection("config_templates", this.library);
  }

  clear() {
    this.template = "";
    this.rows = "";
    this.rowsFormat = "csv";
    this.common = "";
    this.namePattern = "";
    this.separator = "";
    this.result = null;
    this.error = "";
    this.selected = 1;
    this.savedId = null;
  }
}

export const tpl = new TemplateState();

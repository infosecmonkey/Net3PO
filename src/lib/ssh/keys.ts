// Private key discovery and generation (Rust: tools/ssh/keys.rs). The Rust
// side never returns key contents, only paths and metadata.
import { invoke } from "@tauri-apps/api/core";

export interface KeyInfo {
  path: string;
  name: string;
  /** "ED25519", "RSA 3072", "ECDSA P-256", ... */
  kind: string;
  /** "OpenSSH", "PEM", "PKCS#8" or "PuTTY". */
  format: string;
  comment: string | null;
  fingerprint: string | null;
  encrypted: boolean;
  supported: boolean;
  note: string | null;
}

export interface KeyList {
  /** Full path of the .ssh folder (may not exist yet). */
  dir: string;
  /** "macos", "windows", "linux", ... */
  os: string;
  /** Local user name, offered as the default comment. */
  user: string;
  keys: KeyInfo[];
}

export type KeyKind = "ed25519" | "rsa3072" | "rsa4096" | "ecdsaP256";

export interface GeneratedKey {
  path: string;
  publicPath: string;
  /** One authorized_keys line. */
  publicKey: string;
  fingerprint: string;
  kind: string;
  encrypted: boolean;
}

export function listKeys(): Promise<KeyList> {
  return invoke<KeyList>("ssh_keys_list");
}

export function generateKey(request: {
  kind: KeyKind;
  comment: string;
  passphrase: string;
  fileName: string;
}): Promise<GeneratedKey> {
  return invoke<GeneratedKey>("ssh_key_generate", { request });
}

/** Short label for a key in a list. */
export function keyLabel(k: KeyInfo): string {
  const bits = [k.kind];
  if (k.format !== "OpenSSH") bits.push(k.format);
  if (k.encrypted) bits.push("passphrase");
  if (!k.supported) bits.push("unsupported");
  return `${k.name} (${bits.join(", ")})`;
}

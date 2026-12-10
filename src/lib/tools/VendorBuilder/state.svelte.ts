// Vendor builder form state, kept outside the panels so input survives
// switching tools. One entry per vendor, created from the spec defaults.

import { defaults, type Values, type VendorSpec } from "./spec";

export interface VendorState {
  tab: string;
  platform: string;
  values: Record<string, Values>;
}

const all = $state<Record<string, VendorState>>({});

export function vendorState(spec: VendorSpec): VendorState {
  if (!all[spec.id]) {
    all[spec.id] = {
      tab: spec.areas[0].id,
      platform: spec.platform?.default ?? "",
      values: Object.fromEntries(spec.areas.map((a) => [a.id, defaults(a)])),
    };
  }
  return all[spec.id];
}

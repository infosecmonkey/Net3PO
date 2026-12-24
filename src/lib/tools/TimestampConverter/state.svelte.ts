// Tab state for the Timestamp Converter, kept at module level so inputs
// survive switching to another tool and back. Meeting grid zones and hours
// are remembered in localStorage.
import { localZone, zones } from "./zones";

export type Tab = "convert" | "between" | "duration" | "meeting";

export const ui = $state<{ tab: Tab }>({ tab: "convert" });

export const between = $state({ from: "", to: "", zone: localZone, business: true });

export const durations = $state({ input: "", sum: "" });

const MEETING_KEY = "net3po.timestamp.meeting";

interface MeetingSaved {
  zones: string[];
  start: number;
  end: number;
  weekdaysOnly: boolean;
}

function savedMeeting(): MeetingSaved {
  const fallback: MeetingSaved = {
    zones: localZone === "UTC" ? ["UTC"] : [localZone, "UTC"],
    start: 9,
    end: 17,
    weekdaysOnly: true,
  };
  try {
    const raw = localStorage.getItem(MEETING_KEY);
    if (!raw) return fallback;
    const v = JSON.parse(raw) as Partial<MeetingSaved>;
    const list = Array.isArray(v.zones) ? v.zones.filter((z) => typeof z === "string" && zones.includes(z)).slice(0, 12) : [];
    const hour = (n: unknown, d: number) => (typeof n === "number" && n >= 0 && n <= 24 ? Math.floor(n) : d);
    return {
      zones: list.length ? list : fallback.zones,
      start: hour(v.start, 9),
      end: hour(v.end, 17),
      weekdaysOnly: typeof v.weekdaysOnly === "boolean" ? v.weekdaysOnly : true,
    };
  } catch {
    return fallback;
  }
}

export const meeting = $state({ date: "", ...savedMeeting() });

export function saveMeeting() {
  try {
    const { zones: z, start, end, weekdaysOnly } = meeting;
    localStorage.setItem(MEETING_KEY, JSON.stringify({ zones: z, start, end, weekdaysOnly }));
  } catch {
    // Storage can be unavailable; the choice just is not remembered.
  }
}

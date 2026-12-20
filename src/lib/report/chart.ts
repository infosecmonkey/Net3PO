// Capture a graph from a tool panel for a report or a picture file. Panels
// style their SVG with CSS classes and theme variables, which a saved SVG
// cannot see, so the capture copies each element's computed paint and text
// styles inline and adds the panel background behind it.

import { invoke } from "@tauri-apps/api/core";
import { save } from "@tauri-apps/plugin-dialog";
import { safeName } from "./export";
import type { Block } from "./types";

export type ChartBlock = Extract<Block, { type: "chart" }>;

/** A graph a panel offers for export. */
export interface ChartSource {
  title: string;
  el: SVGSVGElement | HTMLCanvasElement | null | undefined;
}

/** Styles that change how an SVG element looks. */
const STYLE_PROPS = [
  "fill",
  "fill-opacity",
  "stroke",
  "stroke-width",
  "stroke-opacity",
  "stroke-dasharray",
  "stroke-linecap",
  "stroke-linejoin",
  "opacity",
  "font-family",
  "font-size",
  "font-weight",
  "font-style",
  "text-anchor",
  "dominant-baseline",
  "letter-spacing",
  "visibility",
  "vector-effect",
];

/** Device pixel scale for PNG copies, so text stays sharp in a PDF. */
const PNG_SCALE = 2;
/** Largest PNG side, in device pixels. */
const MAX_PNG_SIDE = 5000;

/** The first opaque background behind `el`, or white. */
function backgroundOf(el: Element): string {
  for (let n: Element | null = el; n; n = n.parentElement) {
    const bg = getComputedStyle(n).backgroundColor;
    if (bg && bg !== "transparent" && !/rgba\(.*,\s*0\)$/.test(bg)) return bg;
  }
  return "#ffffff";
}

/** A standalone SVG document for an on-screen SVG. */
export function svgDocument(svg: SVGSVGElement): { svg: string; width: number; height: number } {
  const rect = svg.getBoundingClientRect();
  const width = Math.max(1, Math.round(rect.width));
  const height = Math.max(1, Math.round(rect.height));
  const clone = svg.cloneNode(true) as SVGSVGElement;
  const src = [svg, ...svg.querySelectorAll("*")];
  const dst = [clone, ...clone.querySelectorAll("*")];
  src.forEach((s, i) => {
    const d = dst[i] as SVGElement;
    const cs = getComputedStyle(s);
    if (cs.display === "none") {
      d.remove();
      return;
    }
    const style = STYLE_PROPS.map((p) => `${p}:${cs.getPropertyValue(p)}`).join(";");
    d.setAttribute("style", style);
    d.removeAttribute("class");
  });
  clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  clone.setAttribute("width", String(width));
  clone.setAttribute("height", String(height));
  if (!clone.getAttribute("viewBox")) clone.setAttribute("viewBox", `0 0 ${width} ${height}`);
  const vb = clone.viewBox.baseVal;
  const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  bg.setAttribute("x", String(vb.x));
  bg.setAttribute("y", String(vb.y));
  bg.setAttribute("width", String(vb.width || width));
  bg.setAttribute("height", String(vb.height || height));
  bg.setAttribute("fill", backgroundOf(svg));
  clone.insertBefore(bg, clone.firstChild);
  return { svg: new XMLSerializer().serializeToString(clone), width, height };
}

function loadImage(src: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("could not draw the graph"));
    img.src = src;
  });
}

/** A base64 PNG (no data: prefix) of an SVG document drawn at `width` x `height`. */
async function svgToPng(svg: string, width: number, height: number): Promise<string> {
  const scale = Math.min(PNG_SCALE, MAX_PNG_SIDE / Math.max(width, height));
  const img = await loadImage(`data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`);
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(width * scale));
  canvas.height = Math.max(1, Math.round(height * scale));
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("could not draw the graph");
  ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
  return canvas.toDataURL("image/png").split(",")[1] ?? "";
}

/** Capture one graph as a report block. */
export async function captureChart(source: ChartSource): Promise<ChartBlock | null> {
  const el = source.el;
  if (!el || !el.isConnected) return null;
  if (el instanceof HTMLCanvasElement) {
    const rect = el.getBoundingClientRect();
    return {
      type: "chart",
      title: source.title,
      svg: "",
      png: el.toDataURL("image/png").split(",")[1] ?? "",
      width: Math.max(1, Math.round(rect.width || el.width)),
      height: Math.max(1, Math.round(rect.height || el.height)),
    };
  }
  const doc = svgDocument(el);
  return {
    type: "chart",
    title: source.title,
    svg: doc.svg,
    png: await svgToPng(doc.svg, doc.width, doc.height),
    width: doc.width,
    height: doc.height,
  };
}

/** Capture every graph that is on screen, skipping ones that are not. */
export async function captureCharts(sources: ChartSource[]): Promise<ChartBlock[]> {
  const out: ChartBlock[] = [];
  for (const s of sources) {
    const c = await captureChart(s);
    if (c) out.push(c);
  }
  return out;
}

/**
 * Save one graph as PNG or SVG through the save dialog. Canvas pictures
 * have no vector copy, so SVG wraps the PNG. Returns the path, or null when
 * cancelled.
 */
export async function saveChart(
  source: ChartSource,
  kind: "png" | "svg",
  baseName: string,
): Promise<string | null> {
  const c = await captureChart(source);
  if (!c) throw new Error("the graph is not on screen");
  const path = await save({
    defaultPath: `${safeName(baseName)}-${safeName(source.title)}.${kind}`,
    filters: [{ name: kind.toUpperCase(), extensions: [kind] }],
  });
  if (!path) return null;
  let data = c.png;
  if (kind === "svg") {
    data =
      c.svg ||
      `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="${c.width}" height="${c.height}"><image width="${c.width}" height="${c.height}" href="data:image/png;base64,${c.png}"/></svg>`;
  }
  await invoke<number>("report_save_image", { path, kind, data });
  return path;
}

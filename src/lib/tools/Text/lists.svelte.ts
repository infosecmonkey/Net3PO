// List Tools text, kept at module level so it survives switching panels.

export const lists = $state<{ mode: "process" | "compare"; input: string; a: string; b: string }>({
  mode: "process",
  input: "",
  a: "",
  b: "",
});

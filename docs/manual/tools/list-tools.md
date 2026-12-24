# List Tools

> Clean, sort, dedupe and count a pasted list, or compare two lists. Natural sorting puts port2 before port10, and IP sorting orders addresses and prefixes by value.

**Sidebar group:** Text · **Works offline:** yes · **Needs admin rights:** no

## When to use it

- Sort interface names, VLAN names or hostnames the way a person reads them (`Gi1/0/2` before `Gi1/0/10`).
- Sort a list of IP addresses or prefixes numerically instead of as text (`10.0.0.9` before `10.0.0.10`).
- Remove duplicates from an export, or count how often each value appears (source IPs in a log, usernames in failed logons).
- Turn a column of values into a comma list, a quoted list for a SQL `IN (...)`, or a FortiOS `set member "a" "b"` line.
- Compare two lists: hosts in the inventory but not seen on the network, firewall objects in one config but not the other.

## Quick start

1. Open **List Tools** from the Text group.
2. Paste a list into **Input**, one item per line. If the items are separated by something else, pick it in **Split on**.
3. Tick the clean-up steps you want and pick a **Sort**. The output updates as you type.
4. Click **Copy**, **Save as**, or **Use as input** to apply more steps to the result.
5. To turn a column into one line such as `a, b, c`, click **List to one line**. To turn `a, b, c` back into one item per line, click **One line to list**. Both only change **Split on** and **Join output with**, so you can still sort or dedupe on the way.
6. To compare, click **Compare two lists**, paste into **List A** and **List B**, and read **Only in A**, **Only in B** and **In both**.

## Inputs and options

| Field | What it means | Default / accepted values |
|---|---|---|
| List to one line / One line to list | Quick settings: split on new lines and join with a comma and a space, or split on commas and join with new lines. Trim and Remove blank lines are turned on. | |
| Split on | What separates the items. Comma, semicolon, tab, pipe and custom also split on line breaks, so several lines of comma lists work. **Spaces** splits on any run of spaces, tabs and line breaks. | New line. A custom delimiter can use `\t` for tab and `\n` for a line break. |
| Trim spaces | Removes spaces and tabs at both ends of each item. | On |
| Remove blank lines | Drops empty items (or items that are only spaces). | On |
| Remove duplicates | Keeps the first of each repeated item, in its first position. | Off |
| Count occurrences | Lists each distinct item with how many times it appears, most frequent first; ties keep first-seen order. Sort, prefix, suffix, quotes and join do not apply. | Off |
| Ignore case | Duplicates and counts treat `Web1` and `web1` as the same item. The first spelling is kept. | Off |
| Sort | **Keep order**; **A to Z** (case ignored first); **Natural** (numbers inside text in number order); **Numeric**; **Length**; **IP address / prefix**; **Reverse** (the input order backwards); **Shuffle** (**Shuffle again** for a new order). | Keep order |
| Descending | Reverses A to Z, Natural, Numeric, Length and IP sorts. | Off |
| Case | lower, UPPER or Title Case (first letter of each word). Applied before duplicates are removed. | Keep |
| Prefix, Suffix | Text added before and after each item, outside any quotes. | Empty |
| Quotes | Wraps each item in single or double quotes. Quotes already inside an item are not escaped. | None |
| Join output with | What goes between output items. | New line |

Numeric sort reads decimals, negatives, exponents (`1e5`), `0x` hex, and `_` or `,` digit grouping. IP sort reads IPv4 and IPv6 addresses with an optional `/prefix`: IPv4 comes before IPv6, then by address, then shorter prefixes first (`10.0.0.0/8`, `10.0.0.0/24`, `10.0.0.0`). Items that are not numbers or addresses are listed last in their input order, with a note saying how many.

Steps run in this order: split, trim, remove blanks, case, remove duplicates, count or sort, prefix, suffix and quotes, join.

### Compare two lists

Each list is split with the same **Split on** setting. Blank items are dropped and repeats inside a list are counted once. **Trim spaces** and **Ignore case** apply to both lists (both on by default). **In both** keeps the spelling and order from List A. Each result has **Copy** and **Save as**.

## Reading the results

Under the output: items in, items out, blanks and duplicates removed. In compare mode each box shows its count.

## Export and projects

**Copy** and **Save as** (plain text). No report export.

## Platform notes

Same on macOS, Windows and Linux. Input and settings stay while you switch tools; settings are remembered between sessions, the lists are not.

## Troubleshooting

**"The list is larger than 10 MB."** or **"more than 1,000,000 items".** Split the list into parts.

**"Enter a custom delimiter."** Custom was chosen for Split on or Join output with, but the box is empty.

**Natural sort puts `item02` after `item2`.** Equal numbers with more leading zeros sort after, so the order is stable.

## Related tools

- [Format Validator](format-validator.md)
- [Regex Builder](regex-builder.md)
- [IOC Extractor](ioc-extractor.md)
- [Config Diff](config-diff.md)

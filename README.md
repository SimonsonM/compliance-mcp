# compliance-mcp

An MCP server that gives Claude (or any MCP client) a working knowledge of three security frameworks: NIST CSF 2.0, CIS Controls v8.1, and the NIST SP 800-53 Rev. 5 control families. It searches them, crosswalks between them, and tells you which parts of CSF your current controls don't touch.

GRC work involves a lot of "which CSF category does this land in?" and "we have CIS 5 and 6, what does that cover in 800-53?" An LLM will answer those from memory, sometimes confidently wrong. This gives it a catalog to look things up in instead.

## Tools

| tool | what it does |
|---|---|
| `search_controls(query, framework?)` | keyword search across all three frameworks, with common synonyms ("MFA", "SIEM", "vendor", "pentest") |
| `get_control(id)` | full record for one control. Accepts `PR.AA`, `GV`, `CIS-6`, `6`, `AC`, `AC-2`, `IA-2(1)` |
| `crosswalk(id)` | related controls in the other two frameworks, routed through CSF categories |
| `coverage_gaps(implemented)` | given what you have (any mix of frameworks), which CSF categories have nothing mapped |

## Example

Asking Claude *"We've implemented CIS 1, 4, 5, 6, 7, 8 and 11. Where are our gaps against CSF 2.0?"* makes it call `coverage_gaps` and get:

```
csf_categories_covered: 7/22
GV  Govern    0/6   GV.OC GV.RM GV.RR GV.PO GV.OV GV.SC
ID  Identify  2/3   ID.IM
PR  Protect   3/5   PR.AT PR.IR
DE  Detect    1/2   DE.AE
RS  Respond   0/4   RS.MA RS.AN RS.CO RS.MI
RC  Recover   1/2   RC.CO
```

That's a pretty typical picture: solid technical controls, with nothing in Govern and no incident response. That's the point at which an auditor starts asking for policies and an IR plan.

`crosswalk("CIS-5")` (Account Management) goes to `PR.AA`, then back out to `AC`, `IA`, `PE`, `PS` and `CIS-6`.

## Setup

```bash
pip install git+https://github.com/SimonsonM/compliance-mcp
```

Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "compliance": { "command": "compliance-mcp" }
  }
}
```

Claude Code:

```bash
claude mcp add compliance -- compliance-mcp
```

It runs over stdio and works with both the 1.x and 2.x Python MCP SDKs.

## What's in the catalog

- **NIST CSF 2.0:** 6 functions, 22 categories
- **CIS Controls v8.1:** the 18 controls
- **NIST SP 800-53 Rev. 5:** the 20 control families (individual controls like `AC-2` resolve to their family)

IDs and titles match the published frameworks. The descriptions are short summaries I wrote in plain English so search works. They are not the official text.

## Be careful with the mappings

The crosswalk is my reading of where each CIS control and 800-53 family lands in CSF. It is **not** NIST's or CIS's official mapping. It's good for orienting yourself and for first-pass gap discussions. Before anything goes in an audit workpaper, check it against the official crosswalks. Every crosswalk and coverage result carries a note saying this, so the model tends to repeat it.

"Covered" also only means a control maps there, not that it works.

## Limitations

- Category level only. There are no CSF subcategories, CIS safeguards or individual 800-53 controls yet. That's the obvious next step, loaded from the official NIST OSCAL JSON rather than typed by hand.
- Keyword search, not semantic. The synonym list does most of the heavy lifting.
- No implementation groups (IG1–IG3) for CIS yet.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The tests cover ID parsing, search, crosswalks and coverage. They also check that every mapping points at a real CSF category, and that the server registers and answers all four tools.

MIT licensed.

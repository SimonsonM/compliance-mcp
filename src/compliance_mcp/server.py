# MCP server. Works with the Python MCP SDK 1.x (FastMCP) and 2.x (MCPServer);
# the decorator API is the same, only the import moved.
from __future__ import annotations

try:
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # mcp < 2
    from mcp.server.fastmcp import FastMCP as _Server

from . import catalog

app = _Server(
    "compliance-mcp",
    instructions=(
        "Lookup and crosswalk for NIST CSF 2.0, CIS Controls v8.1 and NIST SP 800-53 Rev. 5 control families. "
        "IDs look like PR.AA (CSF category), GV (CSF function), CIS-6 or 6 (CIS control), AC or AC-2 (800-53). "
        "Mappings are indicative; say so when you use them for anything audit-facing."
    ),
)


@app.tool()
def search_controls(query: str, framework: str | None = None, limit: int = 8) -> list[dict]:
    """Keyword search across controls. framework: 'csf', 'cis' or '800-53' to narrow it down.
    Example: search_controls("MFA for admins") or search_controls("backups", framework="cis")."""
    return catalog.search(query, framework, limit)


@app.tool()
def get_control(control_id: str) -> dict:
    """Full record for one control: 'PR.AA', 'GV', 'CIS-6', '6', 'AC', 'AC-2' all work
    (800-53 control IDs resolve to their family)."""
    return catalog.get(control_id) or {"error": f"unknown control id: {control_id}"}


@app.tool()
def crosswalk(control_id: str) -> dict:
    """Related controls in the other two frameworks, via the CSF categories this one maps to.
    Example: crosswalk("CIS-5") -> PR.AA -> AC, IA, PE, PS, CIS-6."""
    return catalog.crosswalk(control_id) or {"error": f"unknown control id: {control_id}"}


@app.tool()
def coverage_gaps(implemented: list[str]) -> dict:
    """Given the controls an organization says it has (any mix of frameworks), show which
    NIST CSF 2.0 categories have nothing mapped to them, grouped by function."""
    return catalog.coverage(implemented)


def main() -> None:
    app.run()  # stdio


if __name__ == "__main__":
    main()

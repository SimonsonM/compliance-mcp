import asyncio

from compliance_mcp import catalog
from compliance_mcp.data import CIS_CONTROLS, CSF_CATEGORIES, NIST_80053_FAMILIES


def test_catalog_sizes():
    assert len(CSF_CATEGORIES) == 22
    assert len(CIS_CONTROLS) == 18
    assert len(NIST_80053_FAMILIES) == 20


def test_every_mapping_points_at_a_real_csf_category():
    for _, _, targets in list(CIS_CONTROLS.values()) + list(NIST_80053_FAMILIES.values()):
        assert targets and all(t in CSF_CATEGORIES for t in targets)


def test_id_normalization():
    assert catalog.normalize_id("pr.aa") == "PR.AA"
    assert catalog.normalize_id("6") == "CIS-6"
    assert catalog.normalize_id("CIS 17") == "CIS-17"
    assert catalog.normalize_id("IA-2(1)") == "IA"
    assert catalog.normalize_id("nonsense") is None


def test_search_finds_mfa_via_synonyms():
    ids = [r["id"] for r in catalog.search("MFA for admins")]
    assert {"PR.AA", "CIS-6"} & set(ids)


def test_search_framework_filter():
    assert all(r["id"].startswith("CIS-") for r in catalog.search("backups", framework="cis"))
    assert catalog.search("backups", framework="cis")[0]["id"] == "CIS-11"


def test_function_lists_its_categories():
    rec = catalog.get("GV")
    assert [c["id"] for c in rec["categories"]] == ["GV.OC", "GV.RM", "GV.RR", "GV.PO", "GV.OV", "GV.SC"]


def test_crosswalk_cis5_reaches_access_controls():
    ids = {r["id"] for r in catalog.crosswalk("CIS-5")["related"]}
    assert {"AC", "IA", "CIS-6"} <= ids and "CIS-5" not in ids


def test_coverage_reports_gaps():
    out = catalog.coverage(["CIS-5", "CIS-6", "AU", "bogus"])
    assert out["unrecognized"] == ["bogus"]
    pr = out["by_function"]["PR"]
    assert pr["covered"] == 2 and {"id": "PR.AT", "title": "Awareness and Training"} in pr["gaps"]
    assert out["by_function"]["RC"]["covered"] == 0


def test_server_tools_are_registered_and_callable():
    from compliance_mcp.server import app

    async def go():
        tools = {t.name for t in await app.list_tools()}
        assert tools == {"search_controls", "get_control", "crosswalk", "coverage_gaps"}
        return await app.call_tool("get_control", {"control_id": "CIS-6"})

    result = asyncio.run(go())
    assert "Access Control Management" in str(result)

# SPDX-License-Identifier: EUPL-1.2
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "scripts"))
import vulnctx  # noqa: E402

VULNS = {
    "process_areas": [["media.", ["media", "image"]], ["system_server", ["framework"]]],
    "vulns": [
        {"cve": "CVE-A", "fixed": {"13": "2025-05-01", "14": "2025-05-01"}, "areas": ["image"]},
        {"cve": "CVE-K", "fixed": {"": "2025-04-05"}, "areas": ["kernel"]},
        {"cve": "CVE-P", "fixed": {"Pixel-family specific": "2026-09-05"}, "areas": []},
        {"cve": "CVE-Q", "fixed": {"": "2025-03-05"}, "areas": ["kernel"], "vendor": "qualcomm"},
    ],
}


def ev(patch, release="14", process="media.extractor"):
    return [{"tag": "DEVICE_POSTURE", "security_patch": patch, "android_release": release},
            {"tag": "SYSTEM_CRASH", "process_name": process}]


def test_old_patch_misses_fixes_and_crash_matches():
    e = ev("2025-04-01")
    vulnctx.enrich(e, VULNS)
    assert e[0]["exploited_fixes_missing_cves"] == ["CVE-A", "CVE-K"]
    assert e[1]["crash_missing_fix"] is True and e[1]["crash_missing_cves"] == ["CVE-A"]


def test_kernel_part_of_the_level():
    e = ev("2025-04-05")  # has the kernel fix of the -05 level, not the May one
    vulnctx.enrich(e, VULNS)
    assert e[0]["exploited_fixes_missing_cves"] == ["CVE-A"]


def test_other_release_and_vendor_bug_do_not_apply():
    e = ev("2025-01-01", release="16", process="system_server")
    vulnctx.enrich(e, VULNS)
    assert e[0]["exploited_fixes_missing_cves"] == ["CVE-K"]
    assert e[1]["crash_missing_fix"] is False


def test_up_to_date():
    e = ev("2026-12-01")
    vulnctx.enrich(e, VULNS)
    assert e[0]["exploited_fixes_missing"] is False


def test_vendor_bug_counts_only_with_that_vendor():
    e = ev("2025-01-01")
    vulnctx.enrich(e, VULNS)
    assert "CVE-Q" not in e[0]["exploited_fixes_missing_cves"]
    e = ev("2025-01-01")
    e[0]["soc_manufacturer"] = "QTI"
    vulnctx.enrich(e, VULNS)
    assert "CVE-Q" in e[0]["exploited_fixes_missing_cves"]

"""GET /api/v1/dashboard/insights without a database.

The card queries run against Postgres in test_dashboard_insights_sql.py. These
pin what Python owns: the card shapes and their deep links, the OS Currency
five-device rule, error isolation between cards, and the cache (fresh, stale
while refreshing, and one computation for any number of concurrent callers).
"""

import asyncio
import threading
import time

import pytest
from fastapi.testclient import TestClient

import dashboard_insights as di
from routers import insights as insights_router

AUTH = {"X-Client-Passphrase": "test-passphrase"}


# ── Links ───────────────────────────────────────────────────────


def test_link_params_are_strings_and_drop_none():
    assert di.link("/system", uptime="30d+", deferred=1, skip=None) == {
        "path": "/system",
        "params": {"uptime": "30d+", "deferred": "1"},
    }


def test_device_and_app_links_encode_the_path():
    assert di.device_link("SAMPLE 1/2")["path"] == "/device/SAMPLE%201%2F2"
    assert di.app_usage_link("Adobe Photoshop 2026") == {
        "path": "/applications/usage/Adobe%20Photoshop%202026",
        "params": {"days": "30"},
    }
    assert di.app_usage_link("SAMPLE", 7, ["Shared", "Lab"], ["Staff"], "macOS")["params"] == {
        "days": "7", "usages": "Shared,Lab", "catalogs": "Staff", "platform": "macOS",
    }


def test_platform_normalization():
    assert di.normalize_platform(None) == "all"
    assert di.normalize_platform("MACOS") == "macOS"
    assert di.normalize_platform("windows") == "Windows"
    assert di.normalize_platform("linux") is None


# ── Card shaping ────────────────────────────────────────────────


def test_reboot_debt_shape_and_links():
    card = di.shape_reboot_debt(
        {
            "devices": 9,
            "up_lt1d": 1,
            "up_1_3d": 2,
            "up_3_7d": 0,
            "up_1_2w": 1,
            "up_2_4w": 3,
            "up_30d": 2,
            "pending": 4,
            "deferred": 1,
        }
    )
    assert card["uptime30dPlus"] == {
        "count": 2,
        "link": {"path": "/system", "params": {"uptime": "30d+"}},
    }
    assert card["uptime2to4w"]["link"]["params"] == {"uptime": "2-4w"}
    assert "pendingUpdates" not in card and "deferredUpdates" not in card
    assert [b["key"] for b in card["uptimeBuckets"]] == [
        "lt1d",
        "1-3d",
        "3-7d",
        "1-2w",
        "2-4w",
        "30d+",
    ]


def test_protection_gaps_worst_first_and_ineligible_rows_dropped():
    card = di.shape_protection_gaps(
        {
            "devices": 10,
            "encryption_off": 1,
            "firewall_off": 4,
            "antivirus_total": 0,
            "antivirus_off": 0,
            "sip_total": 6,
            "sip_off": 4,
            "secure_boot_total": 4,
            "secure_boot_off": 2,
            "with_threats": 1,
            "critical_cves": 3,
        }
    )
    assert [g["key"] for g in card["gaps"]] == [
        "firewall",
        "sip",
        "secureBoot",
        "encryption",
    ]
    assert card["gaps"][0]["link"] == {
        "path": "/security",
        "params": {"firewall": "off"},
    }
    assert card["gaps"][2]["link"]["params"] == {"secureBoot": "off"}
    assert card["withThreats"]["link"]["params"] == {"threats": "1"}
    assert card["criticalCves"]["link"]["params"] == {"cve": "critical"}


def test_checkin_gaps_reasons_and_links():
    card = di.shape_checkin_gaps(
        (5, 2, 1),
        [
            {"reason": "invalid_passphrase", "count": 3, "devices": 2},
            {"reason": "malformed_json", "count": 4, "devices": 1},
        ],
        {"stale": 2, "missing": 7},
    )
    assert [r["reason"] for r in card["reasons"]] == [
        "malformed_json",
        "invalid_passphrase",
    ]
    assert card["reasons"][0]["link"] == {
        "path": "/events/failures",
        "params": {"hours": "24", "reason": "malformed_json"},
    }
    assert card["retried"]["link"]["params"] == {"hours": "24", "outcome": "retried"}
    assert card["stale"]["link"] == {"path": "/devices", "params": {"status": "stale"}}
    assert card["missing"]["link"] == {
        "path": "/devices",
        "params": {"status": "missing"},
    }


def test_certificates_soonest_link():
    card = di.shape_certificates(
        {
            "devices": 4,
            "expiring_certs": 3,
            "expiring_devices": 2,
            "expired_user_devices": 1,
        },
        [{"cn": "SAMPLE Wi-Fi", "days": 4.6, "devices": 2}],
    )
    assert card["soonest"][0]["daysUntilExpiry"] == 5
    assert card["soonest"][0]["link"]["params"] == {
        "certSearch": "SAMPLE Wi-Fi",
        "certStatus": "expiring",
    }
    assert card["expiring"]["link"]["params"] == {"certs": "expiring"}
    assert card["expiredUser"]["link"]["params"] == {"certs": "expired"}


def test_connectivity_links():
    card = di.shape_connectivity(
        {
            "devices": 5,
            "weak_signal": 2,
            "poor_quality": 1,
            "quality_measured": 3,
            "on_vpn": 1,
        }
    )
    assert card["weakSignal"]["link"] == {
        "path": "/network",
        "params": {"signal": "weak"},
    }
    assert card["poorQuality"]["measured"] == 3
    assert card["poorQuality"]["link"] == {
        "path": "/network",
        "params": {"quality": "poor"},
    }
    assert card["onVpn"]["link"] == {"path": "/network", "params": {"vpn": "1"}}


def test_install_health_splits_agents_and_links_carry_them():
    counts = {"munki_devices": 4, "cimian_devices": 3, "munki_with_errors": 2, "munki_with_warnings": 1,
              "cimian_with_errors": 1, "cimian_with_warnings": 0, "munki_error_items": 5,
              "munki_warning_items": 1, "cimian_error_items": 2, "cimian_warning_items": 0}
    card = di.shape_install_health(counts, [{"name": "SAMPLE App", "devices": 2}],
                                   {"munki": 1, "cimian": 2}, [{"agent": "cimian", "items": 4, "devices": 2}])
    assert (card["devices"], card["withErrors"]["count"], card["errorItems"]["count"]) == (7, 3, 7)
    assert (card["pending"]["items"], card["silentAgents"]["count"]) == (4, 3)
    assert card["withErrors"]["link"] == {"path": "/installs", "params": {"filter": "errors"}}
    assert card["silentAgents"]["link"]["params"] == {"stale": "1"}
    assert card["topFailing"][0]["link"]["params"] == {"item": "SAMPLE App", "filter": "errors"}
    cimian = card["byAgent"][1]
    assert (cimian["name"], cimian["platform"]) == ("Cimian", "Windows")
    assert cimian["silentAgents"]["link"]["params"] == {"stale": "1", "agent": "cimian"}
    assert cimian["warningItems"]["link"]["params"] == {"filter": "warnings", "agent": "cimian"}
    only_mac = di.shape_install_health(counts, [], {}, [], "macOS")
    assert [a["agent"] for a in only_mac["byAgent"]] == ["munki"]


def test_silent_agents_counted_per_agent():
    from datetime import datetime, timedelta, timezone

    seen = datetime(2026, 10, 22, 12, tzinfo=timezone.utc)
    rows = [
        {"has_cimian": True, "cimian_sessions": [{"end_time": (seen - timedelta(days=9)).isoformat()}],
         "cimian_run": {}, "last_seen": seen},
        {"has_munki": True, "munki_sessions": None,
         "munki_run": {"endTime": (seen - timedelta(days=2)).isoformat()}, "last_seen": seen},
        {"has_munki": True, "munki_sessions": [], "munki_run": {"startTime": None}, "last_seen": seen},
    ]
    assert di.silent_agent_counts(rows) == {"munki": 0, "cimian": 1}


def test_storage_buckets_and_links():
    rows = [{"platform": "macOS", "devices": 3, "free_lt5": 1, "free_5_10": 1, "free_10_20": 0, "free_20_plus": 1,
             "cap_le256": 1, "cap_512": 2, "cap_1t": 0, "cap_2t_plus": 0}]
    card = di.shape_storage(rows, [{"serial": "SAMPLE1", "name": None, "platform": "macOS",
                                    "total_bytes": 1000, "free_bytes": 20, "free_ratio": 0.02}])
    assert [b["link"]["params"]["storage"] for b in card["freeSpace"]] == ["lt5", "5-10", "10-20", "20+"]
    assert card["lowStorage"]["count"] == 2
    assert card["lowStorage"]["byPlatform"] == [{"platform": "macOS", "count": 2,
        "link": {"path": "/hardware", "params": {"storage": "low", "platform": "macOS"}}}]
    assert [c["link"]["params"]["capacity"] for c in card["capacity"]] == ["le256", "512", "1t", "2t+"]
    assert card["fullest"][0] == {"serialNumber": "SAMPLE1", "name": "SAMPLE1", "platform": "macOS", "freePct": 2.0,
                                  "freeBytes": 20, "totalBytes": 1000, "link": {"path": "/device/SAMPLE1", "params": {}}}


def test_directory_services_shape_and_links():
    row = {"devices": 9, "cloud_joined": 3, "domain_joined": 4, "trusted": 2, "unconfirmed": 1, "broken": 1,
           "standard": 1, "unjoined": 1, "extra_admins": 2, "shared": 1, "assigned": 5}
    card = di.shape_directory_services(row, "macOS")
    assert set(card) == {"total", "segments", "shared", "assigned"}
    assert card["total"] == 9
    assert [(s["key"], s["label"]) for s in card["segments"]] == [
        ("cloud", "Cloud Joined"), ("domain", "Domain Joined"), ("standard", "Standard"), ("unjoined", "Unjoined"),
    ]
    domain = card["segments"][1]
    assert [(c["key"], c["label"], c["count"]) for c in domain["children"]] == [
        ("trusted", "Trusted", 2), ("unconfirmed", "Unconfirmed", 1), ("broken", "Broken", 1),
    ]
    assert domain["link"] == {"path": "/identity", "params": {"directory": "domain", "platform": "macOS"}}
    assert domain["children"][0]["link"]["params"] == {"directory": "trusted", "platform": "macOS"}
    everywhere = di.shape_directory_services(row)
    assert everywhere["segments"][0]["link"]["params"] == {"directory": "cloud"}
    assert everywhere["assigned"] == {"count": 5, "link": {"path": "/identity", "params": {"usage": "assigned"}}}


def test_management_tools_products_merge_and_links():
    rows = [
        {"tool": "installs", "platform": "macOS", "mdm_name": None, "devices": 5, "devices_with_errors": 2,
         "devices_with_warnings": 1, "error_lines": 9, "warning_lines": 1},
        {"tool": "installs", "platform": "Windows", "mdm_name": None, "devices": 3, "devices_with_errors": 1,
         "devices_with_warnings": 0, "error_lines": 1, "warning_lines": 0},
        {"tool": "bootstrap", "platform": "macOS", "mdm_name": None, "devices": 5, "devices_with_errors": 1,
         "devices_with_warnings": 0, "error_lines": 2, "warning_lines": 0},
        {"tool": "bootstrap", "platform": "Windows", "mdm_name": None, "devices": 3, "devices_with_errors": 1,
         "devices_with_warnings": 0, "error_lines": 1, "warning_lines": 0},
    ]
    messages = [{"message": "Download of <n> failed", "tool": "installs", "platforms": ["macOS"],
                 "devices": 2, "lines": 4, "sample_serial": "SAMPLE1"}]
    card = di.shape_management_tools(rows, messages)
    names = [t["name"] for t in card["tools"]]
    assert names == ["Munki", "BootstrapMate", "Cimian"]
    boot = card["tools"][1]
    assert (boot["devices"], boot["devicesWithErrors"], boot["platform"]) == (8, 2, None)
    assert boot["link"] == {"path": "/management/logs", "params": {"tool": "bootstrap", "level": "error", "hours": "24"}}
    assert card["tools"][0]["link"]["params"] == {"tool": "installs", "level": "error", "hours": "24", "platform": "macOS"}
    assert card["tools"][0]["warningsLink"]["params"]["level"] == "warning"
    top = card["topErrors"][0]
    assert (top["name"], top["devices"]) == ("Munki", 2)
    assert top["sampleDevice"]["link"] == {"path": "/device/SAMPLE1",
                                           "params": {"tab": "management", "tool": "installs", "level": "error"}}


def test_top_messages_strip_old_prefixes_and_merge_duplicates():
    messages = [
        {"message": "<ts> -<n>:<n> [ERR] Device registration failed for <guid>", "tool": "reports",
         "platforms": ["Windows"], "devices": 3, "lines": 9, "sample_serial": "SAMPLE9"},
        {"message": "<ts> +<n>:<n> [ERR] Device registration failed for <guid>", "tool": "reports",
         "platforms": ["macOS"], "devices": 2, "lines": 2, "sample_serial": "SAMPLE2"},
        {"message": "Device registration failed for <guid>", "tool": "reports",
         "platforms": ["Windows"], "devices": 1, "lines": 1, "sample_serial": "SAMPLE5"},
        {"message": "Device registration failed for <guid>", "tool": "bootstrap",
         "platforms": ["Windows"], "devices": 1, "lines": 1, "sample_serial": "SAMPLE4"},
        {"message": "ERROR: Download of <n> failed", "tool": "installs",
         "platforms": ["macOS", "Windows"], "devices": 4, "lines": 4, "sample_serial": "SAMPLE1"},
    ]
    top = di.top_tool_messages(messages)
    assert [(m["tool"], m["message"], m["devices"], m["lines"]) for m in top] == [
        ("reports", "Device registration failed for <guid>", 6, 12),
        ("installs", "Download of <n> failed", 4, 4),
        ("bootstrap", "Device registration failed for <guid>", 1, 1),
    ]
    assert top[0]["sampleDevice"]["serialNumber"] == "SAMPLE2"
    assert top[0]["link"]["params"] == {"tool": "reports", "level": "error", "message": top[0]["id"], "hours": "24"}
    assert top[1]["name"] == "Cimian / Munki"
    assert top[1]["link"]["params"] == {"tool": "installs", "level": "error", "message": top[1]["id"], "hours": "24"}


def test_normalize_message_strips_stamp_offset_and_level():
    from log_tails import normalize_message

    line = "2026-10-22T13:44:00.123 -07:00 [ERR] Device registration failed for 3f2504e0-4f89-11d3-9a0c-0305e82c3301"
    assert normalize_message(line) == "Device registration failed for <guid>"
    assert normalize_message("[2026-10-22 13:44:00] ERROR  Download of SAMPLE failed: 404") == "Download of SAMPLE failed: <n>"
    assert normalize_message("Errors were found in 3 items") == "Errors were found in <n> items"


def test_tool_window_start_is_an_hour_key():
    from datetime import datetime, timezone

    assert di.window_start_hour(datetime(2026, 10, 22, 13, 44, tzinfo=timezone.utc)) == "2026-10-21T13"


def test_app_usage_top_ten_and_filter_links():
    usage = [{"app": f"SAMPLE {i}", "total_seconds": 3600 * i, "active_seconds": 0,
              "device_count": 1, "active_device_count": 1} for i in range(1, 13)]
    options = [{"kind": "usage", "value": "Shared", "devices": 3}, {"kind": "catalog", "value": "Lab", "devices": 2}]
    card = di.shape_app_usage(usage, options, platform="Windows", days=30, usages=["Shared"], catalogs=[])
    assert len(card["apps"]) == 10
    assert card["apps"][0]["name"] == "SAMPLE 12"
    assert card["apps"][0]["link"]["params"] == {"days": "30", "usages": "Shared", "platform": "Windows"}
    assert card["available"] == {"usages": [{"value": "Shared", "devices": 3}],
                                 "catalogs": [{"value": "Lab", "devices": 2}]}
    assert card["link"]["params"] == {"type": "usage", "period": "30", "usages": "Shared", "platform": "Windows"}


# ── OS Currency: the five-device rule ───────────────────────────


def mac(version, devices):
    return di.OSRow("macOS", "macOS", version, "", "", devices)


def win(name, build, ubr, devices):
    return di.OSRow("Windows", f"{name} Enterprise", "", build, ubr, devices)


def test_one_beta_mac_does_not_put_the_fleet_behind():
    card = di.os_currency([mac("26.3.1", 5), mac("26.4", 1)])
    assert card["rated"] == 6
    assert card["behind"]["count"] == 0
    assert card["pctOnLatest"] == 100


def test_without_five_devices_the_highest_version_seen_is_latest():
    card = di.os_currency([mac("26.3.1", 4), mac("26.4", 1)])
    assert card["behind"]["count"] == 4
    assert card["lagging"] == [
        {
            "version": "26.3.1",
            "label": "macOS 26.3.1",
            "devices": 4,
            "link": {"path": "/system", "params": {"osVersion": "26.3.1"}},
        }
    ]


def test_five_devices_on_a_newer_patch_set_the_bar():
    card = di.os_currency([mac("26.3.1", 7), mac("26.4", 5)])
    assert card["behind"]["count"] == 7
    assert card["behind"]["link"] == {"path": "/system", "params": {"patch": "behind"}}


def test_unsupported_counts_majors_in_release_order():
    rows = [mac("26.3", 5), mac("15.7", 1), mac("14.8", 1), mac("13.7", 1)]
    card = di.os_currency(rows)
    # 26 follows 15, so two majors behind 26 is 14: only 13 is unsupported.
    assert card["unsupportedMac"]["count"] == 1
    assert card["unsupportedMac"]["link"]["params"] == {"os": "unsupported"}


def test_unsupported_bar_ignores_a_major_below_five_devices():
    card = di.os_currency(
        [mac("27.0", 1), mac("26.3", 5), mac("15.7", 1), mac("14.8", 1)]
    )
    assert card["unsupportedMac"]["count"] == 0


def test_windows_trains_by_build_and_windows10():
    rows = [
        win("Windows 11", "26100", "4000", 5),
        win("Windows 11", "26100", "3000", 2),
        win("Windows 10", "19045", "5000", 1),
    ]
    card = di.os_currency(rows)
    assert card["behind"]["count"] == 2
    assert card["windows10"] == {
        "count": 1,
        "link": {"path": "/system", "params": {"os": "windows10"}},
    }
    assert card["lagging"][0]["version"] == "11.26100"
    assert card["lagging"][0]["label"] == "Windows 11 build 26100"


def test_platform_filter_counts_only_that_platform_but_rules_use_the_fleet():
    rows = [mac("26.3.1", 5), mac("26.2", 1), win("Windows 11", "26100", "4000", 3)]
    card = di.os_currency(rows, "macOS")
    assert (card["devices"], card["rated"], card["behind"]["count"]) == (6, 6, 1)


def test_version_parsing():
    assert di.version_parts("26.3.1 (a)") == [26, 3, 1]
    assert di.version_parts("") == []
    assert di.OSRow("macOS", "macOS", "26.3.1 (a)", "", "", 1).version_key() == "26.3.1"


# ── Error isolation ─────────────────────────────────────────────


class FakeCursor:
    description = [("x",)]

    def execute(self, *_a, **_k):
        pass

    def fetchall(self):
        return []


class FakeConnection:
    def cursor(self):
        return FakeCursor()

    def rollback(self):
        pass

    def close(self):
        pass


def test_a_failing_card_does_not_take_the_others_down(monkeypatch):
    monkeypatch.setattr(di, "get_db_connection", lambda: FakeConnection())
    monkeypatch.setattr(di, "_has_inventory_state_table", lambda: True)

    def ok(run, scope, **_):
        return {"devices": 1}

    def boom(run, scope, **_):
        raise RuntimeError('relation "security" does not exist SELECT secret FROM ...')

    def slow(run, scope, **_):
        raise RuntimeError(
            "ERROR: canceling statement due to statement timeout (57014)"
        )

    funcs = {key: ok for key in di.CARD_KEYS}
    funcs["protectionGaps"] = boom
    funcs["updateDebt"] = slow
    monkeypatch.setattr(di, "CARD_FUNCTIONS", funcs)

    result = di.compute_insights("all", False)
    assert all(c.pop("generatedAt") and "computeSeconds" in c for c in result["cards"].values())
    cards = {k: {f: v for f, v in c.items() if f != "computeSeconds"} for k, c in result["cards"].items()}
    assert list(cards) == list(di.CARD_KEYS)
    assert cards["protectionGaps"] == {"error": "Could not compute this card"}
    assert cards["updateDebt"]["error"].startswith("Timed out after")
    assert all(
        cards[k] == {"devices": 1}
        for k in di.CARD_KEYS
        if k not in ("protectionGaps", "updateDebt")
    )
    assert "secret" not in str(cards)


def test_no_database_fails_every_card_but_still_answers(monkeypatch):
    def down():
        raise RuntimeError("Database connection failed")

    monkeypatch.setattr(di, "get_db_connection", down)
    monkeypatch.setattr(di, "_inventory_state_checked", None)
    result = di.compute_insights("all", False)
    assert all(v["error"] == "Database unavailable" for v in result["cards"].values())


# ── Log level summaries (stamped at ingest) ─────────────────────


def test_parse_line_shapes():
    from log_tails import parse_line

    cases = {
        "[2026-10-22 13:44:00] ERROR  boom": ("2026-10-22T13", "error"),
        "[2026-10-22 13:44:00] INFO  mentions CRITICAL": ("2026-10-22T13", "info"),
        "Oct 22 2026 13:44:00 -0700 WARNING: slow": ("2026-10-22T20", "warning"),
        "2026-10-22 13:44:00:123 | IntuneMdmAgent | E | 7 | x | failed": ("2026-10-22T13", "error"),
        '<![LOG[step failed]LOG]!><time="13:44:00.000+000" date="10-22-2026" component="c" context="" type="3" thread="1" file="">':
            ("2026-10-22T13", "error"),
        "2026-10-22T13:44:00Z something WARN here": ("2026-10-22T13", "warning"),
        "no time but ERROR": (None, "error"),
    }
    for line, (hour, level) in cases.items():
        when, got = parse_line(line)
        assert (when.strftime("%Y-%m-%dT%H") if when else None, got) == (hour, level), line
    when, level = parse_line('{"timestamp": "2026-10-22T13:44:00Z", "level": "error", "message": "x"}', jsonl=True)
    assert (when.hour, level) == (13, "error")


def test_summarize_root_counts_hours_messages_and_is_deterministic():
    import copy

    from log_tails import stamp_log_summaries, summarize_root

    root = {"tool": "installs", "newestModified": "2026-10-22T15:00:00Z", "tails": [
        {"file": "run.log", "lines": [
            "[2026-10-22 13:01:00] ERROR  Download of SAMPLE failed: 404 at /Library/ManagedInstalls/x.pkg",
            "[2026-10-22 13:02:00] ERROR  Download of SAMPLE failed: 500 at /Library/ManagedInstalls/y.pkg",
            "[2026-10-22 14:00:00] WARN  slow",
            "plain undated ERROR line",
            "[2026-10-22 14:05:00] INFO  fine",
        ]},
        {"file": "state.json", "lines": ["{\"error\": \"ignored\"}"]},
    ]}
    summary = summarize_root(root)
    assert summary["hours"] == {"2026-10-22T13": [2, 0], "2026-10-22T14": [1, 1]}
    assert summary["undated"] == [0, 0]
    top = summary["errors"][0]
    assert top["n"] == 2 and top["last"] == "2026-10-22T13"
    assert "<path>" in top["m"] and "404" not in top["m"]

    module = {"logs": {"roots": [copy.deepcopy(root)]}}
    again = {"logs": {"roots": [copy.deepcopy(root)]}}
    assert stamp_log_summaries(module) == stamp_log_summaries(again)
    assert module["logs"]["roots"][0]["levelSummary"] == summary


def test_summarize_root_continuation_lines_take_their_record_level():
    from log_tails import summarize_root

    root = {"tool": "installs", "newestModified": "2026-10-22T15:00:00Z", "tails": [
        {"file": "install.log", "lines": [
            "[2026-10-22 13:01:00] DEBUG  Check script output stdout: line one",
            "No stale folders found. stderr:  error: <nil>",
            "[2026-10-22 13:02:00] INFO  App terminated: Microsoft Error Reporting",
            "  at frame error handler",
            "[2026-10-22 13:03:00] ERROR  install failed",
            "  detail: exit code 1",
            "[2026-10-22 13:04:00] INFO  next step",
            "continuation that says FATAL in capitals",
        ]},
        {"file": "plain.log", "lines": ["undated error: no record above it"]},
    ]}
    summary = summarize_root(root)
    assert summary["hours"]["2026-10-22T13"] == [3, 0]
    assert summary["hours"]["2026-10-22T15"] == [1, 0]
    messages = {e["m"] for e in summary["errors"]}
    assert not any("<nil>" in m or "Error Reporting" in m or "frame" in m for m in messages)


def test_continuation_lines_keep_their_record_time_not_the_file_time():
    from log_tails import summarize_root

    root = {"tool": "state", "newestModified": "2026-12-07T15:20:00Z", "tails": [
        {"file": "outset.log", "lines": [
            "[2026-09-03 12:41:45] ERROR security: SecKeychainSearchCopyNext: The specified item could not be found",
            "security: SecKeychainSearchCopyNext: The specified item could not be found",
            "",
            "[2026-12-07 15:20:13] INFO  Processing scheduled runs for login window",
        ]},
    ]}
    summary = summarize_root(root)
    assert summary["hours"] == {"2026-09-03T12": [2, 0]}
    assert all(e["last"] == "2026-09-03T12" for e in summary["errors"])
    assert all(e["m"] for e in summary["errors"])


def test_continuation_line_with_its_own_info_level_is_not_a_warning():
    from log_tails import summarize_root

    root = {"tool": "bootstrap", "newestModified": "2026-10-22T15:00:00Z", "tails": [
        {"file": "bootstrap.log", "lines": [
            "[2026-10-22 13:01:00] WARN  script output follows",
            "[OUTPUT] enroll.sh: 2026-10-22 13:01:01 - INFO - Starting enrollment",
            "  still part of the warning",
        ]},
    ]}
    summary = summarize_root(root)
    assert not any("Starting enrollment" in e["m"] for e in summary["warnings"])


def test_summarize_root_keeps_warning_messages():
    from log_tails import summarize_root

    root = {"tool": "state", "newestModified": "2026-10-22T15:00:00Z", "tails": [
        {"file": "outset.log", "lines": [
            "[2026-10-22 13:01:00] WARN  script skipped: not signed",
            "[2026-10-22 13:02:00] WARN  script skipped: not signed",
            "[2026-10-22 13:03:00] ERROR  script failed",
        ]},
    ]}
    summary = summarize_root(root)
    assert [e["m"] for e in summary["errors"]] == ["script failed"]
    assert summary["warnings"] == [{"m": "script skipped: not signed", "n": 2, "last": "2026-10-22T13"}]


def test_management_logs_reads_the_levels_message_list():
    import dashboard_insights as di

    calls = []

    def run(name, **params):
        calls.append((name, params))
        if name == "management_tool_messages":
            return [{"message": "script skipped", "tool": "state", "platforms": ["macOS"],
                     "devices": 3, "lines": 4, "sample_serial": "S1", "last_hour": "2026-10-22T13"}]
        return []

    report = di._management_logs(run, hours=24, platform="all", tool=None, level="warning", message=None)
    keys = {name: p.get("messages_key") for name, p in calls if "messages_key" in p}
    assert keys == {"management_tool_messages": "warnings", "management_logs_devices": "warnings"}
    msg = report["messages"][0]
    assert msg["level"] == "warning" and msg["link"]["params"]["level"] == "warning"

    calls.clear()
    report = di._management_logs(run, hours=24, platform="all", tool=None, level=None, message=None)
    assert dict((n, p.get("messages_key")) for n, p in calls if "messages_key" in p)["management_tool_messages"] == "errors"
    assert report["messages"][0]["level"] == "error"


# ── Endpoints and cache ─────────────────────────────────────────


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(insights_router, "BACKGROUND_REFRESH", False)
    insights_router.reset_cache()
    from main import app

    with TestClient(app) as c:
        yield c
    insights_router.reset_cache()


def fake_card(card, platform="all", include_archived=False, error=False):
    if error:
        return {"error": "Could not compute this card", "generatedAt": "2026-10-22T00:00:00+00:00"}
    return {"devices": 1, "card": card, "platform": platform, "generatedAt": "2026-10-22T00:00:00+00:00"}


@pytest.fixture
def calls(monkeypatch):
    seen = []

    def compute(card, platform, include_archived):
        seen.append((card, platform, include_archived))
        return fake_card(card, platform, include_archived)

    def app_usage(platform, usages, catalogs, days):
        seen.append(("appUsage", platform, usages, catalogs, days))
        return {"apps": [], "generatedAt": "2026-10-22T00:00:00+00:00"}

    monkeypatch.setattr(di, "compute_card", compute)
    monkeypatch.setattr(di, "compute_app_usage", app_usage)
    return seen


def test_endpoints_require_auth(client):
    assert client.get("/api/v1/dashboard/insights").status_code == 401
    assert client.get("/api/v1/dashboard/insights/storage").status_code == 401
    assert client.get("/api/v1/dashboard/insights/appUsage").status_code == 401


def test_unknown_platform_and_card(client, calls):
    assert client.get("/api/v1/dashboard/insights?platform=linux", headers=AUTH).status_code == 422
    assert client.get("/api/v1/dashboard/insights/storage?platform=linux", headers=AUTH).status_code == 422
    assert client.get("/api/v1/dashboard/insights/unmanagedDevices", headers=AUTH).status_code == 404


def test_per_card_endpoint_envelope_and_cache(client, calls):
    r = client.get("/api/v1/dashboard/insights/storage?platform=windows", headers=AUTH)
    assert r.status_code == 200
    assert r.headers["X-Insights-Cache"] == "miss"
    body = r.json()
    assert body == {"card": "storage", "platform": "Windows", "includeArchived": False,
                    "generatedAt": "2026-10-22T00:00:00+00:00", "data": fake_card("storage", "Windows")}
    r = client.get("/api/v1/dashboard/insights/storage?platform=Windows", headers=AUTH)
    assert r.headers["X-Insights-Cache"] == "fresh"
    assert calls == [("storage", "Windows", False)]


def test_per_card_etag_answers_304(client, calls):
    r = client.get("/api/v1/dashboard/insights/updateDebt", headers=AUTH)
    etag = r.headers["ETag"]
    r = client.get("/api/v1/dashboard/insights/updateDebt", headers={**AUTH, "If-None-Match": etag})
    assert r.status_code == 304
    assert r.content == b""


def test_combined_is_assembled_from_the_per_card_cache(client, calls):
    client.get("/api/v1/dashboard/insights/storage", headers=AUTH)
    r = client.get("/api/v1/dashboard/insights", headers=AUTH)
    body = r.json()
    assert list(body["cards"]) == list(di.CARD_KEYS) + list(di.CARD_ALIASES)
    assert body["cards"]["storage"]["generatedAt"]
    assert sorted(calls) == sorted((card, "all", False) for card in di.CARD_KEYS)
    r = client.get("/api/v1/dashboard/insights", headers=AUTH)
    assert r.headers["X-Insights-Cache"] == "fresh"
    assert len(calls) == len(di.CARD_KEYS)
    r = client.get("/api/v1/dashboard/insights/protectionGaps", headers=AUTH)
    assert r.headers["X-Insights-Cache"] == "fresh"


def test_app_usage_is_cached_per_filter_combination(client, calls):
    client.get("/api/v1/dashboard/insights/appUsage?usages=Shared,Lab", headers=AUTH)
    r = client.get("/api/v1/dashboard/insights/app-usage?usages=Lab,%20Shared", headers=AUTH)
    assert r.headers["X-Insights-Cache"] == "fresh"
    assert r.json()["card"] == "appUsage"
    client.get("/api/v1/dashboard/insights/appUsage?catalogs=Staff&days=7", headers=AUTH)
    assert calls == [("appUsage", "all", ("Lab", "Shared"), (), 30), ("appUsage", "all", (), ("Staff",), 7)]


def test_expired_card_is_served_while_one_refresh_runs(client, calls):
    client.get("/api/v1/dashboard/insights/storage", headers=AUTH)
    key = ("storage", "all", False)
    result, _stored = insights_router._entries[key]
    insights_router._entries[key] = (result, time.monotonic() - 10_000)

    r = client.get("/api/v1/dashboard/insights/storage", headers=AUTH)
    assert r.headers["X-Insights-Cache"] == "stale"
    assert int(r.headers["Age"]) >= 10_000
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        r = client.get("/api/v1/dashboard/insights/storage", headers=AUTH)
        if r.headers["X-Insights-Cache"] == "fresh":
            break
        time.sleep(0.01)
    assert r.headers["X-Insights-Cache"] == "fresh"
    assert calls.count(key) == 2


def test_a_failed_card_expires_sooner():
    assert insights_router._ttl_for(fake_card("x", error=True)) == insights_router.ERROR_TTL_SECONDS
    assert insights_router._ttl_for(fake_card("x")) == insights_router.CACHE_TTL_SECONDS


def test_concurrent_cold_requests_share_one_computation(monkeypatch):
    insights_router.reset_cache()
    seen = []
    release = threading.Event()

    def compute(card, platform, include_archived):
        seen.append(card)
        release.wait(5)
        return fake_card(card)

    monkeypatch.setattr(di, "compute_card", compute)

    async def scenario():
        waiters = [asyncio.create_task(insights_router.get_cached(("storage", "all", False))) for _ in range(8)]
        await asyncio.sleep(0.05)
        release.set()
        return await asyncio.gather(*waiters)

    results = asyncio.run(scenario())
    insights_router.reset_cache()
    assert seen == ["storage"]
    assert {state for _r, state, _age in results} == {"miss"}


def test_refresh_pass_fills_every_default_card_one_at_a_time(monkeypatch):
    insights_router.reset_cache()
    running, peak, seen = [0], [0], []

    def compute(card, platform, include_archived):
        running[0] += 1
        peak[0] = max(peak[0], running[0])
        seen.append((card, platform))
        running[0] -= 1
        return fake_card(card, platform)

    monkeypatch.setattr(di, "compute_card", compute)
    monkeypatch.setattr(di, "compute_app_usage", lambda *a: {"apps": [], "generatedAt": "x"})
    monkeypatch.setattr(di, "compute_management_logs", lambda *a: {"tools": [], "generatedAt": "x"})
    monkeypatch.setattr(insights_router, "REFRESH_STAGGER_SECONDS", 0)
    asyncio.run(insights_router.refresh_pass())
    assert peak[0] == 1
    assert len(seen) == 3 * len(di.CARD_KEYS)
    for platform in ("all", "macOS", "Windows"):
        assert ("appUsage", platform, (), (), 30) in insights_router._entries
        assert ("management/logs/fleet", 24, None, None, None, platform) in insights_router._entries
        for card in di.CARD_KEYS:
            assert (card, platform, False) in insights_router._entries
    insights_router.reset_cache()


def test_tool_devices_shape():
    rows = [{"serial": "SAMPLE1", "name": None, "platform": "macOS", "lines": 4, "last_hour": "2026-10-22T13"}]
    out = di.shape_tool_devices(rows, tool="installs", level="warning", hours=24, platform="all")
    assert out == {"tool": "installs", "level": "warning", "hours": 24, "platform": "all", "devices": [{
        "serialNumber": "SAMPLE1", "deviceName": "SAMPLE1", "platform": "macOS", "count": 4,
        "lastAt": "2026-10-22T13:00:00Z",
        "link": {"path": "/device/SAMPLE1", "params": {"tab": "management", "tool": "installs", "level": "warning"}},
    }]}


def test_tool_devices_endpoint_validates_and_caches(client, monkeypatch):
    seen = []

    def compute(tool, level, hours, platform):
        seen.append((tool, level, hours, platform))
        return {"tool": tool, "level": level, "hours": hours, "platform": platform,
                "devices": [], "generatedAt": "2026-10-22T00:00:00+00:00"}

    monkeypatch.setattr(di, "compute_tool_devices", compute)
    url = "/api/v1/dashboard/insights/managementToolLogs/devices"
    assert client.get(f"{url}?tool=installs").status_code == 401
    assert client.get(url, headers=AUTH).status_code == 422
    assert client.get(f"{url}?tool=installs&level=info", headers=AUTH).status_code == 422
    assert client.get(f"{url}?tool=installs&hours=500", headers=AUTH).status_code == 422
    assert client.get(f"{url}?tool=x%20y", headers=AUTH).status_code == 422

    r = client.get(f"{url}?tool=Installs&level=warning&platform=macos", headers=AUTH)
    assert r.status_code == 200 and r.headers["X-Insights-Cache"] == "miss"
    assert r.json()["devices"] == []
    r = client.get(f"{url}?tool=installs&level=warning&platform=macOS", headers=AUTH)
    assert r.headers["X-Insights-Cache"] == "fresh"
    r2 = client.get(f"{url}?tool=installs&level=warning&platform=macOS",
                    headers={**AUTH, "If-None-Match": r.headers["ETag"]})
    assert r2.status_code == 304
    assert seen == [("installs", "warning", 24, "macOS")]


def test_old_card_key_and_devices_path_still_answer(client, calls, monkeypatch):
    r = client.get("/api/v1/dashboard/insights/managementToolErrors", headers=AUTH)
    assert r.status_code == 200
    assert r.json()["card"] == "managementToolErrors"
    assert r.json()["data"]["card"] == "managementToolLogs"
    combined = client.get("/api/v1/dashboard/insights", headers=AUTH).json()["cards"]
    assert combined["managementToolErrors"] == combined["managementToolLogs"]
    assert "directoryServices" in combined and "directoryJoin" not in combined
    assert calls.count(("managementToolLogs", "all", False)) == 1

    monkeypatch.setattr(di, "compute_tool_devices", lambda tool, level, hours, platform: {
        "tool": tool, "level": level, "hours": hours, "platform": platform, "devices": [], "generatedAt": "x"})
    old = client.get("/api/v1/dashboard/insights/managementToolErrors/devices?tool=installs", headers=AUTH)
    assert old.status_code == 200 and old.json()["tool"] == "installs"


# ── The all scope: per-platform parts and their merge ───────────


def test_merge_sum_and_group_and_concat():
    from decimal import Decimal

    assert di.merge_rows([[{"devices": 2, "x": Decimal("1.5")}], [{"devices": 3, "x": Decimal("1")}], []],
                         {"kind": "sum"}) == [{"devices": 5, "x": Decimal("2.5")}]
    assert di.merge_rows([[], [], []], {"kind": "sum"}) == []
    spec = di.QUERY_MERGE["management_tool_messages"]
    parts = [
        [{"message": "m", "tool": "t", "devices": 2, "lines": 5, "platforms": ["macOS"], "sample_serial": "SAMPLE9"}],
        [{"message": "m", "tool": "t", "devices": 1, "lines": 1, "platforms": ["Windows"], "sample_serial": "SAMPLE3"},
         {"message": "n", "tool": "t", "devices": 9, "lines": 1, "platforms": ["Windows"], "sample_serial": "SAMPLE4"}],
    ]
    assert di.merge_rows(parts, spec, limit=1) == [
        {"message": "n", "tool": "t", "devices": 9, "lines": 1, "platforms": ["Windows"], "sample_serial": "SAMPLE4"}]
    merged = di.merge_rows(parts, spec)
    assert merged[1] == {"message": "m", "tool": "t", "devices": 3, "lines": 6,
                         "platforms": ["Windows", "macOS"], "sample_serial": "SAMPLE3"}
    soonest = di.merge_rows([[{"cn": "c", "days": 9, "devices": 1}], [{"cn": "c", "days": 4, "devices": 2}]],
                            di.QUERY_MERGE["certificates_soonest"])
    assert soonest == [{"cn": "c", "days": 4, "devices": 3}]
    assert di.merge_rows([[{"a": 1}], [{"a": 2}]], {"kind": "concat"}) == [{"a": 1}, {"a": 2}]


def test_every_split_query_filters_by_platform():
    """A query merged from platform parts must honour the platform parameter,
    or each part would count the whole fleet."""
    from dependencies import load_sql

    roots = load_sql("insights/management_roots")
    for name in di.QUERY_MERGE:
        text = load_sql(f"insights/{name}")
        if name in ("storage", "storage_fullest"):
            text = load_sql("insights/storage_devices")
        assert "%(platform)s" in text or ("MANAGEMENT_ROOTS" in text and "%(platform)s" in roots), name


def test_large_module_documents_are_read_once():
    """System and management documents run to megabytes, and every ->
    access on the column detoasts all of it again: rebootDebt and the tool
    logs card timed out on the fleet that way. Those queries read the column
    once through jsonb_to_record and work on the slim row."""
    import pathlib
    import re as _re

    folder = pathlib.Path(di.__file__).parent / "sql" / "insights"
    for path in folder.glob("*.sql"):
        code = "\n".join(line.split("--")[0] for line in path.read_text().splitlines())
        for table, column in (("system s", "s.data"), ("management m", "m.data")):
            if f"JOIN {table}" not in code:
                continue
            uses = len(_re.findall(_re.escape(column) + r"\b", code))
            assert "jsonb_to_record" in code, f"{path.name} reads {column} without jsonb_to_record"
            assert uses <= 5, f"{path.name} touches {column} {uses} times"


def test_update_debt_adds_pending_and_deferred_to_os_currency():
    currency = di.os_currency([di.OSRow("macOS", "macOS", "26.3.1", "", "", 5)])
    card = di.shape_update_debt(currency, {"pending": 4, "deferred": 2})
    assert card["behind"] == currency["behind"] and card["rated"] == 5
    assert card["pendingUpdates"] == {"count": 4, "link": {"path": "/system", "params": {"pending": "1-5,6-10,10+"}}}
    assert card["deferredUpdates"] == {"count": 2, "link": {"path": "/system", "params": {"deferred": "1"}}}


def test_os_currency_still_answers_as_an_alias(client, calls):
    r = client.get("/api/v1/dashboard/insights/osCurrency", headers=AUTH)
    assert r.status_code == 200 and r.json()["card"] == "osCurrency"
    assert r.json()["data"]["card"] == "updateDebt"
    combined = client.get("/api/v1/dashboard/insights", headers=AUTH).json()["cards"]
    assert combined["osCurrency"] == combined["updateDebt"]


def test_user_accounts_shape():
    card = di.shape_user_accounts({"devices": 5, "modern": 2, "legacy": 1, "standard": 2, "extra_admins": 3},
                                  [{"name": "admin", "devices": 4}], "macOS")
    assert [a["key"] for a in card["authentication"]] == ["modern", "legacy", "standard"]
    assert card["authentication"][2]["link"] == {"path": "/identity", "params": {"auth": "standard", "platform": "macOS"}}
    assert card["adminAccounts"] == [{"name": "admin", "devices": 4,
                                      "link": {"path": "/identity", "params": {"admin": "admin", "platform": "macOS"}}}]
    assert card["extraAdmins"]["count"] == 3


def test_tool_logs_card_links_open_the_fleet_report():
    card = di.shape_management_tools([], [{"message": "Boom <n>", "tool": "reports", "platforms": ["macOS"],
                                           "devices": 1, "lines": 1, "sample_serial": "SAMPLE1"}])
    assert card["link"] == {"path": "/management/logs", "params": {"hours": "24"}}
    top = card["topErrors"][0]
    assert top["id"] == di.message_id("reports", "Boom <n>") and len(top["id"]) == 12
    assert top["link"] == {"path": "/management/logs",
                           "params": {"tool": "reports", "level": "error", "message": top["id"], "hours": "24"}}


def test_management_logs_shape_fills_the_trend_window():
    from datetime import datetime, timezone

    now = datetime(2026, 10, 22, 13, 44, tzinfo=timezone.utc)
    report = di.shape_management_logs(
        [{"tool": "reports", "platform": "macOS", "devices": 3, "devices_with_errors": 1, "devices_with_warnings": 0,
          "error_lines": 2, "warning_lines": 0, "last_hour": "2026-10-22T12"}],
        [{"tool": "reports", "platform": "macOS", "hour": "2026-10-22T12", "errors": 2, "warnings": 0}],
        [], [], hours=24, platform="all", tool=None, level=None, message=None, now=now)
    trend = report["tools"][0]["trend"]
    assert len(trend) == 24 and trend[-1]["hour"] == "2026-10-22T13:00:00Z"
    assert trend[-2] == {"hour": "2026-10-22T12:00:00Z", "errors": 2, "warnings": 0}
    assert report["tools"][0]["lastAt"] == "2026-10-22T12:00:00Z"


def test_management_logs_fleet_route_wins_over_the_tool_route(client, monkeypatch):
    seen = []

    def compute(hours, tool, level, message, platform):
        seen.append((hours, tool, level, message, platform))
        return {"hours": hours, "tools": [], "messages": [], "devices": [], "generatedAt": "x"}

    monkeypatch.setattr(di, "compute_management_logs", compute)
    url = "/api/v1/management/logs/fleet"
    assert client.get(url).status_code == 401
    assert client.get(f"{url}?hours=48", headers=AUTH).status_code == 422
    assert client.get(f"{url}?message=nothex", headers=AUTH).status_code == 422
    r = client.get(f"{url}?hours=168&tool=Installs&level=error&message=0123456789ab&platform=macos", headers=AUTH)
    assert r.status_code == 200 and r.headers["X-Insights-Cache"] == "miss"
    assert client.get(f"{url}?hours=168&tool=installs&level=error&message=0123456789ab&platform=macOS",
                      headers=AUTH).headers["X-Insights-Cache"] == "fresh"
    assert seen == [(168, "installs", "error", "0123456789ab", "macOS")]
    # /management/logs/<tool> still reaches the raw-lines sweep, not this report.
    client.get("/api/v1/management/logs/installs", headers=AUTH)
    assert len(seen) == 1


# ── No zero rows in breakdowns ──────────────────────────────────


def test_zero_rows_are_left_out_of_breakdowns():
    accounts = di.shape_user_accounts({"devices": 5, "modern": 2, "legacy": 0, "standard": 3, "extra_admins": 0}, [])
    assert [a["key"] for a in accounts["authentication"]] == ["modern", "standard"]

    directory = di.shape_directory_services({"devices": 4, "cloud_joined": 0, "domain_joined": 3, "trusted": 3,
                                             "unconfirmed": 0, "broken": 0, "standard": 1, "unjoined": 0})
    assert [s["key"] for s in directory["segments"]] == ["domain", "standard"]
    assert [c["key"] for c in directory["segments"][0]["children"]] == ["trusted"]

    gaps = di.shape_protection_gaps({"devices": 4, "encryption_off": 0, "firewall_off": 1, "antivirus_total": 2,
                                     "antivirus_off": 0, "sip_total": 0, "sip_off": 0, "secure_boot_total": 2,
                                     "secure_boot_off": 0})
    assert [g["key"] for g in gaps["gaps"]] == ["firewall"]

    storage = di.shape_storage(
        [{"platform": "macOS", "devices": 2, "free_lt5": 0, "free_5_10": 0, "free_10_20": 0, "free_20_plus": 2},
         {"platform": "Windows", "devices": 1, "free_lt5": 1, "free_5_10": 0, "free_10_20": 0, "free_20_plus": 0}], [])
    assert [p["platform"] for p in storage["lowStorage"]["byPlatform"]] == ["Windows"]
    # Fixed buckets keep their zeros: an empty bucket says something.
    assert [b["count"] for b in storage["freeSpace"]] == [1, 0, 0, 2]

    health = di.shape_install_health({"munki_devices": 3, "cimian_devices": 0}, [], {}, [])
    assert [a["agent"] for a in health["byAgent"]] == ["munki"]


def test_normalize_message_drops_the_syslog_host():
    from log_tails import normalize_message

    a = normalize_message("2026-12-09 10:00:01-08 Library-07 softwareupdated[412]: Error scanning: no update")
    b = normalize_message("2026-12-09 11:30:44-08 ContStudies-Lab-03 softwareupdated[98]: Error scanning: no update")
    assert a == b
    assert "Library" not in a and a.startswith("softwareupdated")


def test_softwareupdate_lines_that_report_no_fault_are_info():
    from log_tails import parse_line

    quiet = [
        "2026-12-09 18:37:52-07 Lab-02 softwareupdated[391]: SUOSUServiceDaemon: Error scanning: Error Domain=SUMacControllerError Code=8 \"[SUMacControllerErrorScanNoUpdateFound=8] scan found nothing\"",
        "2026-12-09 18:37:52-07 Lab-02 softwareupdated[391]: majorError: Error Domain=SUMacControllerError Code=8 \"[SUMacControllerErrorScanNoUpdateFound=8] scan\"",
        "2026-12-09 18:37:52-07 Lab-02 softwareupdated[391]: Package Authoring: error running installation-check script: TypeError: null is not an object",
    ]
    for line in quiet:
        assert parse_line(line)[1] == "info"
    real = "2026-12-09 18:25:02-07 Lab-02 package_script_service[1207]: ./postinstall: Load failed: 5: Input/output error"
    assert parse_line(real)[1] == "error"


def test_error_in_a_name_or_empty_value_is_not_a_fault():
    from log_tails import classify_line

    assert classify_line('["event": launch, "app_dict": { "bundle_id" = "com.microsoft.errorreporting"; path = "/x/Microsoft Error Reporting.app" }]') == "info"
    assert classify_line("com.reportmate.appusage: [Watcher] App terminated: Microsoft Error Reporting (PID: 12)") == "info"
    assert classify_line("No stale staging folders found. stderr: error: <nil>") == "info"
    assert classify_line("Download error -1001: The request timed out.") == "error"


def test_softwareupdate_access_lost_is_info():
    from log_tails import classify_line

    line = ('2026-12-09 10:01:02-08 host softwareupdated[812]: majorError: Error Domain=SUMacControllerError '
            'Code=7 "[SUMacControllerErrorAccessLost=7] Access control was lost to another client"')
    assert classify_line(line) == "info"


def test_softwareupdate_access_request_denied_is_info():
    from log_tails import classify_line

    line = ('softwareupdated[812]: SUOSUServiceDaemon: Error scanning: Error Domain=SUMacControllerError '
            'Code=8 "[SUMacControllerErrorAccessRequestDenied=8] Access request was denied"')
    assert classify_line(line) == "info"

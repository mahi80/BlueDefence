"""Ransomware precursor detection in the EDR toolkit (T1486 / T1490 / T1485 / T1021.002 / T1070.001).

`ransomware_precursor` closes the endpoint gap the training corpus already describes
(`aegis/dataset/importers/endpoint.py::ransomware_rate`): a canary trip, deleted shadow copies, the rename-rate /
write-entropy bar, SMB spread, failing backups and an unsigned writer. These tests pin the same bars as that corpus,
the tripwire policy (a modified canary is confirmed on its own), the backup/archive explanations, and the invariant
that the tool only reports evidence — it never clears another scorer or acts on anything.
"""
from __future__ import annotations

import json

import pytest

from aegis.agents.edr import normalize, tools
from aegis.agents.edr.tools import ransomware_precursor as rp


# --------------------------------------------------------- recovery destruction (T1490)
@pytest.mark.parametrize("cmdline", [
    r"C:\Windows\System32\vssadmin.exe Delete Shadows /All /Quiet",
    "vssadmin delete shadows",
    "vssadmin.exe delete shadowstorage /for=c:",
    r"wmic.exe shadowcopy delete",
    r"wmic /namespace:\\root\cimv2 path Win32_ShadowCopy where 'Archived=FALSE' call Delete()",
    "powershell -c (Get-WmiObject Win32_ShadowCopy).Delete()",
    r"wbadmin delete systemstatebackup -keepVersions:0",
    "wbadmin delete catalog",
    r"bcdedit /set {default} recoveryenabled No",
    r"bcdedit /set {current} bootstatuspolicy IgnoreAllFailures",
    r"del /f /q \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\\*",
])
def test_shadow_copy_and_recovery_destruction_is_high(cmdline):
    r = rp({"cmdline": cmdline})
    assert r.weight == "high", cmdline
    assert r.data["confirmed_tripwire"] is True
    assert "T1490" in r.data["techniques"]
    assert r.data["categories"] == ["recovery"]


def test_shadow_copy_field_accepts_a_flag_or_a_count():
    assert rp({"shadow_copies_deleted": True}).weight == "high"
    assert rp({"shadow_copies_deleted": 3}).weight == "high"
    assert rp({"shadow_copies_deleted": "false"}).weight == "low"


def test_the_two_frozen_eval_cases_score_as_the_mapping_expects():
    """`aegis/eval/attack_mapping.json` freezes EPT-E03 ("mass encryption rate + canary + SMB spread") as malicious
    and EPT-E04 ("backup agent writing compressed archives to many shares inside its window") as benign."""
    ept_e03 = {"files_renamed_per_min": 3200, "avg_write_entropy": 7.95, "canary_file_modified": True,
               "smb_hosts_written_10m": 24}
    ept_e04 = {"files_renamed_per_min": 2600, "avg_write_entropy": 7.85, "smb_hosts_written_10m": 14,
               "context": {"scheduled_backup_job": {"agent": "Veeam", "window_active": True}}}
    assert rp(ept_e03).weight == "high"
    assert rp(ept_e04).weight == "low"


def test_the_lone_vssadmin_regex_row_still_scores_the_same_way():
    """The substring in `parent_process_tree` is not the only voice for this any more, and the two must agree."""
    cmd = "vssadmin delete shadows /all /quiet"
    assert tools.parent_process_tree("explorer.exe", "cmd.exe", cmd).weight == "high"
    assert rp({"cmdline": cmd}).weight == "high"


def test_unknown_process_names_do_not_invent_a_precursor():
    r = rp({"cmdline": "taskhostw.exe /shadowcopy /backup /recoveryenabled"})
    assert r.weight == "low" and r.data["n"] == 0


# ------------------------------------------------------ anti-forensics / destruction (T1485, T1070)
def test_single_log_clear_is_medium_an_admin_does_that():
    r = rp({"cmdline": r"wevtutil.exe cl Security"})
    assert r.weight == "medium"
    assert r.data["categories"] == ["anti_forensics"] and "T1070.001" in r.data["techniques"]


def test_log_querying_is_not_log_wiping():
    assert rp({"cmdline": "wevtutil qe Security /c:10 /rd:true"}).weight == "low"


@pytest.mark.parametrize("cmdline", [
    r"cipher.exe /w:C:\\",
    r"diskpart /s C:\temp\wipe.txt          # script body: select volume 3 / clean",
    "fsutil file setzero length=1048576 C:\\temp\\f",
    "sdelete -p 3 C:\\backups",
    "shred -u /var/backup/nightly.tar",
    "dd if=/dev/zero of=/dev/sda bs=1M count=10",
])
def test_free_space_and_media_wiping_is_medium(cmdline):
    r = rp({"cmdline": cmdline})
    assert r.weight == "medium", cmdline
    assert r.data["categories"] == ["destruction"] and "T1485" in r.data["techniques"]


def test_two_destruction_verbs_together_are_high():
    r = rp({"cmdline": "wevtutil cl Application & cipher /w:C: & sdelete -p 1 D:\\share"})
    assert r.weight == "high"
    assert {s["tier"] for s in r.data["signals"]} == {"moderate"} and r.data["n"] == 3


# ------------------------------------------------------------------------- the tripwire (T1486)
def test_canary_modified_is_confirmed_on_its_own():
    r = rp({"canary_file_modified": True})
    assert r.weight == "high" and r.data["confirmed_tripwire"] is True
    assert r.data["categories"] == ["canary"]


def test_canary_list_of_paths_also_counts():
    r = rp({"canary_files_touched": ["C:\\Users\\Public\\!aegis.canary.docx"]})
    assert r.weight == "high" and r.data["n"] == 1


def test_a_backup_job_never_explains_a_canary_trip():
    """Policy note in the roadmap: backup agents read canaries, nothing legitimate writes one — the scheduled job is
    what a tripwire is designed to catch in the act."""
    r = rp({"canary_file_modified": True, "context": {"scheduled_backup_job": {"agent": "Veeam", "window_active": True}}})
    assert r.weight == "high" and r.data["n_unexplained"] == 1


# ------------------------------------------------------------------ mass encryption rate (T1486)
def test_corpus_strong_rate_bar_is_high():
    assert rp({"files_renamed_per_min": 2400, "avg_write_entropy": 7.92}).weight == "high"


def test_below_the_rate_bar_is_recorded_but_not_escalated():
    r = rp({"files_renamed_per_min": 60, "avg_write_entropy": 6.9})
    assert r.weight == "low" and r.data["n"] == 1 and r.data["signals"][0]["tier"] == "weak"


def test_ordinary_volume_at_low_entropy_is_noise():
    assert rp({"files_renamed_per_min": 4000, "avg_write_entropy": 4.1}).weight == "low"


def test_extension_churn_instead_of_entropy_also_reads_as_a_precursor():
    r = rp({"files_renamed_per_min": 120, "avg_write_entropy": 3.0, "extension_changed_ratio": 0.9})
    assert r.data["n"] == 1 and r.data["signals"][0]["category"] == "rate"


def test_three_weak_signals_reach_medium():
    r = rp({"files_renamed_per_min": 80, "avg_write_entropy": 6.7, "process_signed": False,
            "backup_job_failures_1h": 2})
    assert r.weight == "medium"
    assert r.data["n_unexplained"] == 3 and "backup" in r.data["categories"]


# ------------------------------------------------------------------------ SMB spread (T1021.002)
def test_spread_alone_is_medium():
    r = rp({"smb_hosts_written_10m": 40})
    assert r.weight == "medium" and "T1021.002" in r.data["techniques"]


def test_spread_with_a_second_signal_is_high():
    r = rp({"smb_hosts_written_10m": 40, "files_renamed_per_min": 90, "extension_changed_ratio": 0.8})
    assert r.weight == "high"


def test_one_share_write_is_weak():
    assert rp({"smb_hosts_written_10m": 1}).weight == "low"


# -------------------------------------------------------------------------- explanations
def test_backup_window_explains_the_rate_and_the_spread():
    r = rp({"files_renamed_per_min": 5000, "avg_write_entropy": 7.9, "smb_hosts_written_10m": 12,
            "context": {"scheduled_backup_job": {"agent": "Commvault", "window_active": True}}})
    assert r.weight == "low"
    assert r.data["n"] == 2 and r.data["n_unexplained"] == 0
    assert r.data["explained_by"] == ["rate", "spread"]
    assert r.data["signals"], "the evidence stays with the result, only the escalation is dropped"


def test_a_backup_job_outside_its_window_explains_nothing():
    r = rp({"files_renamed_per_min": 5000, "avg_write_entropy": 7.9,
            "context": {"scheduled_backup_job": {"agent": "Veeam", "window_active": False}}})
    assert r.weight == "high" and r.data["explained_by"] == []


def test_approved_archive_job_explains_the_rate_but_not_the_spread():
    r = rp({"files_renamed_per_min": 1500, "avg_write_entropy": 7.7, "smb_hosts_written_10m": 30,
            "context": {"approved_archive_job": {"ticket": "CHG-424242"}}})
    assert r.weight == "medium" and r.data["explained_by"] == ["rate"]
    assert r.data["categories"] == ["spread"]


def test_recovery_verbs_are_never_explained_by_a_backup_job():
    r = rp({"cmdline": "wbadmin delete systemstatebackup -keepVersions:0",
            "context": {"scheduled_backup_job": {"agent": "Veeam", "window_active": True}}})
    assert r.weight == "high" and r.data["n_unexplained"] == 1


# ---------------------------------------------------------------------- robustness of inputs
def test_no_data_is_low():
    r = rp({})
    assert r.weight == "low" and r.data["verdict"] == "no_data"


def test_none_alert_is_low():
    assert rp(None).weight == "low"


def test_junk_telemetry_is_ignored_not_raised():
    r = rp({"files_renamed_per_min": "lots", "avg_write_entropy": None, "extension_changed_ratio": "high",
            "smb_hosts_written_10m": [7], "backup_job_failures_1h": {}, "canary_file_modified": "false",
            "process_signed": "false", "shadow_copies_deleted": "no"})
    assert r.weight == "low" and r.data["n"] == 0


def test_nan_entropy_does_not_read_as_encryption():
    r = rp({"files_renamed_per_min": float("nan"), "avg_write_entropy": float("inf")})
    assert r.weight == "low"


@pytest.mark.parametrize("raw", [True, "true", "TRUE", 1, "1", 3])
def test_string_flags_from_a_json_feed_are_read_as_flags(raw):
    assert rp({"canary_file_modified": raw}).weight == "high"


@pytest.mark.parametrize("raw", [False, "false", "False", "0", "", None, "null"])
def test_falsy_flags_do_not_trip_the_canary(raw):
    assert rp({"canary_file_modified": raw}).weight == "low"


def test_signed_flag_is_respected():
    base = {"files_renamed_per_min": 90, "avg_write_entropy": 6.7}
    assert rp({**base, "process_signed": True}).data["n"] == 1        # only the rename-rate signal
    assert rp({**base, "process_signed": False}).data["n"] == 2       # plus "writer process unsigned"


def test_command_line_is_scanned_only_to_the_shared_cap():
    """A 4 MB command line is a DoS attempt on the SOC, not a detection opportunity: the scan stops at the same
    `_CMD_CAP` every other command-line scorer uses, and a precursor past that point is simply not seen."""
    assert rp({"cmdline": "a" * tools._CMD_CAP + " vssadmin delete shadows /all /quiet"}).weight == "low"
    assert rp({"cmdline": "vssadmin delete shadows /all /quiet " + "a" * tools._CMD_CAP}).weight == "high"


def test_weights_are_always_one_of_the_three_vocabulary_words():
    for alert in ({}, {"cmdline": "cipher /w:C:"}, {"canary_file_modified": True},
                  {"files_renamed_per_min": 900, "avg_write_entropy": 7.9}):
        assert rp(alert).weight in ("low", "medium", "high")


# ------------------------------------------------------------------------- wiring and limits
def test_tool_is_wired_into_the_kit():
    names = {r.name for r in tools.run_all_tools({})}
    assert "ransomware_precursor" in names


def test_kit_still_all_low_on_an_empty_alert():
    """`normalize.to_alert` drops a row every scorer calls low (round 4 S4-8): a new tool must not start firing on
    telemetry that carries nothing, or the storm filter loses its meaning."""
    assert all(r.weight == "low" for r in tools.run_all_tools({}))


def test_a_precursor_row_survives_the_prefilter():
    """Before this detector a `wevtutil cl` row scored low everywhere and was dropped before the specialist saw it."""
    row = {"EventID": 1, "Computer": "dc-01", "ParentImage": r"C:\Windows\explorer.exe",
           "Image": r"C:\Windows\System32\wevtutil.exe", "CommandLine": "wevtutil cl Security"}
    assert tools.run_all_tools(normalize.from_sysmon(row)) and normalize.to_alert(row) is not None
    # and a plain process launch with no precursor field is still dropped
    quiet = {"EventID": 1, "Computer": "dc-01", "ParentImage": r"C:\Windows\explorer.exe",
             "Image": r"C:\Windows\System32\notepad.exe", "CommandLine": "notepad readme.txt"}
    assert normalize.to_alert(quiet) is None


def test_result_is_json_serialisable_for_the_evidence_chain():
    r = rp({"canary_file_modified": True, "files_renamed_per_min": 1500, "avg_write_entropy": 7.8,
            "smb_hosts_written_10m": 9, "cmdline": "vssadmin delete shadows /all /quiet"})
    assert r.weight == "high"
    assert json.loads(json.dumps(r.data))["n"] == 4


def test_it_reports_evidence_and_asks_for_nothing():
    """Evidence-only: no action, no target, no block/isolate/kill field, and no mutation of the IOC tables."""
    before = (dict(tools._IOC_HASHES), set(tools._IOC_DOMAINS), set(tools._IOC_IPS))
    r = rp({"canary_file_modified": True, "cmdline": "wbadmin delete catalog"})
    assert r.weight == "high"
    assert set(r.data) <= {"signals", "n", "n_unexplained", "categories", "explained_by", "techniques",
                           "confirmed_tripwire", "precursor", "verdict"}
    assert not {"action", "actions", "recommended_action", "block", "target"} & set(r.data)
    assert before == (dict(tools._IOC_HASHES), set(tools._IOC_DOMAINS), set(tools._IOC_IPS))


def test_it_never_demotes_another_scorer():
    """A precursor verdict is additive: the same row keeps whatever `parent_process_tree` already concluded."""
    alert = {"parent_process": "sqlservr.exe", "child_process": "cmd.exe", "cmdline": "cmd /c cipher /w:C:",
             "canary_file_modified": False}
    tree = tools.parent_process_tree(alert["parent_process"], alert["child_process"], alert["cmdline"])
    both = {r.name: r.weight for r in tools.run_all_tools(alert)}
    assert tree.weight == "high" == both["parent_process_tree"]
    assert both["ransomware_precursor"] == "medium"

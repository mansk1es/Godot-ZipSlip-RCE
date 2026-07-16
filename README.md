# Godot Engine — Zip-Slip Path Traversal in Archive Extraction

## Summary
Godot Engine's archive-extraction routines, used when importing a `.zip` project via the Project Manager and when installing an asset from the Asset Library or a local `.zip` file, join the raw ZIP entry name to the destination directory without validating it. A crafted entry name containing `../`, an absolute path, a drive letter, or a UNC prefix escapes the destination directory and writes attacker-controlled content anywhere the user can write.

On Windows, this allows reliable remote code execution by dropping a payload into an autorun location (e.g. the Startup folder), which executes on the victim's next login.

This is distinct from Godot's documented "opening a project runs code" caveat — no project is opened. The victim only imports/installs an archive, both of which are treated as safe actions.

## Details
- **Type:** Path Traversal / Zip-Slip (CWE-22, CWE-23)
- **Impact:** Arbitrary file write → Remote Code Execution (Windows)
- **Affected component:** Editor archive extraction (Project Manager import, Asset Library installer, local `.zip` install)
- **Verified against:** `main` branch, commit `3badc0e`
- **CVSS 4.0:** 8.4 (`AV:L/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`)

## Status
Reported privately to the Godot Security Team; coordinating on fix timeline and CVE assignment.

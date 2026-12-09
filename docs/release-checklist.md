# Release checklist — Prahari

Run top to bottom. If a step is skipped, say which one and why in the release notes.

## 1. Version

- [ ] Bump `netscan/__init__.py` (`__version__`). Nothing else hard-codes a version:
      the banner, the dashboard and `latest.json` all read from it.
- [ ] `grep -rn "1\.3[0-9]\.[0-9]" --include=*.py .` returns nothing unexpected.
- [ ] README title and the "What's new" section match the new version.

## 2. Tests

- [ ] `python -m unittest discover -s tests -t .` — all pass.
- [ ] `python -m compileall -q netscan` — clean, no `SyntaxWarning`.
- [ ] `python tools/apply_hooks.py --tree . --dry-run` — every anchor `ok`
      (proves the licence guards are still where they belong after edits).
- [ ] Licence smoke test on a clean profile: trial active → features on; expired
      trial → `start_scan()` returns False, uptime stays on.

## 3. Build

- [ ] Build the exe from your existing PyInstaller spec (do not hand-roll a new one;
      the shipped exe bundles cryptography, anthropic, psutil and setuptools).
- [ ] Start it on a clean Windows VM: first-run password printed, dashboard opens.
- [ ] `Prahari.exe --limits` prints LIMITS.md, `--licence` prints the licence state.

## 4. Sign

- [ ] `signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a Prahari.exe`
- [ ] `signtool verify /pa Prahari.exe`
- [ ] (When a code-signing certificate is in place) sign Prahari.exe before `tools/sign_release.py`.
- [ ] Install, upgrade over the previous version, uninstall. Data must survive all three.

## 5. Publish

- [ ] `latest.json` signed with the release key (Ed25519) — the updater refuses
      anything unsigned.
- [ ] SHA-256 of every asset in the manifest.
- [ ] Source archive and `Prahari-<version>-all-in-one.pyz` attached, as in 1.38.1.
- [ ] Release notes: what changed, what it costs in behaviour, what is still
      unproven on real hardware.

## 6. Tell people

- [ ] Licence holders: email with the one-line "what changed" and the upgrade path.
- [ ] Integrators: same, plus the price sheet if it moved.
- [ ] Update `LIMITS.md` first if the release closed or opened a limit — it is the
      document customers quote back at you.

## 7. After

- [ ] Watch the first three upgrades land. A bad self-update is the one failure
      that reaches every customer at once.
- [ ] Add a test for every defect fixed in this release.

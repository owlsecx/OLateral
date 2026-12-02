<h1 align="center">🦉 OLateral</h1>

<p align="center"><b>Lateral-Movement Mapper</b><br/>
SMB · WMI · WinRM · SSH · Pass-the-Hash · reachability · checklist</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OLateral/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Map lateral-movement paths only on networks and accounts you are authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OLateral is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

Lateral movement is a graph problem: who can reach what, over which protocol, with which credential. OLateral helps you see that graph. It scans logs and config for the markers of SMB, WMI, WinRM, SSH and Pass-the-Hash movement, turns them into graded findings mapped to MITRE ATT&CK (TA0008), and exports the reachability map as a Graphviz `.dot` you can actually look at. On the detection side it generates Sigma rules from its catalog, gates CI on a severity, and supports baselines and scan-to-scan diffs so only *new* exposure trips an alert.

---

## 💭 Why I built this

Lateral-movement checklists lived in notes and half-remembered runbooks. I wanted one offline mapper for SMB/WMI/WinRM/SSH/PtH reachability with ATT&CK tagging and a baseline so noise drops out. That is OLateral.

— Khaled.s.Haddad

---

## ✨ Features

- **SMB / WMI / WinRM / SSH / PtH** reachability mapping
- **ATT&CK TA0008** tagging and checklist export
- **Baseline** to drop known-good noise
- IOC hints and severity ranking
- txt / md / json / SARIF reports
- Interactive menu, demo and built-in self-test
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OLateral` from the
[v1.0 release](https://github.com/owlsecx/OLateral/releases/tag/v1.0):

```bash
chmod +x OLateral
./OLateral
```

**From source:**

```bash
git clone https://github.com/owlsecx/OLateral.git
cd OLateral
go build -o OLateral .
./OLateral
# or install it into your Go bin directory:
go install github.com/owlsecx/OLateral@latest
```

---

## 🚀 Usage

```bash
# scan a log for lateral-movement markers, SARIF out
OLateral --scan input.log --format sarif --output out.sarif

# draw the reachability map
OLateral --dot --output lateral.dot
# dot -Tpng lateral.dot -o lateral.png

# CI gate: fail the build on a high-severity finding
OLateral --scan input.log --fail-on high

# suppress known findings, or diff against the last scan
OLateral --scan input.log --baseline known.json
OLateral --scan input.log --diff last-scan.json
```

Run `OLateral` with no flags for the interactive menu. `--help` lists every flag.

---

## 🗂️ Project layout

```
main.go      flags, entry point and usage
ui.go        colours, banner, prompts and tables
report.go    finding model, grading, SARIF export and the .dot reachability map
catalog.go   the technique / binary catalog, queries and the demo map
scan.go      marker matching, entropy and decoders
ioc.go       IOC extraction, timelines, baselines and report diffing
config.go    config parsing and config-map auditing
mitre.go     ATT&CK coverage and Sigma rule generation
howto.go     how-to / legal sections
util.go      small string helpers
tui.go       interactive menu, planner and scan screens
selftest.go  built-in self-tests
```

---

## 🔍 Transparency

OLateral is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OLateral/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OLateral is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).

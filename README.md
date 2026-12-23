<p align="center">
  <a href="https://github.com/Gruver87">
    <img src="https://raw.githubusercontent.com/Gruver87/Gruver87/main/assets/card-dup-skill-security-scan.png" alt="dup-skill-security-scan — Optical Pre-Install Security Analyzer" width="880" />
  </a>
</p>

# DUP Skill Security Scan

**English** · [Русский](README.ru.md)

[![ci](https://github.com/Gruver87/dup-skill-security-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/Gruver87/dup-skill-security-scan/actions/workflows/ci.yml)

**Static check of Agent Skills packs (`SKILL.md`) against an allowlist and checksums before install into Cursor / `.agents`.**

## What it does

- Scans a pack with heuristics (suspicious patterns in skill files).
- Checks names/hashes against [`configs/allowlist.json`](configs/allowlist.json).
- `check-install`: exit `0` = ALLOW · `1` = REFUSE.

## Install

```bash
python -m pip install -e ".[dev]"
```

## Quick start

```bash
make demo
# scans tests/fixtures/good_pack with --skip-allowlist

python -m skill_security scan ../dup-agent-skills
python -m skill_security hashes ../dup-agent-skills
python -m skill_security check-install ../dup-agent-skills
```

## Allowlist

Edit [`configs/allowlist.json`](configs/allowlist.json). Optional `sha256` pins come from the `hashes` command. Unknown skills are refused.

Trusted pack: [`dup-agent-skills`](https://github.com/Gruver87/dup-agent-skills).

## License

MIT — [`LICENSE`](LICENSE).

Author: **Uladzimir Dabranski (D.U.P.)** · Org: **DUP Labs** · **v0.1.1**

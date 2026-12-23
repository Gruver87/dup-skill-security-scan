[English](README.md) · **Русский**

<p align="center">
  <a href="https://github.com/Gruver87">
    <img src="https://raw.githubusercontent.com/Gruver87/Gruver87/main/assets/card-dup-skill-security-scan.png" alt="dup-skill-security-scan — Optical Pre-Install Security Analyzer" width="880" />
  </a>
</p>

# DUP Skill Security Scan

[![ci](https://github.com/Gruver87/dup-skill-security-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/Gruver87/dup-skill-security-scan/actions/workflows/ci.yml)

**Статическая проверка пакетов Agent Skills (`SKILL.md`) по allowlist и контрольным суммам перед установкой в Cursor / `.agents`.**

## Что делает

- Сканирует pack эвристиками (подозрительные паттерны в skill-файлах).
- Сверяет имена/хэши с [`configs/allowlist.json`](configs/allowlist.json).
- `check-install`: exit `0` = ALLOW · `1` = REFUSE.

## Установка

```bash
python -m pip install -e ".[dev]"
```

## Быстрый старт

```bash
make demo
# scans tests/fixtures/good_pack with --skip-allowlist

python -m skill_security scan ../dup-agent-skills
python -m skill_security hashes ../dup-agent-skills
python -m skill_security check-install ../dup-agent-skills
```

## Allowlist

Правь [`configs/allowlist.json`](configs/allowlist.json). Опциональные `sha256` pins — из команды `hashes`. Неизвестные skills отклоняются.

Доверенный pack: [`dup-agent-skills`](https://github.com/Gruver87/dup-agent-skills).

## License

MIT — [`LICENSE`](LICENSE).

Author: **Uladzimir Dabranski (D.U.P.)** · Org: **DUP Labs** · **v0.1.1**

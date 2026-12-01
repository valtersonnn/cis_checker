#!/usr/bin/env python3
"""
fstec_score.py — расчёт уровня критичности уязвимостей по формуле из
"Методики оценки уровня критичности уязвимостей программных,
программно-аппаратных средств" (утв. ФСТЭК России 30.06.2025).

    V = Icvss x Iinfr x (Iat + Iimp)

ГИБРИДНАЯ МОДИФИКАЦИЯ (сознательное отступление от текста методики,
согласовано отдельно): показатель Iat = e x E, где E по методике — это
категориальная экспертная оценка ("эксплуатируется в реальных атаках" /
"есть эксплойт" / "нет данных"). В этом скрипте E заменён на реальный
непрерывный показатель EPSS (Exploit Prediction Scoring System, FIRST.org) —
вероятность эксплуатации CVE в течение 30 дней, посчитанную по реальной
телеметрии атак. Это убирает экспертное "гадание" там, где у нас нет
доступа к реальной threat-intel, не меняя остальную формулу.

Icvss считается НАСТОЯЩИМ образом из CVSS-вектора (а не берётся готовым
числом, которого в данных нет) — поддержаны CVSS v3.1 и v2 (в errata
встречаются оба формата в зависимости от возраста уязвимости).

Iinfr (K, L, P) — это параметры ИНФОРМАЦИОННОЙ СИСТЕМЫ, а не уязвимости,
поэтому по методике задаются один раз на весь стенд, не на каждую находку
отдельно (см. --k/--l/--p).

Iimp (H) — тип последствий эксплуатации; определяется эвристически по
ключевым словам в description/title. Это приближение, не экспертная
классификация; каждая запись в выводе содержит, по какому слову
классифицировано, для ручной проверки.

Использование:
    # 1. Скачать срез EPSS один раз (общий на все сценарии):
    wget https://epss.cyentia.com/epss_scores-current.csv.gz
    gunzip epss_scores-current.csv.gz

    # 2. Прогнать на каждом файле *_vulns.json (из bdu_match.py):
    python3 fstec_score.py --input s0_vulns.json --epss-csv epss_scores-current.csv --output s0_fstec.json
    python3 fstec_score.py --input s1_vulns.json --epss-csv epss_scores-current.csv --output s1_fstec.json
    ...

Параметры профиля стенда (меняйте под свою архитектуру ИС, см. --help):
    --k-value   тип компонента ИС (по умолчанию 0.7 — "сервер")
    --l-value   доля уязвимых компонентов (по умолчанию 1.0 — единственный сервер = 100% состава стенда)
    --p-value   доступность из интернета (по умолчанию 0.6 — host-only сеть, недоступна извне)
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys

# --------------------------------------------------------------------------
# CVSS: настоящий расчёт базовой оценки по вектору (v3.1 и v2)
# --------------------------------------------------------------------------

def _roundup(x: float) -> float:
    """Официальный алгоритм округления CVSS v3.1 (round up to nearest 0.1,
    без проблем с плавающей точкой)."""
    int_input = round(x * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (int_input // 10000 + 1) / 10.0


def cvss31_score(vector: str) -> float | None:
    m = dict(p.split(":") for p in vector.split("/") if ":" in p and len(p.split(":")) == 2)
    try:
        AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        AC = {"L": 0.77, "H": 0.44}[m["AC"]]
        S = m["S"]
        PR_TABLE = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
        PR = PR_TABLE[S][m["PR"]]
        UI = {"N": 0.85, "R": 0.62}[m["UI"]]
        CIA = {"N": 0.0, "L": 0.22, "H": 0.56}
        C, I, A = CIA[m["C"]], CIA[m["I"]], CIA[m["A"]]
    except KeyError:
        return None

    iss = 1 - (1 - C) * (1 - I) * (1 - A)
    if S == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = 8.22 * AV * AC * PR * UI

    if impact <= 0:
        return 0.0
    if S == "U":
        return _roundup(min(impact + exploitability, 10))
    return _roundup(min(1.08 * (impact + exploitability), 10))


def cvss2_score(vector: str) -> float | None:
    m = dict(p.split(":") for p in vector.split("/") if ":" in p and len(p.split(":")) == 2)
    try:
        AV = {"L": 0.395, "A": 0.646, "N": 1.0}[m["AV"]]
        AC = {"H": 0.35, "M": 0.61, "L": 0.71}[m["AC"]]
        Au = {"M": 0.45, "S": 0.56, "N": 0.704}[m["Au"]]
        CIA = {"N": 0.0, "P": 0.275, "C": 0.660}
        C, I, A = CIA[m["C"]], CIA[m["I"]], CIA[m["A"]]
    except KeyError:
        return None

    impact = 10.41 * (1 - (1 - C) * (1 - I) * (1 - A))
    exploitability = 20 * AV * AC * Au
    f_impact = 0.0 if impact == 0 else 1.176
    score = ((0.6 * impact) + (0.4 * exploitability) - 1.5) * f_impact
    return round(max(score, 0.0), 1)


def cvss_score(vector: str) -> tuple[float | None, str]:
    """Определяет версию по составу вектора и считает базовую оценку."""
    if "Au:" in vector:
        return cvss2_score(vector), "v2"
    if "PR:" in vector and "UI:" in vector and "S:" in vector:
        return cvss31_score(vector), "v3.1"
    return None, "unknown"


# --------------------------------------------------------------------------
# Iimp (H) — эвристика по ключевым словам
# --------------------------------------------------------------------------

H_KEYWORDS = [
    (0.5, "arbitrary_code_execution", ["arbitrary code", "remote code execution", "code execution", "execute arbitrary"]),
    (0.5, "privilege_escalation", ["privilege escalation", "escalate privilege", "gain privilege", "elevation of privilege"]),
    (0.4, "security_bypass", ["security bypass", "bypass authentication", "bypass restriction", "authentication bypass"]),
    (0.34, "code_injection", ["sql injection", "command injection", "code injection", "injection vulnerab"]),
    (0.3, "obtain_sensitive_information", ["sensitive information", "information disclosure", "disclose information", "obtain information"]),
    (0.3, "loss_of_integrity", ["integrity", "modify data", "tamper with data"]),
    (0.26, "dos", ["denial of service", " dos ", "memory consumption", "resource exhaustion", "crash the", "cause a crash"]),
    (0.22, "overwrite_arbitrary_files", ["overwrite arbitrary file", "overwrite file"]),
    (0.2, "write_local_files", ["write local file", "write arbitrary file", "write to file"]),
    (0.18, "read_local_files", ["read local file", "directory traversal", "path traversal", "read arbitrary file"]),
    (0.12, "spoof_user_interface", ["spoof", "ui redress", "clickjack"]),
    (0.1, "cross_site_scripting", ["cross-site scripting", "cross site scripting", "xss"]),
]

H_DEFAULT = 0.3  # нет совпадений по ключевым словам — консервативное среднее значение


def classify_h(text: str) -> tuple[float, str]:
    text_l = (" " + text.lower() + " ")
    matched = [(val, name) for val, name, kws in H_KEYWORDS if any(kw in text_l for kw in kws)]
    if not matched:
        return H_DEFAULT, "default_no_match"
    val, name = max(matched, key=lambda x: x[0])
    return val, f"keyword:{name}"


# --------------------------------------------------------------------------
# EPSS
# --------------------------------------------------------------------------

def load_epss_csv(path: str) -> dict[str, float]:
    result = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in f:
            if row.startswith("#") or row.lower().startswith("cve,"):
                continue
            parts = row.strip().split(",")
            if len(parts) >= 2:
                try:
                    result[parts[0]] = float(parts[1])
                except ValueError:
                    continue
    return result


# --------------------------------------------------------------------------
# Основной расчёт
# --------------------------------------------------------------------------

LEVELS = [(8.0, "Критический"), (5.0, "Высокий"), (2.0, "Средний"), (0.0, "Низкий")]


def level_for(v: float) -> str:
    for threshold, name in LEVELS:
        if v >= threshold if threshold != 8.0 else v > threshold:
            return name
    return "Низкий"


def score_one(vuln: dict, epss: dict[str, float], iinfr: float) -> dict:
    # Icvss: берём первый доступный вектор (приоритет BDU, затем CVE).
    # Если готового вектора нет, но источник (напр. redos_vuln_match.py) уже
    # дал готовое число cvss_score (из категории серьёзности) — используем его
    # напрямую, без попытки распарсить несуществующий вектор. Это другой,
    # явно более грубый источник Icvss, чем настоящий расчёт по вектору —
    # помечается cvss_ver="severity_midpoint" (не "v3.1"/"v2"), чтобы в выводе
    # было видно, что это не точный расчёт.
    vector, vec_source = None, None
    direct_score, direct_source = None, None
    for src_name, src_list in (("bdu", vuln.get("bdu", [])), ("cve", vuln.get("cve", []))):
        for entry in src_list:
            v = entry.get("cvss")
            if v:
                vector, vec_source = v, src_name
                break
            if direct_score is None and entry.get("cvss_score") is not None:
                direct_score, direct_source = entry.get("cvss_score"), src_name
        if vector:
            break

    icvss, cvss_ver = (None, "n/a")
    unscored_reason = None
    if vector:
        icvss, cvss_ver = cvss_score(vector)
        if icvss is None:
            unscored_reason = "unparseable_cvss_vector"  # вектор есть, формат не распознан (напр. CVSS v4)
    elif direct_score is not None:
        icvss, cvss_ver = float(direct_score), "severity_midpoint"
        vec_source = direct_source
    else:
        unscored_reason = "no_external_cve_bdu"  # у находки вообще нет BDU/CVE/категории серьёзности

    # Iat: EPSS по первому доступному CVE
    cve_id = next((c.get("id") for c in vuln.get("cve", []) if c.get("id")), None)
    epss_val, epss_source = None, "no_cve"
    if cve_id:
        if cve_id in epss:
            epss_val, epss_source = epss[cve_id], "epss"
        else:
            epss_source = "cve_not_in_epss"
    if epss_val is None:
        epss_val, epss_source = 0.1, epss_source + "_fallback_0.1"
    iat = 1.0 * epss_val

    # Iimp: эвристика H по description + title
    text = f"{vuln.get('title', '')} {vuln.get('description', '')}"
    h_val, h_source = classify_h(text)
    iimp = 1.0 * h_val

    if icvss is None:
        v_total = None
        level = ("не оценивается методикой: нет внешнего BDU/CVE (внутренний security-фикс вендора без идентификатора)"
                  if unscored_reason == "no_external_cve_bdu"
                  else "не рассчитано: формат CVSS-вектора не распознан (возможно CVSS v4.0)")
    else:
        v_total = icvss * iinfr * (iat + iimp)
        level = level_for(v_total)

    return {
        "def_id": vuln.get("def_id"),
        "title": vuln.get("title"),
        "cve": cve_id,
        "cvss_vector": vector,
        "cvss_vector_source": vec_source,
        "cvss_version_detected": cvss_ver,
        "unscored_reason": unscored_reason,
        "Icvss": icvss,
        "Iinfr": round(iinfr, 4),
        "epss": epss_val,
        "epss_source": epss_source,
        "Iat": round(iat, 4),
        "H_value": h_val,
        "H_source": h_source,
        "Iimp": round(iimp, 4),
        "V": round(v_total, 3) if v_total is not None else None,
        "level": level,
        "matched_packages": vuln.get("matched_packages", []),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Расчёт критичности уязвимостей по гибридной методике ФСТЭК (Iat = EPSS)")
    ap.add_argument("--input", required=True, help="файл *_vulns.json от bdu_match.py")
    ap.add_argument("--epss-csv", required=True, help="CSV со срезом EPSS (epss_scores-current.csv)")
    ap.add_argument("--output", required=True)
    ap.add_argument("--k-value", type=float, default=0.7, help="K: тип компонента ИС (0.7 = сервер)")
    ap.add_argument("--l-value", type=float, default=1.0, help="L: доля уязвимых компонентов (1.0 = единственный сервер)")
    ap.add_argument("--p-value", type=float, default=0.6, help="P: доступность из интернета (0.6 = недоступно, 1.1 = доступно)")
    args = ap.parse_args()

    k, l, p = 0.5, 0.2, 0.3  # весовые коэффициенты из таблицы 1 методики (фиксированы методикой)
    iinfr = k * args.k_value + l * args.l_value + p * args.p_value

    epss = load_epss_csv(args.epss_csv)
    print(f"Загружено EPSS-записей: {len(epss)}", file=sys.stderr)

    data = json.load(open(args.input, encoding="utf-8"))
    vulns = data.get("vulnerabilities", [])

    results = [score_one(v, epss, iinfr) for v in vulns]

    by_level = {}
    no_external_id, unparseable = 0, 0
    for r in results:
        if r["V"] is None:
            if r["unscored_reason"] == "no_external_cve_bdu":
                no_external_id += 1
            else:
                unparseable += 1
            continue
        by_level[r["level"]] = by_level.get(r["level"], 0) + 1

    scored_total = len(results) - no_external_id - unparseable
    report = {
        "input": args.input,
        "total_findings": len(results),
        "scored": scored_total,
        "unscored_no_external_id": no_external_id,
        "unscored_unparseable_vector": unparseable,
        "iinfr_params": {"K": args.k_value, "L": args.l_value, "P": args.p_value, "Iinfr": round(iinfr, 4)},
        "by_level": by_level,
        "results": sorted(results, key=lambda r: (r["V"] is None, -(r["V"] or 0))),
    }
    json.dump(report, open(args.output, "w", encoding="utf-8"), ensure_ascii=False, indent=2)

    print(f"\nГотово. Всего находок: {len(results)}")
    print(f"  оценено по формуле (есть BDU/CVE с CVSS): {scored_total}")
    print(f"  security-фиксы без внешнего ID (не оценивается методикой): {no_external_id}")
    print(f"  вектор есть, но формат не распознан: {unparseable}")
    print("Распределение по уровням критичности (среди оценённых):")
    for name in ("Критический", "Высокий", "Средний", "Низкий"):
        print(f"  {name}: {by_level.get(name, 0)}")
    print(f"Результат: {args.output}")


if __name__ == "__main__":
    main()

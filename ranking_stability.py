"""Reproduce the configuration ranking sensitivity analysis from matrix_32.csv."""

import argparse
import csv
from itertools import combinations
from pathlib import Path

import numpy as np


OPERATING_SYSTEMS = ("Alt_Server", "RED_OS", "Ubuntu_Server")
STATES = ("S0", "S1", "S2", "S3")
STATUS_COLUMNS = [f"{os}_{state}" for os in OPERATING_SYSTEMS for state in STATES]
STATUSES = ("PASS", "FAIL", "ERROR", "MANUAL")
STATUS_RULES = [
    ("ERROR=0; MANUAL=0", ()),
    ("Exclude ERROR; MANUAL=0", ("ERROR",)),
    ("ERROR=0; exclude MANUAL", ("MANUAL",)),
    ("Exclude ERROR and MANUAL", ("ERROR", "MANUAL")),
]
SEED = 10921
REPETITIONS = 100_000
TOLERANCE = 1e-12


def read_matrix(path):
    with path.open(encoding="utf-8-sig", newline="") as matrix_file:
        reader = csv.DictReader(matrix_file)
        required = {"check_id", "safeguard", "common_set", *STATUS_COLUMNS}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError(f"{path} does not contain all expected columns")
        rows = list(reader)
    ids = [row["check_id"] for row in rows]
    if len(ids) != 32 or len(set(ids)) != 32:
        raise ValueError("The study matrix must contain 32 unique checks")
    safeguards = np.array([row["safeguard"] for row in rows])
    if len(set(safeguards)) != 14:
        raise ValueError("The study matrix must contain 14 safeguards")
    statuses = np.array([[row[column] for column in STATUS_COLUMNS] for row in rows])
    statuses = statuses.reshape(len(rows), len(OPERATING_SYSTEMS), len(STATES))
    if not np.isin(statuses, STATUSES).all():
        raise ValueError("Unexpected status; the archived study has no N/A entries")
    common = np.isin(statuses, ("PASS", "FAIL")).all(axis=(1, 2))
    if common.sum() != 27 or list(common) != [row["common_set"] == "1" for row in rows]:
        raise ValueError("The 27-check flag disagrees with the observed statuses")
    return ids, safeguards, statuses, common


def classify(scores, baseline):
    """Report strict order, tie without inversion, and any pairwise inversion."""
    scores = np.atleast_2d(scores)
    higher, lower = np.array(list(combinations(baseline, 2))).T
    differences = scores[:, higher] - scores[:, lower]
    inversion = (differences < -TOLERANCE).any(axis=1)
    tie = ~inversion & (np.abs(differences) <= TOLERANCE).any(axis=1)
    strict = ~inversion & ~tie
    return tuple(int(np.count_nonzero(mask)) for mask in (strict, tie, inversion))


def equal_group_scores(matrix, labels):
    return np.array([matrix[labels == group].mean(axis=0) for group in dict.fromkeys(labels)])


def status_policies(statuses):
    """Return scores and sufficient statistics for each scenario and rule."""
    for state_index, state_name in enumerate(STATES):
        state_matrix = statuses[:, :, state_index]
        passed = (state_matrix == "PASS").sum(axis=0)
        for label, excluded in STATUS_RULES:
            counted = (~np.isin(state_matrix, excluded)).sum(axis=0)
            if np.any(counted == 0):
                raise ValueError(f"No comparable checks remain for {state_name}, {label}")
            yield state_name, label, passed, counted, passed / counted


def exclusions(matrix, removed_count):
    size = len(matrix)
    totals = matrix.sum(axis=0)
    return np.array([
        (totals - matrix[list(indexes)].sum(axis=0)) / (size - removed_count)
        for indexes in combinations(range(size), removed_count)
    ])


def stochastic_scores(matrix):
    size = len(matrix)
    bootstrap_rng = np.random.default_rng(SEED + size)
    multiplicities = bootstrap_rng.multinomial(
        size, np.full(size, 1 / size), size=REPETITIONS
    )
    weight_rng = np.random.default_rng(SEED + 100 + size)
    weights = weight_rng.exponential(size=(REPETITIONS, size))
    weights /= weights.sum(axis=1, keepdims=True)
    return multiplicities @ matrix / size, weights @ matrix


def stability_cases(ids, safeguards, statuses, common):
    passed = (statuses[:, :, STATES.index("S3")] == "PASS").astype(int)
    shared = passed[common]
    main_scores = shared.mean(axis=0)
    baseline = np.argsort(-main_scores)
    if np.any(np.abs(np.diff(main_scores[baseline])) <= TOLERANCE):
        raise ValueError("This analysis expects a strict baseline order in S3")

    cases = [
        ("equal_checks_27", main_scores),
        ("equal_checks_32_zero_for_unknown", passed.mean(axis=0)),
        ("status_rules_32", [p[-1] for p in status_policies(statuses) if p[0] == "S3"]),
    ]
    for removed_count in (1, 2):
        for matrix in (shared, passed):
            cases.append((f"leave_{removed_count}_out_{len(matrix)}", exclusions(matrix, removed_count)))
    for matrix in (shared, passed):
        bootstrap, weighted = stochastic_scores(matrix)
        cases.extend([(f"bootstrap_{len(matrix)}", bootstrap), (f"random_weights_{len(matrix)}", weighted)])

    topic_labels = np.array([check.split("-", 1)[0] for check in ids])[common]
    safeguard_groups = equal_group_scores(passed, safeguards)
    topic_groups = equal_group_scores(shared, topic_labels)
    cases.extend([
        ("equal_safeguards_32", safeguard_groups.mean(axis=0)),
        ("equal_topics_27", topic_groups.mean(axis=0)),
        ("leave_one_topic_out_27", exclusions(topic_groups, 1)),
    ])

    # Section 4.5: based on archived socket bindings, only Ubuntu's FW-03
    # changes when applying the same loopback exclusion to all three systems.
    adjusted = passed.copy()
    adjusted[ids.index("FW-03"), OPERATING_SYSTEMS.index("Ubuntu_Server")] = 1
    cases.append(("fw03_exclude_loopback_27", adjusted[common].mean(axis=0)))
    return baseline, cases, safeguard_groups, topic_groups


def write_csv(path, header, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as output_file:
        writer = csv.writer(output_file)
        writer.writerow(header)
        writer.writerows(rows)


def main():
    source_directory = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", type=Path, default=source_directory / "matrix_32.csv")
    parser.add_argument("--out-dir", type=Path, default=source_directory / "output")
    args = parser.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    ids, safeguards, statuses, common = read_matrix(args.matrix)
    baseline, cases, safeguard_groups, topic_groups = stability_cases(ids, safeguards, statuses, common)
    summaries = []
    for label, scores in cases:
        counts = classify(scores, baseline)
        total = sum(counts)
        summaries.append((label, total, *counts, *(f"{100 * count / total:.8f}" for count in counts)))
    write_csv(
        args.out_dir / "stability_table_6.csv",
        ["procedure", "total", "strict", "tie", "inversion", "strict_pct", "tie_pct", "inversion_pct"],
        summaries,
    )
    write_csv(
        args.out_dir / "status_rules_table_B1.csv",
        ["state", "rule", "os", "pass", "denominator", "score_pct"],
        [
            (state, rule, os_name, num, den, f"{100 * score:.8f}")
            for state, rule, nums, dens, scores in status_policies(statuses)
            for os_name, num, den, score in zip(OPERATING_SYSTEMS, nums, dens, scores)
        ],
    )
    common_pass = (statuses[common] == "PASS").sum(axis=0)
    print("S3 reference order:", " > ".join(OPERATING_SYSTEMS[index] for index in baseline))
    print("Common set PASS counts (S0–S3):")
    for os_name, totals in zip(OPERATING_SYSTEMS, common_pass):
        print(f"  {os_name}: {totals.tolist()}")
    print("Equal-safeguard S3 scores (%):", (100 * safeguard_groups.mean(axis=0)).round(2).tolist())
    print("Equal-topic S3 scores (%):", (100 * topic_groups.mean(axis=0)).round(2).tolist())
    for label, total, strict, tie, inversion, *_ in summaries:
        print(f"{label}: total={total}, strict={strict}, tie={tie}, inversion={inversion}")
    print("CSV output:", args.out_dir)


if __name__ == "__main__":
    main()

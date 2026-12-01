import csv
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

pilot = Path(sys.argv[1])
planned = {}
for line in (pilot / "ansible-planned.txt").read_text().splitlines():
    match = re.search(r"^\s*(.+?)\s+TAGS: \[(.*)\]$", line)
    if match:
        planned[match[1]] = [
            tag.upper()
            for tag in match[2].split(", ")
            if re.fullmatch(r"[a-z]+-\d+", tag)
        ]

executed = defaultdict(list)
execution = json.loads((pilot / "ansible-s3.log").read_text())
for play in execution["plays"]:
    for task in play["tasks"]:
        name = task["task"]["name"]
        for host, entry in task["hosts"].items():
            executed[name].extend((host, result) for result in entry.get("results", [entry]))

with (pilot / "ansible-measures.csv").open("w", newline="") as output:
    writer = csv.writer(output)
    writer.writerow(["measure", "task", "planned", "host", "item", "status", "reason"])
    for task in dict.fromkeys([*planned, *executed]):
        for host, result in executed.get(task, [("", None)]):
            if result is None:
                status, reason = "not executed", "No task result in Ansible log"
            elif result.get("skipped"):
                condition = result.get("false_condition", "")
                status = "not applicable" if "os_variant" in condition else "skipped"
                reason = condition or result.get("skip_reason", "")
            elif result.get("failed") or result.get("unreachable"):
                status, reason = "error", result.get("msg", "")
            elif result.get("changed"):
                status, reason = "applied", ""
            elif task.startswith("HARDEN — firewall") or task.startswith("Зона по умолчанию"):
                status, reason = "verify state", "Firewall shell task suppresses changed status"
            elif result.get("_ansible_no_log"):
                status, reason = "verify state", "Ansible suppressed result details"
            else:
                status, reason = "unchanged", "Ansible reported changed=false"
            for measure in planned.get(task, []) or [""]:
                writer.writerow([
                    measure, task, task in planned, host,
                    "" if result is None else result.get("item", ""), status, reason,
                ])

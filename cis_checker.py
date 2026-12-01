#!/usr/bin/env python3
"""
cis_checker.py — чекер соответствия настроек ОС каталогу CIS Controls v8.

Поддерживаемые ОС (--os): astra, redos, basalt. По умолчанию --os auto —
определяется по /etc/os-release.

Запускать локально на целевой машине, из-под root (или sudo): часть проверок
читает /etc/shadow, /etc/tcb/*, /etc/audit/auditd.conf и требует прав.

Примеры:
    sudo python3 cis_checker.py --list
    sudo python3 cis_checker.py --os basalt --ig 1
    sudo python3 cis_checker.py --os astra --ig 2 --format json --output s0.json
    sudo python3 cis_checker.py --check SSH-01 --os redos -v

Модель IG (Implementation Group, CIS Controls v8): группы кумулятивны —
IG2 включает все проверки IG1, IG3 включает IG1+IG2. --ig задаёт верхнюю
границу: --ig 1 запускает только проверки IG1, --ig 3 — вообще все.

ВАЖНО: значения IG у каждой проверки проставлены по памяти автора и НЕ
сверены построчно с официальной таблицей CIS Controls v8 Implementation
Groups. Перед тем как ссылаться на них в статье — сверить.

Не реализовано (см. каталог контролей в cis-controls-os-matrix.md), добавить
отдельными проверками при необходимости:
    FS-03, FS-04, NET-05, SSH-04, SSH-07, ACC-06, ACC-09, ACC-10,
    PERM-03, PERM-04, LOG-02, LOG-03, LOG-06, SVC-03, SVC-05,
    VUL-01, FW-02, FIM-01
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional


# --------------------------------------------------------------------------
# Инфраструктура
# --------------------------------------------------------------------------

class Status(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    ERROR = "error"          # команда/файл недоступны технически
    MANUAL = "manual"        # проверка не автоматизирована (см. TODO в коде)


@dataclass
class CheckResult:
    status: Status
    detail: str = ""


@dataclass
class CheckMeta:
    id: str
    domain: str                              # номер домена CIS Controls v8, напр. "4"
    safeguard: str                            # напр. "4.6"
    ig: int                                    # 1..3, кумулятивно
    priority: str                              # "P1" | "P2"
    title: str
    func: Callable[["Ctx"], CheckResult]


@dataclass
class Ctx:
    os_name: str          # "astra" | "redos" | "basalt"
    verbose: bool = False


REGISTRY: list[CheckMeta] = []


def check(id: str, domain: str, safeguard: str, ig: int, priority: str, title: str):
    """Декоратор регистрации проверки в каталоге REGISTRY."""
    def wrapper(func):
        REGISTRY.append(CheckMeta(id=id, domain=domain, safeguard=safeguard,
                                   ig=ig, priority=priority, title=title, func=func))
        return func
    return wrapper


def run(cmd: str, timeout: int = 5) -> tuple[int, str, str]:
    """Выполнить shell-команду. Никогда не бросает исключение наружу."""
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as e:  # noqa: BLE001 — тут нам нужен максимально широкий перехват
        return -1, "", str(e)


def read_file(path: str) -> Optional[str]:
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except Exception:
        return None


def sysctl_get(key: str) -> Optional[str]:
    rc, out, _ = run(f"sysctl -n {shlex.quote(key)} 2>/dev/null")
    return out if rc == 0 and out != "" else None


def sysctl_check(expected: dict[str, str]) -> CheckResult:
    problems, values = [], []
    for key, want in expected.items():
        val = sysctl_get(key)
        values.append(f"{key}={val}")
        if val != want:
            problems.append(f"{key}={val!r} (нужно {want!r})")
    return CheckResult(Status.FAIL if problems else Status.PASS,
                        "; ".join(problems) if problems else ", ".join(values))


def sshd_config() -> dict[str, str]:
    """Эффективная конфигурация sshd (sshd -T), ключи в нижнем регистре."""
    rc, out, _ = run("sshd -T 2>/dev/null")
    cfg: dict[str, str] = {}
    if rc == 0:
        for line in out.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                cfg[parts[0].lower()] = parts[1]
    return cfg


def mount_opts(target: str) -> Optional[set]:
    rc, out, _ = run(f"findmnt -no OPTIONS {shlex.quote(target)}")
    if rc != 0 or not out:
        return None
    return set(out.split(","))


# --------------------------------------------------------------------------
# Домен 4 / 10: файловая система, загрузка, ASLR
# --------------------------------------------------------------------------

@check("FS-01", domain="4", safeguard="4.1", ig=1, priority="P1",
       title="/tmp смонтирован с nodev,nosuid,noexec")
def fs_01(ctx: Ctx) -> CheckResult:
    opts = mount_opts("/tmp")
    if opts is None:
        return CheckResult(Status.FAIL, "/tmp не является отдельной точкой монтирования")
    required = {"nodev", "nosuid", "noexec"}
    missing = required - opts
    if missing:
        return CheckResult(Status.FAIL, f"отсутствуют: {', '.join(sorted(missing))} (текущие: {','.join(sorted(opts))})")
    return CheckResult(Status.PASS, f"опции: {','.join(sorted(opts))}")


@check("FS-02", domain="4", safeguard="4.1", ig=1, priority="P1",
       title="/dev/shm смонтирован с nodev,nosuid,noexec")
def fs_02(ctx: Ctx) -> CheckResult:
    opts = mount_opts("/dev/shm")
    if opts is None:
        return CheckResult(Status.FAIL, "/dev/shm не является отдельной точкой монтирования")
    required = {"nodev", "nosuid", "noexec"}
    missing = required - opts
    if missing:
        return CheckResult(Status.FAIL, f"отсутствуют: {', '.join(sorted(missing))} (текущие: {','.join(sorted(opts))})")
    return CheckResult(Status.PASS, f"опции: {','.join(sorted(opts))}")


@check("FS-05", domain="4", safeguard="4.1", ig=1, priority="P1",
       title="Core dump отключён (fs.suid_dumpable=0)")
def fs_05(ctx: Ctx) -> CheckResult:
    val = sysctl_get("fs.suid_dumpable")
    if val is None:
        return CheckResult(Status.ERROR, "sysctl fs.suid_dumpable недоступен")
    return CheckResult(Status.PASS if val == "0" else Status.FAIL, f"fs.suid_dumpable={val}")


@check("FS-06", domain="10", safeguard="10.5", ig=2, priority="P1",
       title="ASLR включён, ptrace ограничен")
def fs_06(ctx: Ctx) -> CheckResult:
    aslr = sysctl_get("kernel.randomize_va_space")
    ptrace = sysctl_get("kernel.yama.ptrace_scope")  # может отсутствовать, если LSM yama не загружен
    problems = []
    if aslr != "2":
        problems.append(f"kernel.randomize_va_space={aslr!r} (нужно '2')")
    if ptrace is not None and ptrace == "0":
        problems.append("kernel.yama.ptrace_scope=0 (ptrace не ограничен)")
    detail = f"aslr={aslr}, ptrace_scope={ptrace}"
    return CheckResult(Status.FAIL if problems else Status.PASS, "; ".join(problems) if problems else detail)


@check("MAC-01", domain="4", safeguard="4.1", ig=1, priority="P1",
       title="Включена обязательная модель разграничения доступа (MAC)")
def mac_01(ctx: Ctx) -> CheckResult:
    if run("command -v getenforce")[0] == 0:
        rc, out, _ = run("getenforce 2>/dev/null")
        if rc == 0:
            return CheckResult(Status.PASS if out.strip() == "Enforcing" else Status.FAIL, f"SELinux: {out.strip()}")
    if run("command -v astra-modeswitch")[0] == 0:
        rc, out, _ = run("astra-modeswitch get 2>/dev/null")
        if rc == 0:
            return CheckResult(Status.MANUAL, f"astra-modeswitch: {out.strip() or '?'} — свериться с требуемым режимом вручную")
    # TODO: для Basalt механизм MAC не подтверждён — заполнить после проверки на стенде
    return CheckResult(Status.MANUAL, "автоопределение MAC не сработало — проверить вручную (PARSEC/AppArmor/иное)")


# --------------------------------------------------------------------------
# Домен 4: сетевые параметры ядра
# --------------------------------------------------------------------------

@check("NET-01", domain="4", safeguard="4.1", ig=1, priority="P1",
       title="IP forwarding и send_redirects отключены")
def net_01(ctx: Ctx) -> CheckResult:
    return sysctl_check({
        "net.ipv4.ip_forward": "0",
        "net.ipv4.conf.all.send_redirects": "0",
        "net.ipv4.conf.default.send_redirects": "0",
    })


@check("NET-02", domain="4", safeguard="4.1", ig=1, priority="P1",
       title="Source routing и приём ICMP redirects отключены")
def net_02(ctx: Ctx) -> CheckResult:
    return sysctl_check({
        "net.ipv4.conf.all.accept_source_route": "0",
        "net.ipv4.conf.default.accept_source_route": "0",
        "net.ipv4.conf.all.accept_redirects": "0",
        "net.ipv4.conf.default.accept_redirects": "0",
    })


@check("NET-03", domain="4", safeguard="4.1", ig=1, priority="P1",
       title="rp_filter и tcp_syncookies включены")
def net_03(ctx: Ctx) -> CheckResult:
    rp = sysctl_get("net.ipv4.conf.all.rp_filter")
    syncookies = sysctl_get("net.ipv4.tcp_syncookies")
    problems = []
    if rp not in ("1", "2"):
        problems.append(f"rp_filter={rp!r} (нужно 1 или 2)")
    if syncookies != "1":
        problems.append(f"tcp_syncookies={syncookies!r} (нужно '1')")
    detail = f"rp_filter={rp}, tcp_syncookies={syncookies}"
    return CheckResult(Status.FAIL if problems else Status.PASS, "; ".join(problems) if problems else detail)


@check("NET-04", domain="4", safeguard="4.1", ig=1, priority="P1",
       title="Логирование martian-пакетов и игнорирование broadcast ICMP включены")
def net_04(ctx: Ctx) -> CheckResult:
    return sysctl_check({
        "net.ipv4.conf.all.log_martians": "1",
        "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    })


# --------------------------------------------------------------------------
# Домен 4.6 / 4.3: SSH
# --------------------------------------------------------------------------

@check("SSH-01", domain="4", safeguard="4.6", ig=1, priority="P1",
       title="PermitRootLogin no")
def ssh_01(ctx: Ctx) -> CheckResult:
    cfg = sshd_config()
    if not cfg:
        return CheckResult(Status.ERROR, "sshd -T недоступен (sshd не установлен или нет прав)")
    val = cfg.get("permitrootlogin", "")
    return CheckResult(Status.PASS if val == "no" else Status.FAIL, f"PermitRootLogin={val or '?'}")


@check("SSH-02", domain="4", safeguard="4.6", ig=1, priority="P1",
       title="Вход по паролю отключён, PermitEmptyPasswords no")
def ssh_02(ctx: Ctx) -> CheckResult:
    cfg = sshd_config()
    if not cfg:
        return CheckResult(Status.ERROR, "sshd -T недоступен")
    pw = cfg.get("passwordauthentication", "")
    empty = cfg.get("permitemptypasswords", "")
    problems = []
    if pw != "no":
        problems.append(f"PasswordAuthentication={pw or '?'}")
    if empty != "no":
        problems.append(f"PermitEmptyPasswords={empty or '?'}")
    return CheckResult(Status.FAIL if problems else Status.PASS, "; ".join(problems) if problems else "вход по паролю запрещён")


@check("SSH-03", domain="4", safeguard="4.6", ig=1, priority="P1",
       title="MaxAuthTries<=4, LoginGraceTime<=60")
def ssh_03(ctx: Ctx) -> CheckResult:
    cfg = sshd_config()
    if not cfg:
        return CheckResult(Status.ERROR, "sshd -T недоступен")
    problems = []
    try:
        tries = int(cfg.get("maxauthtries", "999"))
    except ValueError:
        tries = 999
    if tries > 4:
        problems.append(f"MaxAuthTries={tries} (нужно <=4)")
    grace = cfg.get("logingracetime", "")
    if grace.isdigit():
        if int(grace) > 60:
            problems.append(f"LoginGraceTime={grace} (нужно <=60)")
    elif grace:
        problems.append(f"LoginGraceTime={grace!r} — формат не секунды, проверить вручную")
    return CheckResult(Status.FAIL if problems else Status.PASS,
                        "; ".join(problems) if problems else f"MaxAuthTries={tries}, LoginGraceTime={grace}")


@check("SSH-05", domain="4", safeguard="4.3", ig=1, priority="P1",
       title="ClientAliveInterval/ClientAliveCountMax заданы")
def ssh_05(ctx: Ctx) -> CheckResult:
    cfg = sshd_config()
    if not cfg:
        return CheckResult(Status.ERROR, "sshd -T недоступен")
    interval = cfg.get("clientaliveinterval", "0")
    countmax = cfg.get("clientalivecountmax", "0")
    ok = interval.isdigit() and int(interval) > 0
    return CheckResult(Status.PASS if ok else Status.FAIL, f"ClientAliveInterval={interval}, ClientAliveCountMax={countmax}")


@check("SSH-06", domain="4", safeguard="4.6", ig=1, priority="P2",
       title="X11Forwarding и AllowTcpForwarding отключены")
def ssh_06(ctx: Ctx) -> CheckResult:
    cfg = sshd_config()
    if not cfg:
        return CheckResult(Status.ERROR, "sshd -T недоступен")
    x11 = cfg.get("x11forwarding", "")
    fwd = cfg.get("allowtcpforwarding", "")
    problems = []
    if x11 != "no":
        problems.append(f"X11Forwarding={x11 or '?'}")
    if fwd != "no":
        problems.append(f"AllowTcpForwarding={fwd or '?'}")
    return CheckResult(Status.FAIL if problems else Status.PASS, "; ".join(problems) if problems else "форвардинг отключён")


# --------------------------------------------------------------------------
# Домен 5 / 4.7 / 3.3: учётные записи
# --------------------------------------------------------------------------

@check("ACC-01", domain="5", safeguard="5.2", ig=1, priority="P1",
       title="Нет учётных записей с пустым паролем")
def acc_01(ctx: Ctx) -> CheckResult:
    # Basalt хранит хеши по модели tcb (/etc/tcb/<user>/shadow), а не в общем /etc/shadow.
    # Определяем модель автоматически по наличию /etc/tcb, а не только по --os.
    if os.path.isdir("/etc/tcb"):
        empty_users, checked = [], 0
        for user_dir in sorted(os.listdir("/etc/tcb")):
            content = read_file(f"/etc/tcb/{user_dir}/shadow")
            if content is None:
                continue
            checked += 1
            first_line = content.splitlines()[0] if content.splitlines() else ""
            parts = first_line.split(":")
            if len(parts) >= 2 and parts[1] == "":
                empty_users.append(user_dir)
        if checked == 0:
            return CheckResult(Status.ERROR, "/etc/tcb найден, но не прочитан ни один shadow-файл (нет прав root?)")
        if empty_users:
            return CheckResult(Status.FAIL, f"пустой пароль у: {', '.join(empty_users)}")
        return CheckResult(Status.PASS, f"проверено пользователей (tcb): {checked}")

    content = read_file("/etc/shadow")
    if content is None:
        return CheckResult(Status.ERROR, "нет доступа к /etc/shadow (нужен root)")
    empty_users = []
    for line in content.splitlines():
        parts = line.split(":")
        if len(parts) >= 2 and parts[1] == "":
            empty_users.append(parts[0])
    if empty_users:
        return CheckResult(Status.FAIL, f"пустой пароль у: {', '.join(empty_users)}")
    return CheckResult(Status.PASS, f"проверено записей: {len(content.splitlines())}")


@check("ACC-02", domain="5", safeguard="5.4", ig=1, priority="P1",
       title="Единственная учётная запись с UID 0 — root")
def acc_02(ctx: Ctx) -> CheckResult:
    content = read_file("/etc/passwd")
    if content is None:
        return CheckResult(Status.ERROR, "не удалось прочитать /etc/passwd")
    uid0 = []
    for line in content.splitlines():
        parts = line.split(":")
        if len(parts) > 2 and parts[2] == "0":
            uid0.append(parts[0])
    if uid0 == ["root"]:
        return CheckResult(Status.PASS, "root")
    return CheckResult(Status.FAIL, f"UID 0: {', '.join(uid0)}")


@check("ACC-03", domain="5", safeguard="5.2", ig=1, priority="P1",
       title="Срок действия паролей задан (PASS_MAX_DAYS/MIN/WARN)")
def acc_03(ctx: Ctx) -> CheckResult:
    content = read_file("/etc/login.defs")
    if content is None:
        return CheckResult(Status.ERROR, "не удалось прочитать /etc/login.defs")
    values = {}
    for key in ("PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_WARN_AGE"):
        m = re.search(rf"^\s*{key}\s+(\S+)", content, re.MULTILINE)
        values[key] = m.group(1) if m else None
    problems = []
    try:
        max_days = int(values["PASS_MAX_DAYS"])
        if max_days <= 0 or max_days > 365:
            problems.append(f"PASS_MAX_DAYS={max_days}")
    except (TypeError, ValueError):
        problems.append(f"PASS_MAX_DAYS={values['PASS_MAX_DAYS']}")
    if values["PASS_MIN_DAYS"] in (None, "0"):
        problems.append(f"PASS_MIN_DAYS={values['PASS_MIN_DAYS']}")
    if values["PASS_WARN_AGE"] is None:
        problems.append("PASS_WARN_AGE не задан")
    return CheckResult(Status.FAIL if problems else Status.PASS, "; ".join(problems) if problems else str(values))


@check("ACC-04", domain="5", safeguard="5.2", ig=1, priority="P1",
       title="Требования к сложности пароля заданы (PAM)")
def acc_04(ctx: Ctx) -> CheckResult:
    # TODO: pam_pwquality (Astra/РЕД ОС) или pam_passwdqc (Basalt) — разные модули и пути,
    # не автоматизировано. Проверить вручную /etc/pam.d/system-auth или common-password.
    return CheckResult(Status.MANUAL, "не реализовано — свериться с /etc/pam.d/* вручную")


@check("ACC-05", domain="5", safeguard="5.2", ig=1, priority="P1",
       title="Блокировка после неудачных попыток входа (PAM)")
def acc_05(ctx: Ctx) -> CheckResult:
    # TODO: pam_faillock / pam_tally2 / tcb — синтаксис различается по ОС, не автоматизировано.
    return CheckResult(Status.MANUAL, "не реализовано — свериться с pam_faillock/pam_tally2 вручную")


@check("ACC-07", domain="4", safeguard="4.7", ig=1, priority="P1",
       title="Системные учётные записи без интерактивной оболочки")
def acc_07(ctx: Ctx) -> CheckResult:
    content = read_file("/etc/passwd")
    if content is None:
        return CheckResult(Status.ERROR, "не удалось прочитать /etc/passwd")
    interactive_shells = {"/bin/bash", "/bin/sh", "/bin/zsh", "/bin/csh", "/bin/ksh"}
    bad = []
    for line in content.splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, uid, shell = parts[0], parts[2], parts[6]
        try:
            uid_i = int(uid)
        except ValueError:
            continue
        if uid_i < 1000 and name != "root" and shell in interactive_shells:
            bad.append(f"{name}:{shell}")
    return CheckResult(Status.FAIL if bad else Status.PASS, "; ".join(bad) if bad else "ок")


@check("ACC-08", domain="3", safeguard="3.3", ig=1, priority="P1",
       title="umask по умолчанию 027 или строже")
def acc_08(ctx: Ctx) -> CheckResult:
    content = read_file("/etc/login.defs")
    if content is None:
        return CheckResult(Status.ERROR, "не удалось прочитать /etc/login.defs")
    m = re.search(r"^\s*UMASK\s+(\S+)", content, re.MULTILINE)
    if not m:
        return CheckResult(Status.FAIL, "UMASK не задан в /etc/login.defs")
    val = m.group(1)
    try:
        ok = (int(val, 8) & 0o027) == 0o027
    except ValueError:
        return CheckResult(Status.ERROR, f"не удалось разобрать UMASK={val}")
    return CheckResult(Status.PASS if ok else Status.FAIL, f"UMASK={val}")


# --------------------------------------------------------------------------
# Домен 3.3: права на файлы
# --------------------------------------------------------------------------

@check("PERM-01", domain="3", safeguard="3.3", ig=1, priority="P1",
       title="Права на passwd/shadow/group не шире эталонных")
def perm_01(ctx: Ctx) -> CheckResult:
    expected_max = {"/etc/passwd": 0o644, "/etc/group": 0o644, "/etc/shadow": 0o640}
    problems = []
    for path, max_mode in expected_max.items():
        if not os.path.exists(path):
            continue
        mode = os.stat(path).st_mode & 0o777
        if mode & ~max_mode:
            problems.append(f"{path}={oct(mode)} (не строже {oct(max_mode)})")
    return CheckResult(Status.FAIL if problems else Status.PASS, "; ".join(problems) if problems else "ок")


@check("PERM-02", domain="3", safeguard="3.3", ig=1, priority="P1",
       title="Нет world-writable файлов без sticky bit (только корневая ФС)")
def perm_02(ctx: Ctx) -> CheckResult:
    # -xdev ограничивает поиск корневой файловой системой (без /tmp, /home, если они
    # смонтированы отдельно) — сознательное упрощение ради скорости.
    cmd = ("find / -xdev -type f -perm -0002 "
           "-not -path '/proc/*' -not -path '/sys/*' -not -path '/dev/*' "
           "2>/dev/null | head -n 20")
    rc, out, _ = run(cmd, timeout=30)
    if rc == -1:
        return CheckResult(Status.ERROR, "find завершился с ошибкой/таймаутом")
    files = [l for l in out.splitlines() if l]
    detail = f"найдено (показаны первые {len(files)}): {', '.join(files[:5])}" if files else "не найдено"
    return CheckResult(Status.FAIL if files else Status.PASS, detail)


# --------------------------------------------------------------------------
# Домен 4.8 / 8.4: службы
# --------------------------------------------------------------------------

DANGEROUS_BINARIES = [
    "/usr/sbin/in.telnetd", "/usr/sbin/telnetd", "/usr/sbin/rshd", "/usr/sbin/in.rshd",
    "/usr/sbin/in.tftpd", "/usr/sbin/tftpd", "/usr/sbin/rexecd", "/usr/sbin/ypserv",
]


@check("SVC-01", domain="4", safeguard="4.8", ig=2, priority="P1",
       title="Небезопасные службы отсутствуют (telnet, rsh, tftp, NIS)")
def svc_01(ctx: Ctx) -> CheckResult:
    found = [b for b in DANGEROUS_BINARIES if os.path.exists(b)]
    return CheckResult(Status.FAIL if found else Status.PASS,
                        f"найдены бинарники: {', '.join(found)}" if found else "не найдены")


UNNEEDED_UNITS = ["avahi-daemon", "cups", "rpcbind", "snmpd", "smb", "nfs-server", "vsftpd"]


@check("SVC-02", domain="4", safeguard="4.8", ig=2, priority="P1",
       title="Ненужные сетевые демоны отключены")
def svc_02(ctx: Ctx) -> CheckResult:
    active = []
    for unit in UNNEEDED_UNITS:
        _, out, _ = run(f"systemctl is-active {shlex.quote(unit)} 2>/dev/null")
        if out.strip() == "active":
            active.append(unit)
    return CheckResult(Status.FAIL if active else Status.PASS,
                        f"активны: {', '.join(active)}" if active else "неактивны/не установлены")


TIME_UNITS = ["chronyd", "chrony", "systemd-timesyncd", "ntpd", "ntp"]


@check("SVC-04", domain="8", safeguard="8.4", ig=2, priority="P1",
       title="Синхронизация времени активна")
def svc_04(ctx: Ctx) -> CheckResult:
    for unit in TIME_UNITS:
        _, out, _ = run(f"systemctl is-active {shlex.quote(unit)} 2>/dev/null")
        if out.strip() == "active":
            return CheckResult(Status.PASS, f"{unit} активен")
    return CheckResult(Status.FAIL, f"ни один из {', '.join(TIME_UNITS)} не активен")


# --------------------------------------------------------------------------
# Домен 4.4: межсетевой экран
# --------------------------------------------------------------------------

FW_UNITS = ["ufw", "firewalld", "nftables", "iptables"]


@check("FW-01", domain="4", safeguard="4.4", ig=1, priority="P1",
       title="Межсетевой экран установлен и активен")
def fw_01(ctx: Ctx) -> CheckResult:
    for unit in FW_UNITS:
        _, out, _ = run(f"systemctl is-active {shlex.quote(unit)} 2>/dev/null")
        if out.strip() == "active":
            return CheckResult(Status.PASS, f"{unit} активен")
    rc, out, _ = run("iptables -S 2>/dev/null | grep -vc '^-P'")
    if rc == 0 and out.strip().isdigit() and int(out.strip()) > 0:
        return CheckResult(Status.PASS, f"правил iptables вне политики по умолчанию: {out.strip()}")
    return CheckResult(Status.FAIL, "ни один известный МЭ не активен и нет явных правил iptables")


@check("FW-03", domain="4", safeguard="4.4", ig=1, priority="P1",
       title="Открытые порты совпадают с белым списком")
def fw_03(ctx: Ctx) -> CheckResult:
    allowed = {22}  # TODO: вынести в конфигурацию эксперимента (свой список на сценарий)
    rc, out, _ = run("ss -tulnH")
    if rc != 0:
        return CheckResult(Status.ERROR, "команда ss недоступна")
    ports = set()
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 5:
            continue
        local = cols[4]
        if ":" in local:
            port_str = local.rsplit(":", 1)[-1]
            if port_str.isdigit():
                ports.add(int(port_str))
    extra = sorted(ports - allowed)
    return CheckResult(Status.FAIL if extra else Status.PASS,
                        f"лишние порты: {extra}" if extra else f"открытые порты в пределах белого списка: {sorted(ports)}")


# --------------------------------------------------------------------------
# Домен 8: журналирование
# --------------------------------------------------------------------------

@check("LOG-01", domain="8", safeguard="8.2", ig=1, priority="P1",
       title="auditd установлен и активен")
def log_01(ctx: Ctx) -> CheckResult:
    _, out, _ = run("systemctl is-active auditd 2>/dev/null")
    if out.strip() == "active":
        return CheckResult(Status.PASS, "auditd активен")
    return CheckResult(Status.FAIL, f"auditd: {out or 'не установлен'}")


@check("LOG-04", domain="8", safeguard="8.3", ig=1, priority="P1",
       title="max_log_file_action и space_left_action заданы в auditd.conf")
def log_04(ctx: Ctx) -> CheckResult:
    content = read_file("/etc/audit/auditd.conf")
    if content is None:
        return CheckResult(Status.ERROR, "auditd.conf не найден (auditd не установлен?)")
    m1 = re.search(r"^\s*max_log_file_action\s*=\s*(\S+)", content, re.MULTILINE | re.IGNORECASE)
    m2 = re.search(r"^\s*space_left_action\s*=\s*(\S+)", content, re.MULTILINE | re.IGNORECASE)
    problems = []
    if not m1 or m1.group(1).lower() not in ("keep_logs", "rotate"):
        problems.append(f"max_log_file_action={m1.group(1) if m1 else None}")
    if not m2 or m2.group(1).lower() not in ("email", "exec", "syslog", "suspend", "single", "halt"):
        problems.append(f"space_left_action={m2.group(1) if m2 else None}")
    return CheckResult(Status.FAIL if problems else Status.PASS, "; ".join(problems) if problems else "ок")


@check("LOG-05", domain="8", safeguard="8.2", ig=1, priority="P1",
       title="Журнал ведётся постоянно (journald persistent или rsyslog активен)")
def log_05(ctx: Ctx) -> CheckResult:
    content = read_file("/etc/systemd/journald.conf")
    if content and re.search(r"^\s*Storage\s*=\s*persistent", content, re.MULTILINE | re.IGNORECASE):
        return CheckResult(Status.PASS, "journald Storage=persistent")
    _, out, _ = run("systemctl is-active rsyslog 2>/dev/null")
    if out.strip() == "active":
        return CheckResult(Status.PASS, "rsyslog активен")
    return CheckResult(Status.FAIL, "ни journald(persistent), ни rsyslog не подтверждены")


# --------------------------------------------------------------------------
# Домен 7: обновления
# --------------------------------------------------------------------------

@check("VUL-02", domain="7", safeguard="7.3", ig=1, priority="P1",
       title="Нет неустановленных обновлений безопасности")
def vul_02(ctx: Ctx) -> CheckResult:
    if run("command -v apt")[0] == 0:
        _, out, _ = run("apt list --upgradable 2>/dev/null", timeout=30)
        lines = [l for l in out.splitlines() if l and not l.startswith("Listing")]
        return CheckResult(Status.FAIL if lines else Status.PASS,
                            f"пакетов к обновлению: {len(lines)}" if lines else "актуально")
    if run("command -v dnf")[0] == 0:
        rc, out, _ = run("dnf check-update --quiet", timeout=180)
        if rc == 100:  # dnf: 100 = есть обновления, 0 = нет
            lines = [l for l in out.splitlines() if l.strip()]
            return CheckResult(Status.FAIL, f"пакетов к обновлению: {len(lines)}")
        if rc == 0:
            return CheckResult(Status.PASS, "актуально")
        return CheckResult(Status.ERROR, f"dnf check-update завершился с кодом {rc}")
    return CheckResult(Status.MANUAL, "пакетный менеджер не распознан (ни apt, ни dnf) — проверить вручную")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def selected_checks(ig: int, priority: str) -> list[CheckMeta]:
    result = [c for c in REGISTRY if c.ig <= ig]
    if priority != "all":
        result = [c for c in result if c.priority == priority]
    return sorted(result, key=lambda c: c.id)


def detect_os() -> str:
    content = (read_file("/etc/os-release") or "").lower()
    if "alt" in content or "basalt" in content:
        return "basalt"
    if "astra" in content:
        return "astra"
    if "red os" in content or "redos" in content:
        return "redos"
    return "unknown"


def main() -> None:
    ap = argparse.ArgumentParser(description="Чекер соответствия CIS Controls v8 (Astra / РЕД ОС / Basalt)")
    ap.add_argument("--os", choices=["astra", "redos", "basalt", "auto"], default="auto")
    ap.add_argument("--ig", type=int, choices=[1, 2, 3], default=3, help="максимальный IG, кумулятивно")
    ap.add_argument("--priority", choices=["P1", "P2", "all"], default="all")
    ap.add_argument("--format", choices=["table", "json", "csv"], default="table")
    ap.add_argument("--output", help="файл для результата (по умолчанию — stdout)")
    ap.add_argument("--list", action="store_true", help="показать каталог проверок и выйти")
    ap.add_argument("--check", help="выполнить только одну проверку по ID")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    if args.list:
        for c in sorted(REGISTRY, key=lambda c: c.id):
            print(f"{c.id:10} IG{c.ig}  {c.priority}  [{c.domain}/{c.safeguard}]  {c.title}")
        return

    os_name = detect_os() if args.os == "auto" else args.os
    if os_name == "unknown":
        print("Не удалось определить ОС автоматически, укажите --os явно.", file=sys.stderr)
        sys.exit(2)

    ctx = Ctx(os_name=os_name, verbose=args.verbose)

    if args.check:
        checks = [c for c in REGISTRY if c.id == args.check]
        if not checks:
            print(f"Проверка {args.check} не найдена. См. --list.", file=sys.stderr)
            sys.exit(2)
    else:
        checks = selected_checks(args.ig, args.priority)

    results = []
    for c in checks:
        t0 = time.time()
        try:
            r = c.func(ctx)
        except Exception as e:  # noqa: BLE001 — падение одной проверки не должно рушить весь прогон
            r = CheckResult(Status.ERROR, f"исключение в проверке: {e}")
        elapsed = time.time() - t0
        results.append({
            "id": c.id, "domain": c.domain, "safeguard": c.safeguard, "ig": c.ig,
            "priority": c.priority, "title": c.title, "status": r.status.value,
            "detail": r.detail, "elapsed_s": round(elapsed, 3),
        })
        if args.verbose:
            print(f"[{r.status.value.upper():6}] {c.id:10} {c.title}  ({elapsed:.2f}s)", file=sys.stderr)

    passed = sum(1 for r in results if r["status"] == "pass")
    failed = sum(1 for r in results if r["status"] == "fail")
    errored = sum(1 for r in results if r["status"] == "error")
    manual = sum(1 for r in results if r["status"] == "manual")
    measured = passed + failed
    index = round(100 * passed / measured, 1) if measured else None

    report = {
        "os": os_name,
        "hostname": socket.gethostname(),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "ig_selected": args.ig,
        "priority_filter": args.priority,
        "totals": {"checks": len(results), "pass": passed, "fail": failed, "error": errored, "manual": manual},
        "compliance_index_percent": index,
        "results": results,
    }

    out_stream = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout
    try:
        if args.format == "json":
            json.dump(report, out_stream, ensure_ascii=False, indent=2)
            out_stream.write("\n")
        elif args.format == "csv":
            writer = csv.DictWriter(out_stream, fieldnames=[
                "id", "domain", "safeguard", "ig", "priority", "title", "status", "detail", "elapsed_s"])
            writer.writeheader()
            writer.writerows(results)
        else:
            print(f"ОС: {os_name}   IG<= {args.ig}   приоритет: {args.priority}")
            print("-" * 78)
            for r in results:
                print(f"{r['id']:10} {r['status'].upper():6}  {r['title']}")
                if r["status"] in ("fail", "error", "manual") and r["detail"]:
                    print(f"           -> {r['detail']}")
            print("-" * 78)
            print(f"Пройдено: {passed}  Провалено: {failed}  Ошибки: {errored}  Ручных: {manual}")
            idx_str = f"{index}%" if index is not None else "н/д"
            print(f"Индекс соответствия: {idx_str}  (по {measured} измеримым проверкам из {len(results)})")
    finally:
        if args.output:
            out_stream.close()


if __name__ == "__main__":
    main()

import os
import time
import signal

from core.logger import log_info, log_alert
from detection.yara_engine import scan_file


seen_procs = set()

FAST_SKIP_PATHS = [
    "/usr/bin/zsh",
    "/usr/bin/dash",
    "/usr/bin/bash",
    "/usr/bin/sh",
]


# ----------------------------
# Helpers
# ----------------------------

def safe_read(path):
    try:
        with open(path, "r") as f:
            return f.read()
    except:
        return ""


def extract_target_from_cmd(cmdline):
    """
    Extract possible script/file from cmdline
    Example:
    python3 /usr/bin/sqlmap -> returns /usr/bin/sqlmap
    """
    parts = cmdline.split()

    for p in parts[1:]:
        if p.startswith("-"):
            continue
        if os.path.exists(p):
            return p

    return None


# ----------------------------
# 🚨 KILL PROCESS GROUP
# ----------------------------

def kill_process_group(pid):
    try:
        pid = int(pid)

        pgid = os.getpgid(pid)
        agent_pgid = os.getpgid(os.getpid())

        # 🛡️ Safety: don't kill our own group
        if pgid == agent_pgid:
            print("[SKIP] Same process group as agent")
            return

        print(f"[KILL GROUP] PGID: {pgid}")

        # Graceful kill
        os.killpg(pgid, signal.SIGTERM)
        print(f"[SIGTERM GROUP]: {pgid}")

        time.sleep(0.2)

        # Force kill
        try:
            os.killpg(pgid, signal.SIGKILL)
            print(f"[SIGKILL GROUP]: {pgid}")
        except:
            pass

    except Exception as e:
        print(f"[GROUP KILL ERROR]: {e}")


# ----------------------------
# 🔍 MAIN MONITOR
# ----------------------------

def monitor_execution():

    log_info("Execution monitor started.")
    print("[+] Process Monitoring Started")

    while True:
        try:
            for pid in os.listdir("/proc"):

                if not pid.isdigit():
                    continue

                proc_path = f"/proc/{pid}"

                # --- PID reuse protection ---
                stat = safe_read(f"{proc_path}/stat").split()
                if len(stat) < 22:
                    continue

                start_time = stat[21]
                proc_key = f"{pid}_{start_time}"

                if proc_key in seen_procs:
                    continue

                # --- executable path ---
                try:
                    real_path = os.readlink(f"{proc_path}/exe")
                except:
                    continue

                if real_path in FAST_SKIP_PATHS:
                    continue

                # --- command line ---
                cmdline = safe_read(f"{proc_path}/cmdline").replace('\x00', ' ').strip()

                seen_procs.add(proc_key)

                #print(f"[PROCESS EXECUTED]: {real_path} | CMD: {cmdline}")
                log_info(f"[PROCESS EXECUTED]: {real_path} | CMD: {cmdline}")

                # =========================
                # 🔍 YARA DETECTION
                # =========================

                detected = False
                alert_target = None

                # 1. Scan executable
                matches = scan_file(real_path)
                if matches:
                    detected = True
                    alert_target = real_path

                # 2. Scan target script (important for python/bash tools)
                target = extract_target_from_cmd(cmdline)

                if not detected and target and target != real_path:
                    matches = scan_file(target)
                    if matches:
                        detected = True
                        alert_target = target

                # =========================
                # 🚨 RESPONSE
                # =========================

                if detected:
                    log_alert(f"[!! MALICIOUS ACTIVITY DETECTED !!]: {alert_target}")
                    print(f"[!! MALICIOUS ACTIVITY DETECTED !!]: {alert_target}")

                    kill_process_group(pid)

            # Faster polling (reduce misses)
            time.sleep(0.1)

        except Exception as e:
            log_alert(f"[EXECUTION MONITOR ERROR]: {str(e)}")
            time.sleep(1)
import os
import time

from core.logger import log_info, log_alert
from detection.yara_engine import scan_file


# Track already seen processes
seen_pids = set()


def monitor_execution():

    log_info("Execution monitor started.")
    print("[+] Process Monitoring Strted")

    while True:

        try:

            # iterate through /proc to find running processes
            for pid in os.listdir("/proc"):

                if not pid.isdigit():
                    continue

                if pid in seen_pids:
                    continue

                exe_path = f"/proc/{pid}/exe"

                try:

                    real_path = os.readlink(exe_path)

                except Exception:
                    continue

                # mark pid as seen
                seen_pids.add(pid)

                log_info(f"[PROCESS EXECUTED]: {real_path}")
                print(f"[PROCESS EXECUTED]: {real_path}")

                # scan executable with YARA
                matches = scan_file(real_path)

                if matches:

                    log_alert(f"[MALWARE EXECUTION ALERT]: {real_path}")
                    print(f"[MALWARE EXECUTION ALERT]: {real_path}")

            time.sleep(1)

        except Exception as e:

            log_alert(f"[EXECUTION MONITOR ERROR]: {str(e)}")
            time.sleep(2)
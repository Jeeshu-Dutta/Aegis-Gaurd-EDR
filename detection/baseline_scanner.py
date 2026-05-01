import os
import time


from core.logger import log_info, log_alert
from detection.yara_engine import scan_file
from config.config import MONITOR_PATHS

# 🔐 Path to your YARA rules directory
RULES_DIR = "rules"


# ---------- Helpers ----------

def normalize(path):
    return os.path.realpath(path)


def is_excluded(path):
    """
    Exclude rules directory safely
    """
    path = normalize(path)
    rules_path = normalize(RULES_DIR)

    return path.startswith(rules_path)


# ---------- Baseline Scanner ----------

def run_baseline_scan():

    print("[*] Starting baseline scan...")
    log_info("Baseline scan started.")

    scanned_count = 0
    detected_count = 0

    start_time = time.time()      # ⏱️ start timer
    last_heartbeat = time.time()  # 🫀 track progress

    for base_path in MONITOR_PATHS:

        if not os.path.exists(base_path):
            continue

        for root, dirs, files in os.walk(base_path):

            # 🚀 Skip entire rules directory (fast path)
            if is_excluded(root):
                continue

            for file in files:

                file_path = os.path.join(root, file)

                # 🔐 Double-check exclusion (edge case safety)
                if is_excluded(file_path):
                    continue

                scanned_count += 1

                # 🫀 HEARTBEAT (every 10000 files)
                if scanned_count % 10000 == 0:
                    elapsed = time.time() - start_time
                    print(f"[+] {scanned_count} files scanned | {elapsed:.2f}s | Current: {file_path}")
                    last_heartbeat = time.time()

                try:
                    matches = scan_file(file_path)
                except Exception as e:
                    log_info(f"Scan error: {file_path} | {str(e)}")
                    continue

                if matches:
                    detected_count += 1

                    alert_msg = f"BASELINE DETECTION: {file_path} | Rule: {matches[0].rule}"

                    log_alert(alert_msg)
                    print(f"[BASELINE ALERT] {alert_msg}")

                # 🚨 WATCHDOG (detect if stuck)
                if time.time() - last_heartbeat > 30:
                    print("[!] WARNING: Scanner may be stuck or very slow...")
                    last_heartbeat = time.time()

    print(f"[*] Baseline scan completed. Scanned: {scanned_count}, Detected: {detected_count}")
    log_info(f"Baseline scan completed. Scanned: {scanned_count}, Detected: {detected_count}")
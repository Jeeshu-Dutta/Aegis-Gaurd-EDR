import os

from core.logger import log_info, log_alert
from detection.yara_engine import scan_file
from config.config import MONITOR_PATHS


def run_baseline_scan():

    print("[*] Starting baseline scan...")
    log_info("Baseline scan started.")

    scanned_count = 0
    detected_count = 0

    for base_path in MONITOR_PATHS:

        if not os.path.exists(base_path):
            continue

        for root, dirs, files in os.walk(base_path):

            for file in files:

                file_path = os.path.join(root, file)

                scanned_count += 1

                matches = scan_file(file_path)

                if matches:

                    detected_count += 1

                    alert_msg = f"BASELINE DETECTION: {file_path} | Rule: {matches[0].rule}"

                    log_alert(alert_msg)

                    print(f"[BASELINE ALERT] {alert_msg}")

    print(f"[*] Baseline scan completed. Scanned: {scanned_count}, Detected: {detected_count}")

    log_info(f"Baseline scan completed. Scanned: {scanned_count}, Detected: {detected_count}")
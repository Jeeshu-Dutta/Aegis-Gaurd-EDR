import yara
import logging
import os
import time #keeps the agent alive and timely patrolling
from datetime import datetime #timestamping in logs
import threading #parallel execution

from watchdog.observers import Observer #watches filesystem
from watchdog.events import FileSystemEventHandler #handles file creating events

#user file imports
from config.config import AGENT_NAME,LOG_FILE,MONITOR_PATHS
from core.logger import setup_logger, log_alert, log_info
setup_logger() #calls the logger fuction and initializes logging infra

from core.rules_updater import initialize_rules
initialize_rules() #updates the rules repository or downloads it (if doesnt exists)

from detection.yara_engine import initialize_yara, scan_file #initializes yara rules and fuction that scans files against the signature rules
initialize_yara() #calls yara to intialize rules

from detection.baseline_scanner import run_baseline_scan
run_baseline_scan() #runs a scan on agent stratup to ensure there are no malwares to begin with

from detection.execution_scanner import monitor_execution
execution_thread = threading.Thread(target=monitor_execution, daemon=True)
execution_thread.start()

# =========================
# FILE EVENT HANDLER
# =========================

class SentinelHandler(FileSystemEventHandler):

    def on_created(self, event):

        if event.is_directory:
            return

        file_path = event.src_path

        log_info(f"New file detected: {file_path}")

        #print(f"[FILE DETECTED] {file_path}")

        matches= scan_file(file_path)
        if matches:

            alert_msg = f"MALWARE DETECTED: {file_path} | Rule: {matches[0].rule}"

            log_alert(alert_msg)

            print(f"[ALERT] {alert_msg}")
            os.remove(file_path)
            print(f"[POTENTIAL MALWARE {file_path} has been neutralized]")
            log_alert(f"[POTENTIAL MALWARE {file_path} has been neutralized]")

    def on_moved(self, event):

        if event.is_directory:
            return

        file_path = event.dest_path

        log_info(f"File moved/renamed: {file_path}")

        matches = scan_file(file_path)

        if matches:
            alert_msg = f"MALWARE DETECTED: {file_path} | Rule: {matches[0].rule}"
            log_alert(alert_msg)
            print(f"[ALERT] {alert_msg}")
            os.remove(file_path)
            print(f"[POTENTIAL MALWARE {file_path} has been neutralized]")
            log_alert(f"[POTENTIAL MALWARE {file_path} has been neutralized]")


    def on_modified(self, event):

        if event.is_directory:
            return

        file_path = event.src_path

        matches = scan_file(file_path)

        if matches:
            alert_msg = f"MALWARE DETECTED: {file_path} | Rule: {matches[0].rule}"
            log_alert(alert_msg)
            print(f"[ALERT] {alert_msg}")
            os.remove(file_path)
            print(f"[POTENTIAL MALWARE {file_path} has been neutralized]")
            log_alert(f"[POTENTIAL MALWARE {file_path} has been neutralized]")



# =========================
# OBSERVER SETUP
# =========================

observer = Observer()

event_handler = SentinelHandler()

for path in MONITOR_PATHS:

    if os.path.exists(path):

        observer.schedule(event_handler, path, recursive=True)

        log_info(f"Monitoring started on: {path}")

        print(f"[MONITORING] {path}")

observer.start()


# =========================
# KEEP AGENT RUNNING
# =========================

try:

    while True:
        time.sleep(5)

except KeyboardInterrupt:

    observer.stop()

observer.join()
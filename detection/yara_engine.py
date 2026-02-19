import os
import yara

from core.logger import log_info, log_alert

RULES_DIR = "rules"

yara_rules = None


def initialize_yara():

    global yara_rules

    valid_rule_files = {}

    loaded_count = 0
    failed_count = 0

    for root, dirs, files in os.walk(RULES_DIR):

        for file in files:

            if file.endswith(".yar") or file.endswith(".yara"):

                full_path = os.path.join(root, file)

                try:

                    yara.compile(filepath=full_path)

                    valid_rule_files[full_path] = full_path

                    loaded_count += 1

                except Exception as e:

                    failed_count += 1

                    log_info(f"Skipped invalid rule: {file} | Reason: {str(e)}")

    if valid_rule_files:

        yara_rules = yara.compile(filepaths=valid_rule_files)

        log_info(f"Loaded {loaded_count} YARA rules successfully.")
        log_info(f"Skipped {failed_count} incompatible rules.")

        print(f"[+] Loaded {loaded_count} YARA rules.")
        print(f"[!] Skipped {failed_count} incompatible rules.")

    else:

        log_alert("No valid YARA rules found.")

        print("[!] No valid YARA rules found.")


def scan_file(file_path):

    global yara_rules

    if not yara_rules:

        return None

    try:

        matches = yara_rules.match(file_path)

        return matches

    except Exception as e:

        log_alert(f"Scan error on {file_path}: {str(e)}")

        return None
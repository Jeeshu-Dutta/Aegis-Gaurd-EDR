import os
import yara
import subprocess

from core.logger import log_info, log_alert

RULES_DIR = "rules"
REPO_TRACK_FILE = os.path.join(RULES_DIR, "yara_repositories.txt")


def repo_exists(repo_url):
    """
    Check if repo already exists in tracking file
    """
    if not os.path.exists(REPO_TRACK_FILE):
        return False

    with open(REPO_TRACK_FILE, "r") as f:
        repos = [line.strip() for line in f.readlines()]

    return repo_url in repos


def save_repo(repo_url):
    """
    Save repo URL to tracking file
    """
    with open(REPO_TRACK_FILE, "a") as f:
        f.write(repo_url + "\n")


def clone_repo(repo_url):
    """
    Clone repo into rules directory
    """
    try:
        subprocess.run(
            ["git", "clone", repo_url],
            cwd=RULES_DIR,
            check=True
        )
        print(f"[+] Successfully cloned: {repo_url}")
        return True

    except subprocess.CalledProcessError:
        print(f"[!] Failed to clone: {repo_url}")
        return False

yara_rules = None


def initialize_yara():

    preference = input("Do you want to download another git repository for yara rules ? y/n ")
    if(preference=="y"):
        repository_link = input("Please enter the repository HTTPS link here: ").strip().lower()
        if repo_exists(repository_link):
            print("[!] Repository already exists. Skipping clone.")

        else:
            success = clone_repo(repository_link)

            if success:
                save_repo(repository_link)
                print("[+] Repository added to tracking list.")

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
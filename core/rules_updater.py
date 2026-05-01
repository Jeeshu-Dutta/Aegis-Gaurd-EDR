import os
import subprocess

from core.logger import log_info, log_alert

# Official Neo23x0 signature-base repo
RULES_REPO_URL = "https://github.com/Neo23x0/signature-base.git"

# Local paths
RULES_DIR = "rules"
SIGNATURE_BASE_DIR = os.path.join(RULES_DIR, "signature-base")

REPO_TRACK_FILE = os.path.join(RULES_DIR, "yara_repositories.txt")


def run_command(command, cwd=None):
    """
    Runs shell command safely and returns output.
    """
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True
        )
        return result.stdout.strip()

    except subprocess.CalledProcessError as e:
        log_alert(f"Command failed: {' '.join(command)}")
        log_alert(f"Error: {e.stderr.strip()}")
        return None


def ensure_rules_directory():
    """
    Ensures rules directory exists.
    """
    if not os.path.exists(RULES_DIR):
        os.makedirs(RULES_DIR)
        log_info(f"Created rules directory: {RULES_DIR}")


def clone_rules():
    """
    Clone signature-base repository.
    """
    log_info("Signature-base not found. Cloning repository...")

    output = run_command(
        ["git", "clone", RULES_REPO_URL, SIGNATURE_BASE_DIR]
    )

    if output is not None:
        log_info("Signature-base successfully cloned.")
    else:
        log_alert("Failed to clone signature-base.")


def update_rules():
    """
    Update signature-base repository.
    """
    log_info("Updating signature-base rules...")

    output = run_command(
        ["git", "pull"],
        cwd=SIGNATURE_BASE_DIR
    )

    if output is not None:
        log_info("Signature-base successfully updated.")
    else:
        log_alert("Failed to update signature-base.")


def initialize_rules():
    """
    Main entry point: ensures rules exist and are up-to-date.
    """
    ensure_rules_directory()

    if not os.path.exists(SIGNATURE_BASE_DIR):
        clone_rules()
        with open(REPO_TRACK_FILE, "a") as f:
            f.write(RULES_REPO_URL + "\n")

    else:
        update_rules()
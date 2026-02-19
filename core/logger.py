import logging
import os

from config.config import LOG_FILE, AGENT_NAME


def setup_logger():

    # Ensure logs directory exists
    log_dir = os.path.dirname(LOG_FILE)

    if log_dir and not os.path.exists(log_dir):
        os.makedirs(log_dir)

    # Configure logging
    logging.basicConfig(
        filename=LOG_FILE,
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s"
    )

    logging.info(f"{AGENT_NAME} initialized.")

    print(f"[+] {AGENT_NAME} initialized.")


def log_info(message):

    logging.info(message)


def log_alert(message):

    logging.warning(message)
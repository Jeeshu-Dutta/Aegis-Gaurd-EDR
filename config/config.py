# =========================
# CONFIGURATION
# =========================

AGENT_NAME = "Guard Sentinel"

LOG_FILE = "logs/agent.log"

MONITOR_PATHS = [

    # User-controlled space (MOST IMPORTANT)
    "/home",
    "/home/xenor/Downloads"

    # Temporary execution zones (VERY HIGH RISK)
    "/tmp",
    "/var/tmp",
    #"/dev/shm",

    # Executable drop zones
    "/usr/bin",
    "/usr/local/bin",
    "/opt",

    # Persistence locations
    "/etc/systemd/system",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",

    # External devices
    "/media",
    "/mnt"

]

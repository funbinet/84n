#!/usr/bin/env bash
set -euo pipefail

apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl wget git jq sqlite3 unzip zip file \
  iproute2 iputils-ping dnsutils netcat-openbsd nmap \
  whois tcpdump traceroute net-tools procps \
  python3 python3-pip ripgrep \
  && rm -rf /var/lib/apt/lists/*

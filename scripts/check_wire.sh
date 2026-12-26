#!/bin/sh
set -e

nft delete table inet sq_check 2>/dev/null || true
nft add table inet sq_check
nft add chain inet sq_check post '{ type filter hook postrouting priority 0; }'
nft add rule inet sq_check post udp dport 1443 log prefix '"SQ_PKT: "'

dmesg -c > /dev/null 2>&1 || true

/etc/init.d/shadowquic restart
sleep 1

curl -m 5 -s -o /dev/null --socks5-hostname 127.0.0.1:1089 https://www.cloudflare.com

dmesg | grep 'SQ_PKT:' | head -n 10

nft delete table inet sq_check

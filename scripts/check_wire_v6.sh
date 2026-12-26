#!/bin/sh
set -e

nft delete table inet sq_check 2>/dev/null || true
nft add table inet sq_check
nft add chain inet sq_check post '{ type filter hook postrouting priority 0; }'
nft add chain inet sq_check in '{ type filter hook input priority 0; }'
nft add rule inet sq_check post udp dport 1443 log prefix '"SQ_OUT: "'
nft add rule inet sq_check in udp sport 1443 log prefix '"SQ_IN: "'

dmesg -c > /dev/null 2>&1 || true

/etc/init.d/shadowquic restart
sleep 1

curl -m 4 -s -o /dev/null --socks5-hostname 127.0.0.1:1089 https://api.ipify.org || true

dmesg | grep 'SQ_' | head -n 15

nft delete table inet sq_check

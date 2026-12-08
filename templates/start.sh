#!/bin/sh
set -e
nft -f /etc/sing-box/killswitch.nft
exec sing-box run -c /etc/sing-box/config.json

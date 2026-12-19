#!/bin/zsh
set -eu
cd -- "${0:A:h}"
./macos/build.sh
echo '请将 uofg-clash-macos.yaml 导入 Clash Verge 的本地订阅，并命名为「格大 VPN · Mac」。'

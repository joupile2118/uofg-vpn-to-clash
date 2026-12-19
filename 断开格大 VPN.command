#!/bin/zsh
set -eu
cd -- "${0:A:h}"
echo '如需保留境外网络，请先在 Clash Verge 中切回平时使用的订阅。'
exec /usr/bin/python3 -IS macos/manage.py stop "$@"

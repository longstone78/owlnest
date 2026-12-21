#!/bin/sh
# Da lanciare come root sulla macchina di owlnest: avvia la sonda delle porte appena owlnest scrive la richiesta.
set -e
command -v nmap >/dev/null || apt-get install -y nmap
APP=${1:-/opt/owlnest}
cat > /etc/systemd/system/owlnest-sonda.service <<U
[Unit]
Description=owlnest: ricerca delle porte degli switch
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 $APP/tools/sonda_porte.py $APP
TimeoutStartSec=1800
U
cat > /etc/systemd/system/owlnest-sonda.path <<U
[Unit]
Description=owlnest: richiesta di ricerca delle porte
[Path]
PathExists=$APP/data/porte_richiesta.json
Unit=owlnest-sonda.service
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload
systemctl enable --now owlnest-sonda.path

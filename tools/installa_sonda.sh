#!/bin/sh
# Da lanciare come root sulla macchina di owlnest: avvia la sonda delle porte appena owlnest scrive la richiesta.
set -e
command -v nmap >/dev/null || apt-get install -y nmap
command -v traceroute >/dev/null || apt-get install -y traceroute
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
cat > /etc/systemd/system/owlnest-scoperta.service <<U
[Unit]
Description=owlnest: scoperta della rete
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 $APP/tools/scoperta.py $APP
TimeoutStartSec=0
U
cat > /etc/systemd/system/owlnest-scoperta.path <<U
[Unit]
Description=owlnest: richiesta di scoperta della rete
[Path]
PathExists=$APP/data/scoperta_richiesta.json
Unit=owlnest-scoperta.service
[Install]
WantedBy=multi-user.target
U
cat > /etc/systemd/system/owlnest-annunci.service <<U
[Unit]
Description=owlnest: ascolto dei nomi annunciati dai dispositivi
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/bin/python3 $APP/tools/ascolta_annunci.py --file $APP/data/annunci.json
Restart=always
RestartSec=30
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload
systemctl enable --now owlnest-sonda.path owlnest-scoperta.path owlnest-annunci.service

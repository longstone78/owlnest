#!/bin/sh
# owlnest: aggiornamento firmware dell'AP con owut (build su sysupgrade.openwrt.org con gli stessi pacchetti).
# Uso: firmware.sh controlla | aggiorna | stato
# controlla e aggiorna partono in background (owut impiega minuti); stato dice se gira e mostra il registro.
# Installato in /etc/owlnest/ (resta dopo un sysupgrade); l'ACL rpcd di owlnest permette di lanciare solo questo.
LOG=/tmp/owlnest-firmware.log
PID=/tmp/owlnest-firmware.pid
gira() { [ -f "$PID" ] && kill -0 "$(cat "$PID")" 2>/dev/null; }
case "$1" in
controlla|aggiorna)
	if gira; then echo "occupato"; exit 0; fi
	[ "$1" = controlla ] && CMD=check || CMD=upgrade
	echo "fase=$1 inizio=$(date +%s)" > "$LOG"
	# il job non deve tenere aperto lo stdout di rpcd, altrimenti file.exec aspetta la fine (timeout 30 s)
	( owut "$CMD"; echo "fine=$? $(date +%s)" ) </dev/null >> "$LOG" 2>&1 &
	echo $! > "$PID"
	echo "avviato"
	;;
stato)
	gira && echo "in_corso=1" || echo "in_corso=0"
	# la prima riga (fase, inizio) serve sempre, anche quando owut ha scritto molto
	if [ -f "$LOG" ]; then head -n 1 "$LOG"; tail -n +2 "$LOG" | tail -n 60; fi
	;;
*)
	echo "uso: $0 controlla|aggiorna|stato" >&2; exit 2
	;;
esac

#!/bin/sh
# Invia il .env locale al CT 105 e riavvia owlnest. Il .env resta fuori da git.
set -e
cd "$(dirname "$0")/.."
scp -q .env owlnest:/opt/owlnest/.env
ssh owlnest 'chmod 600 /opt/owlnest/.env && cd /opt/owlnest && docker compose up -d --force-recreate 2>&1 | tail -1'

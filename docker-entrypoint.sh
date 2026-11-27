#!/bin/sh
set -eu

: "${DATA_DIR:=/app/data}"
mkdir -p "$DATA_DIR"
chown hosting:hosting "$DATA_DIR"
exec gosu hosting "$@"

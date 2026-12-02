#!/bin/bash
DIR="$(cd "$(dirname "$0")" && pwd)"
APP="$DIR/FTP Sürücü.app"
if [[ ! -d "$APP" ]]; then
    APP="$DIR/dist/FTP Sürücü.app"
fi
open "$APP"

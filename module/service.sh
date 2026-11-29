#!/system/bin/sh
MODDIR="${0%/*}"
CONF="$MODDIR/config.conf"
LOG="$MODDIR/runtime.log"

STOP_STRONGBOX="1"
[ -r "$CONF" ] && . "$CONF"

rm -f /dev/__properties__/.p_* 2>/dev/null

while [ "$(getprop sys.boot_completed)" != "1" ]; do
    sleep 1
done

if [ "$STOP_STRONGBOX" = "1" ]; then
    sleep 3
    stop vendor.keymint-strongbox 2>/dev/null
    sleep 2
    if [ "$(getprop init.svc.vendor.keymint-strongbox 2>/dev/null)" = "running" ]; then
        stop vendor.keymint-strongbox 2>/dev/null
    fi
    svc_state="$(getprop init.svc.vendor.keymint-strongbox 2>/dev/null)"
    printf '[%s] [service] vendor.keymint-strongbox=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "${svc_state:-unknown}" >> "$LOG"
else
    printf '[%s] [service] STOP_STRONGBOX=0, skipped stopping vendor.keymint-strongbox\n' "$(date '+%Y-%m-%d %H:%M:%S')" >> "$LOG"
fi
chmod 644 "$LOG" 2>/dev/null

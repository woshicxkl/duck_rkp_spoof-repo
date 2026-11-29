#!/system/bin/sh
MODDIR="${0%/*}"
CONF="$MODDIR/config.conf"
LOG="$MODDIR/runtime.log"

ENABLED="1"
MFR_MODE="auto"
MANUAL_MFR=""
KEYBOX_PATH="/data/misc/keystore/omk/keybox.xml"
PATCH_MODE="bind_and_mmap"
TARGETS="com.eltavine.duckdetector"

[ -r "$CONF" ] && . "$CONF"

sanitize() { printf '%s' "$1" | tr -d "\r\n'\"\`\$;"; }

case "$1" in
    status)
        printf 'ENABLED=%s\n' "$ENABLED"
        printf 'MFR_MODE=%s\n' "$MFR_MODE"
        printf 'MANUAL_MFR=%s\n' "$MANUAL_MFR"
        printf 'KEYBOX_PATH=%s\n' "$KEYBOX_PATH"
        printf 'PATCH_MODE=%s\n' "$PATCH_MODE"
        printf 'TARGETS=%s\n' "$TARGETS"
        printf 'SYS_MFR=%s\n' "$(getprop ro.product.manufacturer 2>/dev/null)"
        printf 'KB_EXISTS=%s\n' "$([ -f "$KEYBOX_PATH" ] && echo 1 || echo 0)"
        ;;
    save)
        ENABLED="$(sanitize "$2")"; [ "$ENABLED" = "0" ] || ENABLED="1"
        MFR_MODE="$(sanitize "$3")"; [ "$MFR_MODE" = "manual" ] || MFR_MODE="auto"
        MANUAL_MFR="$(sanitize "$4")"
        KEYBOX_PATH="$(sanitize "$5")"; [ -n "$KEYBOX_PATH" ] || KEYBOX_PATH="/data/misc/keystore/omk/keybox.xml"
        PATCH_MODE="$(sanitize "$6")"; [ "$PATCH_MODE" = "mmap_only" ] || PATCH_MODE="bind_and_mmap"
        TARGETS="$(sanitize "$7")"; [ -n "$TARGETS" ] || TARGETS="com.eltavine.duckdetector"
        cat << EOF > "$CONF"
ENABLED='$ENABLED'
MFR_MODE='$MFR_MODE'
MANUAL_MFR='$MANUAL_MFR'
KEYBOX_PATH='$KEYBOX_PATH'
PATCH_MODE='$PATCH_MODE'
TARGETS='$TARGETS'
EOF
        chmod 644 "$CONF"
        if [ "$ENABLED" = "0" ] || [ "$PATCH_MODE" = "mmap_only" ]; then
            rm -f /dev/__properties__/.p_* 2>/dev/null
        fi
        echo "OK"
        ;;
    force_stop)
        for pkg in $(printf '%s' "$TARGETS" | tr ',' ' '); do
            [ -n "$pkg" ] && am force-stop "$pkg" 2>/dev/null
        done
        echo "OK"
        ;;
    clear_log)
        : > "$LOG"
        echo "OK"
        ;;
    log)
        [ -r "$LOG" ] && cat "$LOG" || echo "(暂无运行日志，启动 Duck Detector 后自动记录)"
        ;;
esac

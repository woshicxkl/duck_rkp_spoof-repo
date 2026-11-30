#!/system/bin/sh
MODDIR="${0%/*}"
CONF="$MODDIR/config.conf"
LOG="$MODDIR/runtime.log"

ENABLED="1"
STOP_STRONGBOX="1"
MFR_MODE="auto"
MANUAL_MFR=""
KEYBOX_PATH="/data/misc/keystore/omk/keybox.xml"
PATCH_MODE="bind_and_mmap"
TARGETS="com.eltavine.duckdetector"

[ -r "$CONF" ] && . "$CONF"

sanitize() { printf '%s' "$1" | tr -d "\r\n'\"\`\$;"; }

check_vintf_strongbox() {
    for _base in /odm/etc/vintf /vendor/etc/vintf /system/etc/vintf /system_ext/etc/vintf /product/etc/vintf; do
        [ -d "$_base" ] || continue
        for _f in $(find "$_base" -type f -name '*.xml' 2>/dev/null); do
            case "$_f" in
                *compatibility_matrix*|*framework_matrix*|*device_matrix*) continue ;;
                *manifest*) ;;
                *) continue ;;
            esac
            if grep -qi "strongbox" "$_f" 2>/dev/null; then
                echo "present"
                return
            fi
        done
    done
    echo "hidden"
}

case "$1" in
    status)
        _sb_svc="$(getprop init.svc.vendor.keymint-strongbox 2>/dev/null)"
        _sb_feat="$(pm list features 2>/dev/null | grep -i strongbox | head -n 1)"
        _sb_sm="$(service list 2>/dev/null | grep -i strongbox | head -n 1)"
        _sb_vintf="$(check_vintf_strongbox)"
        _vintf_cnt="$( [ -s "$MODDIR/vintf_patched.list" ] && wc -l < "$MODDIR/vintf_patched.list" | tr -d ' ' || echo 0 )"
        printf 'ENABLED=%s\n' "$ENABLED"
        printf 'STOP_STRONGBOX=%s\n' "$STOP_STRONGBOX"
        printf 'MFR_MODE=%s\n' "$MFR_MODE"
        printf 'MANUAL_MFR=%s\n' "$MANUAL_MFR"
        printf 'KEYBOX_PATH=%s\n' "$KEYBOX_PATH"
        printf 'PATCH_MODE=%s\n' "$PATCH_MODE"
        printf 'TARGETS=%s\n' "$TARGETS"
        printf 'SYS_MFR=%s\n' "$(getprop ro.product.manufacturer 2>/dev/null)"
        printf 'KB_EXISTS=%s\n' "$([ -f "$KEYBOX_PATH" ] && echo 1 || echo 0)"
        printf 'SB_SVC=%s\n' "${_sb_svc:-unknown}"
        printf 'SB_FEAT=%s\n' "$([ -n "$_sb_feat" ] && echo present || echo hidden)"
        printf 'SB_SM=%s\n' "$([ -n "$_sb_sm" ] && echo present || echo hidden)"
        printf 'SB_VINTF=%s\n' "$_sb_vintf"
        printf 'VINTF_CNT=%s\n' "${_vintf_cnt:-0}"
        ;;
    save)
        ENABLED="$(sanitize "$2")"; [ "$ENABLED" = "0" ] || ENABLED="1"
        MFR_MODE="$(sanitize "$3")"; [ "$MFR_MODE" = "manual" ] || MFR_MODE="auto"
        MANUAL_MFR="$(sanitize "$4")"
        KEYBOX_PATH="$(sanitize "$5")"; [ -n "$KEYBOX_PATH" ] || KEYBOX_PATH="/data/misc/keystore/omk/keybox.xml"
        PATCH_MODE="$(sanitize "$6")"; [ "$PATCH_MODE" = "mmap_only" ] || PATCH_MODE="bind_and_mmap"
        TARGETS="$(sanitize "$7")"; [ -n "$TARGETS" ] || TARGETS="com.eltavine.duckdetector"
        STOP_STRONGBOX="$(sanitize "$8")"; [ "$STOP_STRONGBOX" = "0" ] || STOP_STRONGBOX="1"
        cat << EOF > "$CONF"
ENABLED='$ENABLED'
STOP_STRONGBOX='$STOP_STRONGBOX'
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
    stop_sb)
        stop vendor.keymint-strongbox 2>/dev/null
        sleep 1
        _st="$(getprop init.svc.vendor.keymint-strongbox 2>/dev/null)"
        printf '[%s] [webui] stop vendor.keymint-strongbox -> %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "${_st:-unknown}" >> "$LOG"
        echo "OK:${_st:-unknown}"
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

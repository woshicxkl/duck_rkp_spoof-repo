#!/system/bin/sh
OLD_DIR="/data/adb/modules/duck_rkp_spoof"
if [ -f "$OLD_DIR/config.conf" ]; then
    cp -f "$OLD_DIR/config.conf" "$MODPATH/config.conf"
    if ! grep -q '^STOP_STRONGBOX=' "$MODPATH/config.conf" 2>/dev/null; then
        printf "STOP_STRONGBOX='1'\n" >> "$MODPATH/config.conf"
    fi
    chmod 644 "$MODPATH/config.conf"
    ui_print "- Preserved existing config.conf"
else
    cat << 'EOF' > "$MODPATH/config.conf"
ENABLED='1'
STOP_STRONGBOX='1'
MFR_MODE='auto'
MANUAL_MFR=''
KEYBOX_PATH='/data/misc/keystore/omk/keybox.xml'
PATCH_MODE='bind_and_mmap'
TARGETS='com.eltavine.duckdetector'
EOF
    chmod 644 "$MODPATH/config.conf"
fi

rm -f /dev/__properties__/.p_* 2>/dev/null

if [ -d "/data/adb/modules/disable_strongbox" ]; then
    ui_print "- Detected old disable_strongbox module."
    ui_print "- Its StrongBox hide feature is now merged here; please uninstall/disable disable_strongbox before rebooting."
fi

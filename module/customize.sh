#!/system/bin/sh
OLD_DIR="/data/adb/modules/duck_rkp_spoof"
if [ -f "$OLD_DIR/config.conf" ]; then
    cp -f "$OLD_DIR/config.conf" "$MODPATH/config.conf"
    chmod 644 "$MODPATH/config.conf"
    ui_print "- Preserved existing config.conf"
else
    cat << 'EOF' > "$MODPATH/config.conf"
ENABLED='1'
MFR_MODE='auto'
MANUAL_MFR=''
KEYBOX_PATH='/data/misc/keystore/omk/keybox.xml'
PATCH_MODE='bind_and_mmap'
TARGETS='com.eltavine.duckdetector'
EOF
    chmod 644 "$MODPATH/config.conf"
fi

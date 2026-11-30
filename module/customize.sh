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

# Preserve previously stripped VINTF overlays when re-flashing v2.2+ over v2.2+
if [ -d "$OLD_DIR/vintf_backups" ]; then
    mkdir -p "$MODPATH/vintf_backups"
    cp -af "$OLD_DIR/vintf_backups/." "$MODPATH/vintf_backups/" 2>/dev/null
    for _rel in $(cd "$OLD_DIR/system" 2>/dev/null && find . -path '*/etc/vintf/*' -name '*.xml' 2>/dev/null); do
        _clean_rel="${_rel#./}"
        _dst_dir="$MODPATH/system/$(dirname "$_clean_rel")"
        mkdir -p "$_dst_dir"
        cp -f "$OLD_DIR/system/$_clean_rel" "$MODPATH/system/$_clean_rel"
        chmod 644 "$MODPATH/system/$_clean_rel"
    done
fi

strip_vintf_xml() {
    awk '
function strip_tag_with_sb(s, tag,    out, lo, open_tag, close_tag, p, q, blk, cend) {
    open_tag = "<" tag
    close_tag = "</" tag ">"
    out = ""
    while (1) {
        lo = tolower(s)
        p = index(lo, open_tag)
        if (p == 0) {
            out = out s
            break
        }
        # Ensure next char is > or whitespace
        ch = substr(lo, p + length(open_tag), 1)
        if (ch != ">" && ch != " " && ch != "\t" && ch != "\n" && ch != "\r") {
            out = out substr(s, 1, p + length(open_tag) - 1)
            s = substr(s, p + length(open_tag))
            continue
        }
        q = index(substr(lo, p), close_tag)
        if (q == 0) {
            out = out s
            break
        }
        cend = p + q - 1 + length(close_tag)
        blk = substr(s, p, cend - p)
        if (index(tolower(blk), "strongbox") > 0) {
            out = out substr(s, 1, p - 1)
        } else {
            out = out substr(s, 1, cend - 1)
        }
        s = substr(s, cend)
    }
    return out
}

function strip_empty_interfaces(s,    out, lo, p, q, blk, cend) {
    out = ""
    while (1) {
        lo = tolower(s)
        p = index(lo, "<interface")
        if (p == 0) {
            out = out s
            break
        }
        ch = substr(lo, p + 10, 1)
        if (ch != ">" && ch != " " && ch != "\t" && ch != "\n" && ch != "\r") {
            out = out substr(s, 1, p + 9)
            s = substr(s, p + 10)
            continue
        }
        q = index(substr(lo, p), "</interface>")
        if (q == 0) {
            out = out s
            break
        }
        cend = p + q - 1 + 12
        blk = substr(s, p, cend - p)
        if (index(tolower(blk), "<instance") == 0) {
            out = out substr(s, 1, p - 1)
        } else {
            out = out substr(s, 1, cend - 1)
        }
        s = substr(s, cend)
    }
    return out
}

function strip_sb_comments(s,    out, p, q, cend, blk) {
    out = ""
    while (1) {
        p = index(s, "<!--")
        if (p == 0) {
            out = out s
            break
        }
        q = index(substr(s, p), "-->")
        if (q == 0) {
            out = out s
            break
        }
        cend = p + q - 1 + 3
        blk = substr(s, p, cend - p)
        if (index(tolower(blk), "strongbox") > 0) {
            out = out substr(s, 1, p - 1)
        } else {
            out = out substr(s, 1, cend - 1)
        }
        s = substr(s, cend)
    }
    return out
}

function hal_name_has_sb(blk,    lo, p, q, ntxt) {
    lo = tolower(blk)
    p = index(lo, "<name")
    if (p == 0) return 0
    q = index(substr(lo, p), "</name>")
    if (q == 0) return 0
    ntxt = substr(lo, p, q + 6)
    return (index(ntxt, "strongbox") > 0)
}

{ doc = doc $0 "\n" }
END {
    doc = strip_sb_comments(doc)
    out = ""
    s = doc
    while (1) {
        lo = tolower(s)
        p = index(lo, "<hal")
        if (p == 0) {
            out = out s
            break
        }
        ch = substr(lo, p + 4, 1)
        if (ch != ">" && ch != " " && ch != "\t" && ch != "\n" && ch != "\r") {
            out = out substr(s, 1, p + 3)
            s = substr(s, p + 4)
            continue
        }
        q = index(substr(lo, p), "</hal>")
        if (q == 0) {
            out = out s
            break
        }
        cend = p + q - 1 + 6
        blk = substr(s, p, cend - p)
        if (index(tolower(blk), "strongbox") == 0) {
            out = out substr(s, 1, cend - 1)
        } else {
            out = out substr(s, 1, p - 1)
            if (!hal_name_has_sb(blk)) {
                blk = strip_tag_with_sb(blk, "fqname")
                blk = strip_tag_with_sb(blk, "instance")
                blk = strip_empty_interfaces(blk)
                blo = tolower(blk)
                if (index(blo, "<fqname") > 0 || index(blo, "<interface") > 0) {
                    out = out blk
                }
            }
        }
        s = substr(s, cend)
    }
    # Collapse excessive blank lines
    gsub(/\n[ \t]*\n([ \t]*\n)+/, "\n\n", out)
    printf "%s", out
}
' "$1" > "$2"
}

VINTF_LIST="$MODPATH/vintf_patched.list"
[ -f "$OLD_DIR/vintf_patched.list" ] && cp -f "$OLD_DIR/vintf_patched.list" "$VINTF_LIST" || : > "$VINTF_LIST"

VINTF_COUNT=0
for _base in /odm/etc/vintf /vendor/etc/vintf /system/etc/vintf /system_ext/etc/vintf /product/etc/vintf; do
    [ -d "$_base" ] || continue
    for _f in $(find "$_base" -type f -name '*.xml' 2>/dev/null); do
        case "$_f" in
            *compatibility_matrix*|*framework_matrix*|*device_matrix*) continue ;;
            *manifest*) ;;
            *) continue ;;
        esac
        grep -qi "strongbox" "$_f" 2>/dev/null || continue

        case "$_f" in
            /system/*) _dst="$MODPATH$_f" ;;
            *) _dst="$MODPATH/system$_f" ;;
        esac
        _bak="$MODPATH/vintf_backups$_f"
        _tmp="$MODPATH/.vintf_tmp.xml"

        mkdir -p "$(dirname "$_dst")" "$(dirname "$_bak")"
        [ -f "$_bak" ] || cp -f "$_f" "$_bak"

        if strip_vintf_xml "$_f" "$_tmp" && \
           grep -qi '<manifest' "$_tmp" && \
           grep -qi '</manifest>' "$_tmp" && \
           ! grep -qi 'strongbox' "$_tmp"; then
            mv -f "$_tmp" "$_dst"
            chmod 644 "$_dst"
            if ! grep -Fxq "$_f" "$VINTF_LIST" 2>/dev/null; then
                printf '%s\n' "$_f" >> "$VINTF_LIST"
            fi
            VINTF_COUNT=$((VINTF_COUNT + 1))
            ui_print "- Stripped StrongBox from VINTF: $_f"
        else
            rm -f "$_tmp"
            ui_print "! Warning: could not safely strip StrongBox from $_f"
        fi
    done
done

if [ "$VINTF_COUNT" -eq 0 ]; then
    if [ -s "$VINTF_LIST" ]; then
        ui_print "- Preserved existing VINTF StrongBox overlays from previous install"
    else
        ui_print "- No live StrongBox VINTF manifest entries found to strip"
    fi
fi
chmod 644 "$VINTF_LIST" 2>/dev/null

if [ -d "/data/adb/modules/disable_strongbox" ]; then
    ui_print "- Detected old disable_strongbox module."
    ui_print "- Its StrongBox hide feature is merged here; please uninstall/disable disable_strongbox."
fi

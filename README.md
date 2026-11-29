# duck_rkp_spoof v2.0 (All-in-One)

Unified Zygisk + ODM module combining:
1. StrongBox feature XML hiding (`/odm/etc/permissions/android.hardware.hardware_keystore.jc-strongbox-keymint.nxp.xml`) and boot-time `stop vendor.keymint-strongbox`.
2. Per-app Zygisk RKP manufacturer alignment (`com.eltavine.duckdetector` by default) using post-specialize private bind-mount + `MAP_FIXED` + JNI `Build` sync so `libc`, `Reflection`, `getprop`, and raw `/dev/__properties__` scans all agree while the system globally stays stock `Xiaomi`.

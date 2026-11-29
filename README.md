# duck_rkp_spoof v2.1 (All-in-One)

Unified Zygisk + ODM module combining:
1. StrongBox feature XML hiding (`/odm/etc/permissions/android.hardware.hardware_keystore.jc-strongbox-keymint.nxp.xml`) and boot-time `stop vendor.keymint-strongbox`.
2. Per-app Zygisk RKP manufacturer alignment (`com.eltavine.duckdetector` by default) using safe live-VMA discovery in `postAppSpecialize`, post-specialize private bind-mount for `u:object_r:build_prop:s0`, thread-safe CoW fallback, and JNI `Build` sync.

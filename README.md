# duck_rkp_spoof v2.2 (All-in-One)

Unified Zygisk + ODM/VINTF module combining:
1. Full 4-way StrongBox hiding: permission XML override, automatic install-time VINTF manifest stripping (preserving all non-StrongBox HALs like TEE `default`), and boot-time `stop vendor.keymint-strongbox`.
2. Per-app Zygisk RKP manufacturer alignment (`com.eltavine.duckdetector` by default) with automatic zero-touch bypass when the active RKP keybox already matches the stock system manufacturer.

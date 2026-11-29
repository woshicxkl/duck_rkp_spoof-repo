# duck_rkp_spoof

Per-app Zygisk module that aligns `ro.product.manufacturer` and `android.os.Build.MANUFACTURER(_FOR_ATTESTATION)` with the active RKP keybox (`map[3]`) only for specified target packages (default: `com.eltavine.duckdetector`), while keeping the system manufacturer stock globally.

## Cloud Build via GitHub Actions

1. Extract this archive into the root of a new GitHub repository (make sure the hidden `.github/workflows/build.yml` file is included).
2. Push to GitHub or trigger **Actions -> Build duck_rkp_spoof (arm64-v8a) -> Run workflow**.
3. Download `duck_rkp_spoof-v1.0-arm64.zip` from **Artifacts** and flash it in your Root manager (Zygisk required).

# ScalerProbe

iOS 27.0.1 / 27.2 `AppleM2ScalerCSCDriver` IOSurface region-validation probe.

Main probes:

- **LZBITMAP leak (CVE-2026-113910)** — creates a crafted `com.apple.decmpfs`
  file (type 13, LZBITMAP, copy period 0), sets `UF_COMPRESSED`, and page-ins
  16 x 64 KiB chunks. On iOS 27.0.1 the kernel decoder copies uninitialized
  page-pool memory into the file mapping; the app writes it to
  `Documents/lzbitmap_leak.bin` and logs pointer-looking qwords. Fixed in 27.2.
- **Run safe test** — one valid 64x64 -> 32x32 transform. Confirms the
  `IOSurfaceAccelerator` path works and returns a status.
- **Run full matrix** — crop-rectangle y offsets and compressed/tile plane
  offsets that the 27.3 `validateCompressedTileBuffers` / `validateBufferRegions`
  checks reject.

Before every transform the current case is written to
`Documents/last_case.txt`. After a panic/reboot, reopen the app or use
Files > On My iPhone > ScalerProbe to read it.

## Build without a Mac (GitHub Actions)

1. Create a GitHub repository with this directory as its root.
2. Push it. The included workflow builds an unsigned `ScalerProbe.ipa` artifact.
3. Download the artifact from the Actions run.
4. On Windows, install Sideloadly (https://sideloadly.io), connect the iPhone,
   drag `ScalerProbe.ipa` in, sign with your Apple ID, and install.
5. On the iPhone: Settings > Privacy & Security > Developer Mode > On, reboot,
   then trust the developer profile under Settings > General > VPN & Device Management.

## Build with a Mac

```bash
brew install xcodegen
xcodegen generate
open ScalerProbe.xcodeproj
```

Select your team, connect the iPhone, and Run. Or build from the command line:

```bash
xcodebuild -project ScalerProbe.xcodeproj -scheme ScalerProbe \
  -sdk iphoneos -configuration Release -derivedDataPath build \
  DEVELOPMENT_TEAM=<TEAM_ID> build
```

## Monitor from Windows

With `pymobiledevice3` installed:

```powershell
pymobiledevice3 usbmux list
pymobiledevice3 syslog live
pymobiledevice3 crash list
pymobiledevice3 crash pull --dest .
```

Filter syslog for `[case]` or the app name. If the device panics, pull the panic
log and check for `AppleM2ScalerCSCDriver`, `validateCompressedTileBuffers`, or
`validateBufferRegions`.

## Test order

1. Run safe test. Confirm `run_scaler_probe(0) = 0`.
2. Run full matrix. The first crop cases are sequential; `last_case.txt` tells
   you the last completed case.
3. If the device panics, reboot, reopen the app, and read `last_case.txt`.
4. If no panic, the crop layout guesses may not match; move to the compressed
   plane cases and adjust `IOSurfaceAddressFormat` / `IOSurfaceCompressionType`
   spellings in `Sources/scaler_trigger.mm`.

Only run this on a device you own.

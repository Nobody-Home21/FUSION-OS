# FUSION OS Boot Splash

The production boot path now uses the FUSION OS splash and an eight-frame, three-block indeterminate loading animation inspired by the classic early-2000s boot indicator. The artwork is based on the new FUSION OS ecosystem logo and slogan and has been adapted into an original boot-safe composition for the EFI/kernel boot path.

## Runtime behavior

- The immutable splash is loaded from `EFI\DEFENDER\FusionSplash.dfs` before UEFI boot services are exited.
- The kernel renders the 1024x768 splash with aspect-preserving containment, so 4:3, 16:9, and ultrawide framebuffers retain the complete logo, title, and subtitle against a dark background.
- Three glossy blue blocks traverse the loading frame in eight deterministic positions and loop while boot work continues.
- Boot percentage and stage information remain available on the debug port.
- `Esc` or `F2` toggles an on-screen diagnostic overlay. `F8` requests recovery and opens the same overlay.
- The static image is drawn once; only the loading frame and optional diagnostic overlay are redrawn during normal boot.

## Production asset contract

`assets/boot/FusionSplash.dfs` uses the existing `DFSIMG01` format:

- Version: 1
- Header size: 32 bytes
- Canvas: 1024 x 768
- Pixel format: RGB565
- Pixel payload: 1,572,864 bytes

`Build-FirstBoot.ps1` verifies the SHA-256 checksum and all format, geometry, and payload-length fields before staging the asset into the EFI system partition.

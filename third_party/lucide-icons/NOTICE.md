# Lucide icon attribution

DefenderOS v0.42 incorporates a curated, source-pinned subset of Lucide 1.25.0.

- Upstream project: `lucide-icons/lucide`
- Upstream release: `1.25.0`
- Primary license: ISC
- Feather-derived selected icons: additionally MIT
- Runtime integration: SVG geometry is compiled at build-development time into
  allocation-free 2-bit alpha masks at 16x16 and 32x32 pixels.
- No JavaScript package, icon font, SVG parser, or network fetch is present in
  the DefenderOS runtime.

The complete selected-file inventory and SHA-256 hashes are in `MANIFEST.json`.
The generated runtime atlas is `src/Defender.Kernel/DefenderIconAtlas.Generated.cs`.
Regenerate it with `tools/generate_defender_icon_atlas.py`.

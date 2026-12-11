# RANWeave branding assets

Owner-supplied, programmatically generated vector artwork. These files are the
source of truth for the README, documentation, project pages and presentations.

| Asset | File | Format / size | Use |
|---|---|---|---|
| Horizontal banner (vector) | `ranweave-banner.svg` | SVG, 2400 × 700 viewBox | Official README banner and wide layouts |
| Horizontal banner (raster) | `ranweave-banner.png` | PNG, 2400 × 700, RGBA | Wide layouts without SVG support |
| Square logo (vector) | `ranweave-logo.svg` | SVG, 1024 × 1024 viewBox | Project introduction and square brand placements |
| Square logo (raster) | `ranweave-logo.png` | PNG, 1024 × 1024, RGBA | Square placements without SVG support |

## Usage

- The root `README.md` uses `docs/assets/branding/ranweave-banner.svg` as the
  official horizontal banner and `docs/assets/branding/ranweave-logo.svg` as
  the square project logo.
- Prefer the SVG files. Use the PNG files only where SVG is not supported.
- Reference repository-relative paths. Do not hotlink from `reports/` and do not
  use fixed `raw.githubusercontent.com` branch URLs.
- Preserve the aspect ratio and the transparent background. Do not stretch,
  crop, recolor or convert the artwork into a different composition.

## Design and preservation

- The four assets were generated from one programmatic vector design so that the
  PNG and SVG forms stay visually consistent.
- The SVGs contain only local vector geometry, gradients and text; they include
  no scripts, event handlers or external references.
- Keep owner-approved bytes byte-identical. Do not regenerate or replace the
  artwork.
- Branding files are documentation resources only; they are not part of any
  CMake target or runtime installation and do not imply a GUI, packaging system
  or physical RF capability.

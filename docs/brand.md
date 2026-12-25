# BeaconMCP identity

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../src/beaconmcp/assets/wordmark-dark.svg">
  <img src="../src/beaconmcp/assets/wordmark-light.svg" width="300" height="50" alt="BeaconMCP">
</picture>

The dot sits inside the lower curve of a **B**. The open left side lets the
signal travel out. At 16 pixels the unframed dot is three pixels wide, with
a 1.5 pixel gap around it. The slant of the **e** echoes the beam in the
symbol. Both shapes remain distinct in a single color.

## Choose a file

The suffix names the **background**. The SVGs use paths and simple shapes
and need no installed font. The monochrome versions use `currentColor` when
inlined and default to black as standalone images.

| Placement | Symbol | Horizontal logo |
| --- | --- | --- |
| Light background | [SVG](../src/beaconmcp/assets/mark-light.svg) | [SVG](../src/beaconmcp/assets/wordmark-light.svg) · [PNG](brand/wordmark-light.png) |
| Dark background | [SVG](../src/beaconmcp/assets/mark-dark.svg) | [SVG](../src/beaconmcp/assets/wordmark-dark.svg) · [PNG](brand/wordmark-dark.png) |
| Single color | [SVG](../src/beaconmcp/assets/mark.svg) | [SVG](../src/beaconmcp/assets/wordmark-mono.svg) |

Use the [favicon](../src/beaconmcp/assets/favicon.svg) in tabs.
[16 px](../src/beaconmcp/assets/favicon-16.png) and
[32 px](../src/beaconmcp/assets/favicon-32.png) PNGs cover raster clients.
For launchers, use the [180 px touch icon](../src/beaconmcp/assets/apple-touch-icon.png)
or [512 px square PNG](brand/icon.png). The MCP server embeds the equivalent
[512 px WebP](../src/beaconmcp/assets/logo.webp) in its initialization response.

## Placement

- Use the square mark at 16 px or larger. Keep the horizontal logo at 6:1
  and at least 120 × 20 px. Prefer 156 × 26 px or larger for navigation.
- Leave a gap of at least one dot diameter around the visible outline.
  For example, allow 6 px around a 32 px symbol. The framed icons already
  include their own padding.
- Keep the dot and the space around it intact. Use a solid background.
  Reserve red, amber and green for operational states.
- Use `alt="BeaconMCP"` when the logo identifies the product. Use empty
  alternative text or `aria-hidden="true"` when the same name is adjacent.
  In text, write **BeaconMCP**. The lettering is drawn directly in the SVG.

## Colors

| Application | Foreground | Background | Contrast |
| --- | --- | --- | --- |
| Light mark and reversed favicon | Cobalt `#304FE4` | White `#FFFFFF` | 6.24:1 |
| Dark mark | Periwinkle `#91A8FF` | Ink `#101726` | 7.89:1 |
| Lettering and dot | Ink `#101726` | White `#FFFFFF` | 17.91:1 |

On a dark background, reverse the lettering and dot to white. Keep the
mark static so it cannot be mistaken for a connection or health indicator.

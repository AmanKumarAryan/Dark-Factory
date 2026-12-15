---
name: offline-ui-craft
description: Builds cohesive, high-contrast, responsive single-file offline web consoles and dashboards strictly compliant with no-network Content-Security-Policy headers and XSS-safe DOM rendering.
---

# Offline Web UI Engineering Craft

Use this skill whenever implementing a self-contained browser UI served directly from an offline service (`CSP: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'`).

## 1. Visual System & Anti-Wireframe Standard
- **Never render unstyled browser defaults.** Plain white background pages with default OS `<input>`, `<button>`, `<select>`, unaligned `1px` borders, or plain unstyled row text fail presentation quality.
- Define a unified CSS custom-property theme at `:root`:
  - **Obsidian Slate Console (default recommendation):** `#0B1120` deep canvas, `#111827` primary container surface, `#1E293B` elevated card surface, `#334155` crisp `1px` structural borders, `#F8FAFC` primary ink, `#94A3B8` muted secondary labels, `#38BDF8` accent interactive sky blue, `#F43F5E` critical alert crimson, `#F59E0B` warning amber, `#10B981` healthy emerald.
  - Ensure all foreground/background pairs preserve WCAG AA contrast (`>= 4.5:1` for text).
- Typography: clean sans-serif stack (`system-ui, -apple-system, sans-serif`) paired with `ui-monospace, SFMono-Regular, Menlo, monospace` and `font-variant-numeric: tabular-nums` on every metric counter, numeric column, and code identifier.
- Zero external assets: **no** Google Fonts, **no** external CDN CSS/JS, **no** remote images. Inline minimal crisp `<svg>` icons cleanly when helpful.

## 2. Layout Architecture & Hierarchy
1. **Top Command Header & Control Bar:**
   - Wrap the application title, subtle inline status pill/dot, token/auth input, action buttons, and filter dropdowns inside a clean elevated top bar card with consistent vertical alignment (`display: flex; flex-wrap: wrap; align-items: center; gap: 0.75rem`).
   - Give every `<input>`, `<button>`, and `<select>` explicit height (`>= 38px`), balanced horizontal padding (`0.5rem 0.9rem`), `border-radius: 8px`, subtle borders, hover states, and clear `:focus-visible` outline rings. Style primary actions with solid accent fill and secondary refresh actions cleanly distinct from primary CTAs.
2. **Balanced Non-Wrapping Summary KPI Strip:**
   - Render top-level summary cards in an evenly balanced desktop grid (`grid-template-columns: repeat(auto-fit, minmax(0, 1fr))` on viewports `>= 720px`) so all KPI cards sit aligned on **one horizontal row**—never leave an orphaned final summary card wrapped onto a second row on `1280px` desktop!
   - Fall back cleanly to a 2-column grid on mobile viewports (`@media (max-width: 720px)`).
   - Inside each card: compact uppercase muted label (`0.72rem`, letter-spaced), bold `1.5rem` tabular counter, and subtle left/top accent highlight when critical alerts are active (`> 0`).
3. **Structured Data Table / Grid:**
   - Always render an explicit **styled header row** (`display: grid` aligned identically to row cells, or semantic `<table><thead>`) directly above data rows with uppercase muted column titles (`Package`, `Version`, `Due`, `Status`, etc., per the active contract).
   - Add crisp `1px` row dividers, generous cell padding (`0.65rem 0.9rem`), subtle alternating/hover row highlight, monospace pill styling on version identifiers, and responsive horizontal scroll or stacked card adaptation below `640px` so **`document.documentElement.scrollWidth <= window.innerWidth`** always holds on `375px` mobile and `1280px` desktop!
4. **Semantic Color Status Pills:**
   - Render row state indicators inside real styled pill badges (`display: inline-flex; align-items: center; padding: 0.2rem 0.65rem; border-radius: 9999px; font-size: 0.75rem; font-weight: 600`) with **visibly distinct color palettes** across states:
     - Highest-severity / urgent state: tinted crimson surface (`rgba(244, 63, 94, 0.16)`), crimson border (`rgba(244, 63, 94, 0.45)`), bright rose text (`#FDA4AF` on dark / `#9F1239` on light).
     - Escalated / overdue state: tinted amber surface (`rgba(245, 158, 11, 0.16)`), amber border (`rgba(245, 158, 11, 0.45)`), warm amber text (`#FCD34D` on dark / `#92400E` on light).
     - Normal active / neutral state: tinted sky/slate surface (`rgba(56, 189, 248, 0.14)`), subtle blue/slate border, crisp readable label.

## 3. State UX, XSS Safety & Contract Fidelity
- Keep every required contract selector (`data-testid`, element tag, visibility before authentication, order of rendered items) exact and intact.
- Show crisp **pre-auth prompt card**, non-jarring **loading state**, high-contrast **`role="alert"` error banner** on invalid credentials/HTTP errors (hiding protected fleet panels cleanly), and clear **empty-list message** when a filter yields zero rows.
- Populate all dynamic values exclusively via `element.textContent` and `document.createElement`—never construct HTML fragments via `innerHTML` with API data.
- Ignore stale concurrent fetch completions via an incrementing request sequence token.

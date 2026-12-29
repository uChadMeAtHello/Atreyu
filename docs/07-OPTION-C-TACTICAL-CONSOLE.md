# Phase 7 Reference: Option C Tactical Operator Console SPA

## 1. *Plains & Burnished Relic* Hardware Design System (`DELIV-7.1`)
* **Offline Typography:** Bundles `@fontsource/ibm-plex-sans` and `@fontsource/ibm-plex-mono` `.woff2` files directly into `internal/webui/dist/assets/`, making zero outbound requests to Google Fonts or third-party CDNs.
* **Strict CSP & Self-XSS Immunity:** Uses zero `dangerouslySetInnerHTML` calls and zero inline DOM `style` attributes, satisfying `script-src 'self'; style-src 'self'; font-src 'self'` while rendering captured target HTML/JS safely inside `<pre>` and hex views.

## 2. Option C Hybrid Workbench & Fullscreen Dual-Graph (`DELIV-7.2`)
* **3-Pane Workbench:** Goals/Exploration DAG + Root-Cause Finding Cases & `/btw` Co-Pilot + Tabbed Live Inspector (SSE Stream, Worker Runs, Raw HTTP Proof, Mini DAG).
* **`G` Hotkey Fullscreen Dual-Graph:** High-DPI HTML5 `<canvas>` pan/zoom network joining Global Assets to Exploration Nodes via dashed bronze Anchor bridges with a slide-over Node Inspector drawer and `Ctrl+K` Command Palette.

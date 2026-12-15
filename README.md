<div align="center">
  <img src="assets/logo.svg" alt="ExamGuard Logo" width="84" height="84" />
  <h1>ExamGuard</h1>
  <p>
    <strong>Client-side copy-extension detector, inspect blocker, and session integrity monitor.</strong>
  </p>
  <p>
    <a href="https://garvitofficial.github.io/whoCheating/">Live Demo</a>
    &nbsp;&middot;&nbsp;
    <a href="#what-it-detects">What It Detects</a>
    &nbsp;&middot;&nbsp;
    <a href="#local-development">Local Setup</a>
  </p>
</div>

---

## Overview

**ExamGuard** is a zero-dependency, static web application built to demonstrate and test how browser-based exams can detect copy-enabling extensions (*Enable Copy*, *Simple Allow Copy*, *SuperCopy*, *Absolute Enable Right Click & Copy*, etc.), block right-click and DevTools shortcuts, and log tab-switching or focus-loss behavior in real time.

It runs completely in the browser and is hosted on **GitHub Pages**:
> **Live Site:** https://garvitofficial.github.io/whoCheating/

---

## What It Detects & Blocks

| Category | Mechanism | What Gets Logged |
| :--- | :--- | :--- |
| **CSS & `user-select` Guard** | Hidden canary (`#integrity-canary`) + `#protected-zone` with `user-select: none` | Flags when computed `user-select` becomes `text` / `auto` or when an extension injects `!important` CSS rules |
| **Native API Integrity** | `Function.prototype.toString` inspection + global `on*` checks | Flags non-native hooks on `addEventListener`, `preventDefault`, `stopPropagation`, `getSelection`, `execCommand`, or `clipboard` |
| **DOM & Extension Injection** | `MutationObserver` + `performance.getEntriesByType('resource')` | Names the exact injected `<style>`, `<script>`, `<link>`, inline `on*` attribute, or `chrome-extension://` resource |
| **Right-Click & Copy Guard** | Capture-phase `contextmenu`, `copy`, `cut`, `paste`, `selectstart` listeners | Blocks and counts attempts; detects if an extension stripped `preventDefault()` or bypassed selection |
| **Inspect & DevTools Guard** | Shortcut blocker (`F12`, `Ctrl/Cmd+Shift+I/J/C/K`, `Ctrl/Cmd+U/S/P`) + viewport/console probe | Blocks inspect shortcuts and flags when DevTools is open |
| **Tab Switch & Focus** | `visibilitychange`, `window.blur`, and `navigator.webdriver` | Tracks exact tab-switch count, last-away timestamp, window blurs, and automation flags |

---

## Project Structure

```text
whoCheating/
├── assets/
│   └── logo.svg       # Brand mark & favicon
├── index.html         # Structured telemetry dashboard & protected exam zone
├── styles.css         # Minimal dark UI (Zinc/Obsidian palette)
├── detector.js        # Detection engine, input blockers & JSON report exporter
├── .nojekyll          # Disables Jekyll processing on GitHub Pages
└── README.md
```

---

## Local Development

No build step or package installation is required:

```bash
git clone https://github.com/GarvitOfficial/whoCheating.git
cd whoCheating
python3 -m http.server 8765
```

Then open `http://localhost:8765` in your browser.

---

## Exporting Reports

Click **Export JSON** in the top bar to download a structured report containing:
- `integrityScore`
- `counts` (`tabSwitches`, `windowBlurs`, `rightClicks`, `shortcutsBlocked`, `copyAttempts`, `selectionBypasses`, `tamperDetections`)
- `namedArtifacts` (exact DOM nodes and extension URLs detected)
- `events` (timestamped telemetry log)

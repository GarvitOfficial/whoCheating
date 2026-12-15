(() => {
  'use strict';

  const STATE = {
    score: 100,
    events: [],
    activeFilter: 'all',
    seenKeys: new Map(),
    devtoolsOpen: false,
    toastTimer: null,
    counts: {
      tabSwitches: 0,
      windowBlurs: 0,
      rightClicks: 0,
      shortcutsBlocked: 0,
      copyAttempts: 0,
      selectionBypasses: 0,
      tamperDetections: 0,
    },
    namedArtifacts: new Set(),
  };

  const SEVERITY_PENALTY = {
    critical: 25,
    high: 15,
    medium: 7,
    info: 0,
  };

  const DOM = {
    canary: document.getElementById('integrity-canary'),
    protectedZone: document.getElementById('protected-zone'),
    protectedCanvas: document.getElementById('protected-canvas'),
    toast: document.getElementById('block-toast'),
    toastMsg: document.getElementById('block-toast-msg'),
    devtoolsBanner: document.getElementById('devtools-banner'),
    threatBadge: document.getElementById('threat-badge'),
    integrityScore: document.getElementById('integrity-score'),
    eventLog: document.getElementById('event-log'),
    rescanBtn: document.getElementById('rescan-btn'),
    exportBtn: document.getElementById('export-btn'),
    clearBtn: document.getElementById('clear-btn'),
    envSummary: document.getElementById('env-summary'),

    // KPI strip
    countTabSwitch: document.getElementById('count-tab-switch'),
    subTabSwitch: document.getElementById('sub-tab-switch'),
    countWindowBlur: document.getElementById('count-window-blur'),
    countRightClick: document.getElementById('count-right-click'),
    countShortcuts: document.getElementById('count-shortcuts'),
    subDevtools: document.getElementById('sub-devtools'),
    countCopy: document.getElementById('count-copy'),
    countTamper: document.getElementById('count-tamper'),

    // Section key-value details
    kvCanarySelect: document.getElementById('kv-canary-select'),
    kvZoneSelect: document.getElementById('kv-zone-select'),
    apiIntegrityList: document.getElementById('api-integrity-list'),
    namedArtifactsBox: document.getElementById('named-artifacts-box'),
    kvTabSwitches: document.getElementById('kv-tab-switches'),
    kvWindowBlurs: document.getElementById('kv-window-blurs'),
    kvWebdriver: document.getElementById('kv-webdriver'),
    kvRightClicks: document.getElementById('kv-right-clicks'),
    kvCopyAttempts: document.getElementById('kv-copy-attempts'),
    kvSelectionBypasses: document.getElementById('kv-selection-bypasses'),
    kvDevtoolsState: document.getElementById('kv-devtools-state'),
    kvShortcutsBlocked: document.getElementById('kv-shortcuts-blocked'),
  };

  function nowTime() {
    return new Date().toLocaleTimeString([], {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  }

  function showToast(message) {
    DOM.toastMsg.textContent = message;
    DOM.toast.hidden = false;
    clearTimeout(STATE.toastTimer);
    STATE.toastTimer = setTimeout(() => {
      DOM.toast.hidden = true;
    }, 2500);
  }

  function setModuleStatus(moduleKey, level, chipText, detailText) {
    const card = document.querySelector(`.module-card[data-module="${moduleKey}"]`);
    const chip = document.getElementById(`status-${moduleKey}`);
    const detail = document.getElementById(`detail-${moduleKey}`);
    if (!card || !chip || !detail) return;

    card.classList.remove('alert', 'warn');
    chip.classList.remove('ok', 'warn', 'danger');

    if (level === 'danger') {
      card.classList.add('alert');
      chip.classList.add('danger');
    } else if (level === 'warn') {
      card.classList.add('warn');
      chip.classList.add('warn');
    } else {
      chip.classList.add('ok');
    }

    chip.textContent = chipText;
    detail.textContent = detailText;
  }

  function setKpiValue(el, value, critical = false) {
    if (!el) return;
    el.textContent = String(value);
    el.classList.remove('has-alerts', 'has-critical');
    if (value > 0) {
      el.classList.add(critical ? 'has-critical' : 'has-alerts');
    }
  }

  function updateCountersUI() {
    const c = STATE.counts;
    setKpiValue(DOM.countTabSwitch, c.tabSwitches, c.tabSwitches >= 3);
    setKpiValue(DOM.countWindowBlur, c.windowBlurs, false);
    setKpiValue(DOM.countRightClick, c.rightClicks, false);
    setKpiValue(DOM.countShortcuts, c.shortcutsBlocked, STATE.devtoolsOpen);
    setKpiValue(DOM.countCopy, c.copyAttempts + c.selectionBypasses, c.selectionBypasses > 0);
    setKpiValue(DOM.countTamper, c.tamperDetections, c.tamperDetections > 0);

    DOM.kvTabSwitches.textContent = String(c.tabSwitches);
    DOM.kvWindowBlurs.textContent = String(c.windowBlurs);
    DOM.kvRightClicks.textContent = String(c.rightClicks);
    DOM.kvCopyAttempts.textContent = String(c.copyAttempts);
    DOM.kvSelectionBypasses.textContent = String(c.selectionBypasses);
    DOM.kvShortcutsBlocked.textContent = String(c.shortcutsBlocked);
    DOM.kvDevtoolsState.textContent = STATE.devtoolsOpen ? 'OPEN' : 'Closed';
    DOM.subDevtools.textContent = STATE.devtoolsOpen ? 'DevTools: OPEN' : 'DevTools: Closed';

    DOM.integrityScore.textContent = `${STATE.score}%`;
    DOM.threatBadge.classList.remove('secure', 'suspicious', 'compromised');
    if (STATE.score >= 85) {
      DOM.threatBadge.textContent = 'SECURE';
      DOM.threatBadge.classList.add('secure');
    } else if (STATE.score >= 55) {
      DOM.threatBadge.textContent = 'SUSPICIOUS';
      DOM.threatBadge.classList.add('suspicious');
    } else {
      DOM.threatBadge.textContent = 'COMPROMISED';
      DOM.threatBadge.classList.add('compromised');
    }
  }

  function renderNamedArtifacts() {
    DOM.namedArtifactsBox.innerHTML = '';
    if (STATE.namedArtifacts.size === 0) {
      const empty = document.createElement('span');
      empty.className = 'empty-muted';
      empty.textContent = 'No suspicious DOM nodes detected.';
      DOM.namedArtifactsBox.appendChild(empty);
      return;
    }

    for (const item of STATE.namedArtifacts) {
      const div = document.createElement('div');
      div.className = 'artifact-item';
      div.textContent = item;
      DOM.namedArtifactsBox.appendChild(div);
    }
  }

  function renderLog() {
    const filtered =
      STATE.activeFilter === 'all'
        ? STATE.events
        : STATE.events.filter((e) => e.severity === STATE.activeFilter);

    DOM.eventLog.innerHTML = '';

    if (filtered.length === 0) {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td class="col-time">${nowTime()}</td>
        <td><span class="sev-pill info">INFO</span></td>
        <td class="col-cat">SYSTEM</td>
        <td class="col-event">No matching events</td>
        <td class="col-detail">Monitoring active.</td>
      `;
      DOM.eventLog.appendChild(tr);
      return;
    }

    for (const item of filtered) {
      const tr = document.createElement('tr');

      const tdTime = document.createElement('td');
      tdTime.className = 'col-time';
      tdTime.textContent = item.time;

      const tdSev = document.createElement('td');
      const pill = document.createElement('span');
      pill.className = `sev-pill ${item.severity}`;
      pill.textContent = item.severity.toUpperCase();
      tdSev.appendChild(pill);

      const tdCat = document.createElement('td');
      tdCat.className = 'col-cat';
      tdCat.textContent = item.category;

      const tdEvent = document.createElement('td');
      tdEvent.className = 'col-event';
      tdEvent.textContent = item.title;

      const tdDetail = document.createElement('td');
      tdDetail.className = 'col-detail';
      tdDetail.textContent = item.detail;

      tr.append(tdTime, tdSev, tdCat, tdEvent, tdDetail);
      DOM.eventLog.appendChild(tr);
    }
  }

  function recordDetection({ key, category = 'GENERAL', severity, title, detail, cooldownMs = 1500 }) {
    const now = Date.now();
    const last = STATE.seenKeys.get(key);
    if (last && now - last < cooldownMs) {
      return false;
    }
    STATE.seenKeys.set(key, now);

    const penalty = SEVERITY_PENALTY[severity] ?? 0;
    STATE.score = Math.max(0, STATE.score - penalty);

    STATE.events.unshift({
      id: `${now}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: new Date().toISOString(),
      time: nowTime(),
      category,
      severity,
      title,
      detail,
    });

    if (STATE.events.length > 250) {
      STATE.events.pop();
    }

    updateCountersUI();
    renderLog();
    return true;
  }

  // 1. CSS & User-Select Guard
  function checkCssOverrides() {
    const canaryVal = getComputedUserSelect(DOM.canary);
    const zoneVal = getComputedUserSelect(DOM.protectedZone);
    DOM.kvCanarySelect.textContent = canaryVal || 'unknown';
    DOM.kvZoneSelect.textContent = zoneVal || 'unknown';

    const tampered = [];
    if (canaryVal && canaryVal !== 'none') tampered.push(`canary=${canaryVal}`);
    if (zoneVal && zoneVal !== 'none') tampered.push(`protected-zone=${zoneVal}`);

    const suspiciousRules = [];
    for (const sheet of Array.from(document.styleSheets)) {
      try {
        const rules = sheet.cssRules || [];
        for (const rule of Array.from(rules)) {
          const text = rule.cssText || '';
          if (
            /user-select\s*:\s*(text|auto|all)\s*!important/i.test(text) &&
            (!sheet.href || !sheet.href.endsWith('styles.css'))
          ) {
            suspiciousRules.push(text.slice(0, 100));
          }
        }
      } catch {
        // Cross-origin stylesheets cannot be read
      }
    }

    if (tampered.length > 0 || suspiciousRules.length > 0) {
      const detail = [
        tampered.length ? `Computed override: ${tampered.join(', ')}` : '',
        suspiciousRules.length ? `Injected CSS: ${suspiciousRules[0]}` : '',
      ]
        .filter(Boolean)
        .join(' | ');

      setModuleStatus('css-override', 'danger', 'TAMPERED', detail);
      const logged = recordDetection({
        key: `css-override:${detail}`,
        category: 'CSS_GUARD',
        severity: 'critical',
        title: 'Copy-Enable CSS Override Detected',
        detail,
        cooldownMs: 8000,
      });
      if (logged) {
        STATE.counts.tamperDetections += 1;
        updateCountersUI();
      }
    } else {
      setModuleStatus(
        'css-override',
        'ok',
        'PASS',
        'Protected canary maintains user-select: none.'
      );
    }
  }

  function getComputedUserSelect(el) {
    if (!el) return '';
    const cs = window.getComputedStyle(el);
    return cs.userSelect || cs.webkitUserSelect || cs.MozUserSelect || '';
  }

  // 2. Native API / Prototype Integrity
  function isNativeFunction(fn) {
    if (typeof fn !== 'function') return false;
    try {
      return /\[native code\]/.test(Function.prototype.toString.call(fn));
    } catch {
      return false;
    }
  }

  function checkPrototypeIntegrity() {
    const checks = [
      ['addEventListener', EventTarget.prototype.addEventListener],
      ['removeEventListener', EventTarget.prototype.removeEventListener],
      ['preventDefault', Event.prototype.preventDefault],
      ['stopPropagation', Event.prototype.stopPropagation],
      ['stopImmediatePropagation', Event.prototype.stopImmediatePropagation],
      ['getSelection', window.getSelection],
      ['execCommand', document.execCommand],
    ];

    if (navigator.clipboard) {
      if (typeof navigator.clipboard.readText === 'function') {
        checks.push(['clipboard.readText', navigator.clipboard.readText]);
      }
      if (typeof navigator.clipboard.writeText === 'function') {
        checks.push(['clipboard.writeText', navigator.clipboard.writeText]);
      }
    }

    const hooked = [];
    DOM.apiIntegrityList.innerHTML = '';
    for (const [name, fn] of checks) {
      const ok = isNativeFunction(fn);
      if (!ok) hooked.push(name);

      if (['addEventListener', 'preventDefault', 'stopPropagation', 'getSelection'].includes(name) || !ok) {
        const li = document.createElement('li');
        const span = document.createElement('span');
        span.textContent = name;
        const code = document.createElement('code');
        code.className = ok ? 'tag-native' : 'tag-hooked';
        code.textContent = ok ? 'Native' : 'Hooked';
        li.append(span, code);
        DOM.apiIntegrityList.appendChild(li);
      }
    }

    const propOverrides = [];
    for (const prop of ['oncopy', 'oncut', 'oncontextmenu', 'onselectstart']) {
      if (typeof document[prop] === 'function' || typeof window[prop] === 'function') {
        propOverrides.push(prop);
      }
    }

    if (hooked.length > 0 || propOverrides.length > 0) {
      const detail = [
        hooked.length ? `Hooked APIs: ${hooked.join(', ')}` : '',
        propOverrides.length ? `Global handler override: ${propOverrides.join(', ')}` : '',
      ]
        .filter(Boolean)
        .join(' | ');

      setModuleStatus('prototype-integrity', 'danger', 'HOOKED', detail);
      const logged = recordDetection({
        key: `proto:${detail}`,
        category: 'API_INTEGRITY',
        severity: 'critical',
        title: 'Native Browser API Tampering Detected',
        detail,
        cooldownMs: 10000,
      });
      if (logged) {
        STATE.counts.tamperDetections += 1;
        updateCountersUI();
      }
    } else {
      setModuleStatus(
        'prototype-integrity',
        'ok',
        'PASS',
        'All monitored browser APIs are native.'
      );
    }
  }

  // 3. Named DOM & Extension Injection Detection
  function describeDomNode(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE) return 'unknown-node';
    const tag = node.tagName.toLowerCase();
    const idPart = node.id ? `#${node.id}` : '';
    const classPart =
      typeof node.className === 'string' && node.className.trim()
        ? `.${node.className.trim().split(/\s+/).slice(0, 3).join('.')}`
        : '';

    const attrs = [];
    for (const attrName of [
      'src',
      'href',
      'data-enable-copy',
      'data-supercopy',
      'data-allow-copy',
      'oncontextmenu',
      'oncopy',
      'onselectstart',
    ]) {
      if (node.hasAttribute(attrName)) {
        const val = (node.getAttribute(attrName) || '').slice(0, 80);
        attrs.push(val ? `${attrName}="${val}"` : attrName);
      }
    }

    const attrPart = attrs.length ? `[${attrs.join(', ')}]` : '';
    return `<${tag}${idPart}${classPart}${attrPart}>`;
  }

  function checkExtensionResources() {
    const entries = performance.getEntriesByType('resource') || [];
    const extResources = entries
      .map((e) => e.name)
      .filter((name) => /^(chrome|moz|safari|edge)-extension:\/\//i.test(name));

    const suspiciousNodes = Array.from(
      document.querySelectorAll(
        'style[id*="copy" i], style[class*="copy" i], style[id*="allow" i], style[id*="select" i], style[id*="super" i], script[src*="-extension://"], link[href*="-extension://"], [data-enable-copy], [data-supercopy], [data-allow-copy], [oncontextmenu*="return true" i], [oncopy*="return true" i], [onselectstart*="return true" i]'
      )
    );

    if (extResources.length > 0 || suspiciousNodes.length > 0) {
      const nodeNames = suspiciousNodes.map(describeDomNode);
      nodeNames.forEach((n) => STATE.namedArtifacts.add(`DOM: ${n}`));
      extResources.forEach((r) => STATE.namedArtifacts.add(`EXT: ${r}`));
      renderNamedArtifacts();

      const detail = [
        extResources.length ? `Extension resource(s): ${extResources.slice(0, 2).join(', ')}` : '',
        nodeNames.length
          ? `Injected DOM (${nodeNames.length}): ${nodeNames.slice(0, 4).join(', ')}`
          : '',
      ]
        .filter(Boolean)
        .join(' | ');

      setModuleStatus('dom-injection', 'danger', 'DETECTED', detail);
      const logged = recordDetection({
        key: `ext-res:${detail}`,
        category: 'DOM_INJECT',
        severity: 'critical',
        title: 'Extension / Suspicious DOM Injection Detected',
        detail,
        cooldownMs: 10000,
      });
      if (logged) {
        STATE.counts.tamperDetections += 1;
        updateCountersUI();
      }
    }
  }

  function startDomMutationObserver() {
    const observer = new MutationObserver((mutations) => {
      for (const m of mutations) {
        if (m.type === 'childList') {
          for (const node of m.addedNodes) {
            if (node.nodeType !== Node.ELEMENT_NODE) continue;
            const tag = node.tagName;
            const nodeLabel = describeDomNode(node);

            if (tag === 'STYLE' || tag === 'SCRIPT' || tag === 'LINK') {
              const src = node.src || node.href || '';
              const text = (node.textContent || '').trim().slice(0, 120);
              const isExtUrl = /^(chrome|moz|safari|edge)-extension:\/\//i.test(src);
              const isCopyCss = /user-select\s*:\s*(text|auto|all)/i.test(text);

              if (isExtUrl || isCopyCss) {
                STATE.namedArtifacts.add(`INJECTED: ${nodeLabel}`);
                renderNamedArtifacts();

                const detail = isExtUrl
                  ? `Injected ${nodeLabel} from ${src}`
                  : `Injected ${nodeLabel} modifying user-select: ${text}`;
                setModuleStatus('dom-injection', 'danger', 'INJECTED', detail);
                const logged = recordDetection({
                  key: `mut-node:${detail}`,
                  category: 'DOM_INJECT',
                  severity: 'critical',
                  title: `Injected ${nodeLabel} Detected`,
                  detail,
                  cooldownMs: 5000,
                });
                if (logged) {
                  STATE.counts.tamperDetections += 1;
                  updateCountersUI();
                }
                checkCssOverrides();
              }
            }
          }
        } else if (m.type === 'attributes') {
          const attr = m.attributeName || '';
          if (/^(oncopy|oncut|onpaste|oncontextmenu|onselectstart)$/i.test(attr)) {
            const targetLabel = describeDomNode(m.target);
            STATE.namedArtifacts.add(`ATTR: ${attr} on ${targetLabel}`);
            renderNamedArtifacts();

            const detail = `Attribute "${attr}" modified on ${targetLabel}`;
            setModuleStatus('dom-injection', 'warn', 'MODIFIED', detail);
            const logged = recordDetection({
              key: `mut-attr:${detail}`,
              category: 'DOM_INJECT',
              severity: 'high',
              title: 'Inline Event Attribute Tampering',
              detail,
              cooldownMs: 4000,
            });
            if (logged) {
              STATE.counts.tamperDetections += 1;
              updateCountersUI();
            }
          }
        }
      }
    });

    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: [
        'style',
        'oncopy',
        'oncut',
        'onpaste',
        'oncontextmenu',
        'onselectstart',
        'data-enable-copy',
        'data-supercopy',
        'data-allow-copy',
      ],
    });
  }

  function renderProtectedCanvas() {
    const canvas = DOM.protectedCanvas;
    if (!canvas) return;
    const containerWidth = Math.max(280, (DOM.protectedZone?.clientWidth || 720) - 36);
    const dpr = window.devicePixelRatio || 1;
    const fontSize = 15;
    const lineHeight = 24;
    const font = `${fontSize}px -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif`;

    const text =
      'Client-side anti-cheat monitors detect "Enable Copy" extensions by checking whether ' +
      'user-select: none was overridden by injected CSS, whether native methods like ' +
      'Event.prototype.preventDefault were hooked, or whether injected <style> / <script> nodes ' +
      'appear in the DOM. This content is rendered on Canvas so zero DOM text can be selected or copied.';

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    ctx.font = font;
    const words = text.split(' ');
    const lines = [];
    let currentLine = '';

    for (const word of words) {
      const testLine = currentLine ? `${currentLine} ${word}` : word;
      if (ctx.measureText(testLine).width > containerWidth && currentLine) {
        lines.push(currentLine);
        currentLine = word;
      } else {
        currentLine = testLine;
      }
    }
    if (currentLine) lines.push(currentLine);

    const height = Math.max(60, lines.length * lineHeight + 6);
    canvas.width = Math.floor(containerWidth * dpr);
    canvas.height = Math.floor(height * dpr);
    canvas.style.width = `${containerWidth}px`;
    canvas.style.height = `${height}px`;

    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, containerWidth, height);
    ctx.font = font;
    ctx.fillStyle = '#e4e4e7';
    ctx.textBaseline = 'top';

    lines.forEach((line, idx) => {
      ctx.fillText(line, 0, idx * lineHeight);
    });
  }

  function wipeActiveSelection(source = 'selection') {
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed) return false;
    const text = sel.toString().trim();
    if (!text) return false;

    sel.removeAllRanges();
    STATE.counts.selectionBypasses += 1;
    updateCountersUI();
    setModuleStatus(
      'context-menu',
      'danger',
      'BYPASSED',
      `Cleared unauthorized text selection (${source})!`
    );
    showToast('Text selection is disabled on this page.');
    recordDetection({
      key: 'selection-bypass',
      category: 'SELECTION',
      severity: 'critical',
      title: 'Text Selection Bypass Blocked',
      detail: `Cleared ${text.length} selected char(s) via ${source}.`,
      cooldownMs: 1200,
    });
    return true;
  }

  // 4. Input Guards (Right-Click, Copy/Paste, Selection, Inspect Shortcuts)
  function setupInputGuards() {
    window.addEventListener(
      'contextmenu',
      (e) => {
        e.preventDefault();
        e.stopPropagation();
        STATE.counts.rightClicks += 1;
        updateCountersUI();
        showToast('Right-click / Inspect context menu is blocked.');
        recordDetection({
          key: 'blocked-contextmenu',
          category: 'RIGHT_CLICK',
          severity: 'medium',
          title: 'Right-Click Attempt Blocked',
          detail: `Blocked contextmenu on ${describeDomNode(e.target)}`,
          cooldownMs: 600,
        });
      },
      true
    );

    document.addEventListener(
      'contextmenu',
      (e) => {
        if (!e.defaultPrevented) {
          setModuleStatus(
            'context-menu',
            'danger',
            'BYPASSED',
            'contextmenu defaultPrevented was stripped by an extension!'
          );
          recordDetection({
            key: 'bypass-contextmenu',
            category: 'BYPASS',
            severity: 'critical',
            title: 'Right-Click Protection Bypassed',
            detail: 'An extension stripped preventDefault() on contextmenu.',
            cooldownMs: 5000,
          });
        }
      },
      false
    );

    const handleClipboardBlock = (evtName, e) => {
      if (evtName === 'copy' || evtName === 'cut') {
        try {
          e.clipboardData?.setData('text/plain', '');
          e.clipboardData?.setData('text/html', '');
        } catch {
          // Ignore if clipboardData is read-only
        }
        window.getSelection()?.removeAllRanges();
      }
      e.preventDefault();
      e.stopImmediatePropagation();
      STATE.counts.copyAttempts += 1;
      updateCountersUI();
      showToast(`${evtName.toUpperCase()} action is blocked on this page.`);
      recordDetection({
        key: `blocked-${evtName}`,
        category: 'CLIPBOARD',
        severity: 'high',
        title: `${evtName.toUpperCase()} Attempt Blocked`,
        detail: `Intercepted ${evtName} on ${describeDomNode(e.target)}`,
        cooldownMs: 600,
      });
    };

    for (const evtName of ['copy', 'cut', 'paste']) {
      window.addEventListener(evtName, (e) => handleClipboardBlock(evtName, e), true);
      document.addEventListener(evtName, (e) => {
        if (evtName === 'copy' || evtName === 'cut') {
          try {
            e.clipboardData?.setData('text/plain', '');
          } catch {
            // Ignore
          }
        }
        e.preventDefault();
      }, false);
    }

    // Block selection and drag globally across the entire page
    for (const evtName of ['selectstart', 'dragstart']) {
      window.addEventListener(
        evtName,
        (e) => {
          e.preventDefault();
          e.stopPropagation();
        },
        true
      );
    }

    window.addEventListener(
      'mousedown',
      (e) => {
        if (e.detail > 1 || e.shiftKey) {
          e.preventDefault();
        }
      },
      true
    );

    document.addEventListener('selectionchange', () => wipeActiveSelection('selectionchange'));
    window.addEventListener('mouseup', () => wipeActiveSelection('mouseup'), true);
    window.addEventListener('keyup', () => wipeActiveSelection('keyup'), true);

    window.addEventListener(
      'keydown',
      (e) => {
        const key = (e.key || '').toUpperCase();
        const ctrlOrMeta = e.ctrlKey || e.metaKey;
        const shiftOrAlt = e.shiftKey || e.altKey;

        let blockedLabel = null;
        let isCopyKey = false;

        if (key === 'F12') {
          blockedLabel = 'F12 (DevTools)';
        } else if (ctrlOrMeta && shiftOrAlt && ['I', 'J', 'C', 'K'].includes(key)) {
          blockedLabel = `${e.metaKey ? 'Cmd+Opt' : 'Ctrl+Shift'}+${key} (Inspect/DevTools)`;
        } else if (ctrlOrMeta && ['U', 'S', 'P'].includes(key)) {
          blockedLabel = `${e.metaKey ? 'Cmd' : 'Ctrl'}+${key} (${
            key === 'U' ? 'View Source' : key === 'S' ? 'Save Page' : 'Print'
          })`;
        } else if (ctrlOrMeta && ['C', 'X', 'A'].includes(key)) {
          blockedLabel = `${e.metaKey ? 'Cmd' : 'Ctrl'}+${key} (Copy/Cut/Select All)`;
          isCopyKey = true;
          window.getSelection()?.removeAllRanges();
        }

        if (blockedLabel) {
          e.preventDefault();
          e.stopPropagation();
          if (isCopyKey) {
            STATE.counts.copyAttempts += 1;
          } else {
            STATE.counts.shortcutsBlocked += 1;
          }
          updateCountersUI();
          showToast(`Blocked shortcut: ${blockedLabel}`);
          recordDetection({
            key: `key:${blockedLabel}`,
            category: isCopyKey ? 'CLIPBOARD' : 'INSPECT_BLOCK',
            severity: 'high',
            title: 'Restricted Shortcut Blocked',
            detail: `Blocked keyboard shortcut: ${blockedLabel}`,
            cooldownMs: 600,
          });
        }
      },
      true
    );
  }

  // 5. DevTools Open Detection
  function checkDevTools() {
    const widthDelta = window.outerWidth - window.innerWidth;
    const heightDelta = window.outerHeight - window.innerHeight;
    const dimensionOpen = widthDelta > 170 || heightDelta > 170;

    let consoleTriggered = false;
    const probe = new Image();
    Object.defineProperty(probe, 'id', {
      get() {
        consoleTriggered = true;
        return 'examguard-probe';
      },
    });
    console.debug('%c', probe);

    const isOpen = dimensionOpen || consoleTriggered;
    if (isOpen && !STATE.devtoolsOpen) {
      STATE.devtoolsOpen = true;
      DOM.devtoolsBanner.hidden = false;
      updateCountersUI();
      const reason = dimensionOpen
        ? `Window outer/inner delta (${widthDelta}x${heightDelta}px)`
        : 'Console object inspection probe triggered';
      setModuleStatus('devtools', 'danger', 'OPEN', `DevTools detected: ${reason}`);
      recordDetection({
        key: 'devtools-open',
        category: 'DEVTOOLS',
        severity: 'critical',
        title: 'Developer Tools / Inspect Open',
        detail: reason,
        cooldownMs: 10000,
      });
    } else if (!isOpen && STATE.devtoolsOpen) {
      STATE.devtoolsOpen = false;
      DOM.devtoolsBanner.hidden = true;
      updateCountersUI();
      setModuleStatus(
        'devtools',
        'ok',
        'ACTIVE',
        'Blocking F12 / Ctrl+Shift+I / Cmd+Opt+I and monitoring DevTools.'
      );
    }
  }

  // 6. Focus, Tab-Switch & Automation Checks
  function checkEnvironment() {
    const webdriver = Boolean(navigator.webdriver);
    DOM.kvWebdriver.textContent = String(webdriver);

    const flags = [];
    if (webdriver) flags.push('navigator.webdriver=true');
    if (window.callPhantom || window._phantom) flags.push('PhantomJS');
    if (window.__nightmare) flags.push('Nightmare');

    if (flags.length > 0) {
      const detail = `Automation flags detected: ${flags.join(', ')}`;
      setModuleStatus('focus-automation', 'danger', 'AUTOMATED', detail);
      recordDetection({
        key: 'automation-flag',
        category: 'AUTOMATION',
        severity: 'critical',
        title: 'Automated / Headless Browser Detected',
        detail,
        cooldownMs: 30000,
      });
    }

    const ua = navigator.userAgent.split(' ').slice(-2).join(' ');
    DOM.envSummary.textContent = `Platform: ${navigator.platform || 'Unknown'} • ${ua}`;
  }

  function setupFocusListeners() {
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        STATE.counts.tabSwitches += 1;
        DOM.subTabSwitch.textContent = `Last away: ${nowTime()}`;
        updateCountersUI();
        setModuleStatus(
          'focus-automation',
          'warn',
          'TAB HIDDEN',
          `Tab switched away ${STATE.counts.tabSwitches} time(s).`
        );
        recordDetection({
          key: `tab-hidden-${STATE.counts.tabSwitches}`,
          category: 'TAB_SWITCH',
          severity: 'medium',
          title: `Tab Switch #${STATE.counts.tabSwitches}`,
          detail: 'Document visibility changed to hidden (user switched tab or minimized).',
          cooldownMs: 0,
        });
      } else {
        DOM.subTabSwitch.textContent = `Returned at ${nowTime()}`;
        setModuleStatus(
          'focus-automation',
          STATE.counts.tabSwitches > 0 ? 'warn' : 'ok',
          'FOCUSED',
          `Window focused. Total tab switches: ${STATE.counts.tabSwitches}.`
        );
      }
    });

    window.addEventListener('blur', () => {
      STATE.counts.windowBlurs += 1;
      updateCountersUI();
      recordDetection({
        key: `window-blur-${STATE.counts.windowBlurs}`,
        category: 'FOCUS_LOSS',
        severity: 'medium',
        title: `Window Focus Lost (#${STATE.counts.windowBlurs})`,
        detail: 'Browser window lost focus (possible external app or AI lookup).',
        cooldownMs: 1200,
      });
    });
  }

  function runDeepScan() {
    checkCssOverrides();
    checkPrototypeIntegrity();
    checkExtensionResources();
    checkDevTools();
    checkEnvironment();
  }

  function setupUIControls() {
    document.querySelectorAll('.filter-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.filter-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        STATE.activeFilter = btn.dataset.filter || 'all';
        renderLog();
      });
    });

    DOM.rescanBtn.addEventListener('click', () => {
      runDeepScan();
      recordDetection({
        key: `manual-scan-${Date.now()}`,
        category: 'SCAN',
        severity: 'info',
        title: 'Manual Deep Scan Completed',
        detail: `Integrity score: ${STATE.score}%`,
        cooldownMs: 0,
      });
    });

    DOM.clearBtn.addEventListener('click', () => {
      STATE.events = [];
      STATE.seenKeys.clear();
      STATE.namedArtifacts.clear();
      STATE.score = 100;
      Object.keys(STATE.counts).forEach((k) => {
        STATE.counts[k] = 0;
      });
      renderNamedArtifacts();
      updateCountersUI();
      renderLog();
    });

    DOM.exportBtn.addEventListener('click', () => {
      const payload = {
        exportedAt: new Date().toISOString(),
        integrityScore: STATE.score,
        counts: STATE.counts,
        namedArtifacts: Array.from(STATE.namedArtifacts),
        userAgent: navigator.userAgent,
        events: STATE.events,
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], {
        type: 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `examguard-report-${Date.now()}.json`;
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  function init() {
    renderProtectedCanvas();
    window.addEventListener('resize', renderProtectedCanvas);
    setupInputGuards();
    setupFocusListeners();
    startDomMutationObserver();
    setupUIControls();

    recordDetection({
      key: 'init',
      category: 'SYSTEM',
      severity: 'info',
      title: 'ExamGuard Telemetry Initialized',
      detail: 'Canvas content lock, clipboard poisoner, right-click/inspect blocks, and extension guards active.',
      cooldownMs: 0,
    });

    runDeepScan();
    updateCountersUI();
    renderNamedArtifacts();

    setInterval(() => wipeActiveSelection('guard-loop'), 100);
    setInterval(() => {
      checkCssOverrides();
      checkPrototypeIntegrity();
      checkDevTools();
    }, 2500);
  }

  init();
})();

import type { CertInfo, KeyInfo } from './decoder';
import type { ChainResult } from './chain';
import type { TrustStatus } from './trust';

function esc(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function row(label: string, value: string): string {
  return `<tr><td class="k">${esc(label)}</td><td class="v">${value}</td></tr>`;
}

/** Inline Phosphor-style icons (CSP-safe, theme via currentColor). */
const ICONS = {
  ok: '<svg viewBox="0 0 256 256" width="14" height="14" aria-hidden="true"><circle cx="128" cy="128" r="96" fill="none" stroke="currentColor" stroke-width="20"/><polyline points="76 132 112 168 180 96" fill="none" stroke="currentColor" stroke-width="20" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  warn: '<svg viewBox="0 0 256 256" width="14" height="14" aria-hidden="true"><path d="M128 32L232 208H24Z" fill="none" stroke="currentColor" stroke-width="20" stroke-linejoin="round"/><line x1="128" y1="104" x2="128" y2="152" stroke="currentColor" stroke-width="20" stroke-linecap="round"/><circle cx="128" cy="184" r="12" fill="currentColor"/></svg>',
  bad: '<svg viewBox="0 0 256 256" width="14" height="14" aria-hidden="true"><circle cx="128" cy="128" r="96" fill="none" stroke="currentColor" stroke-width="20"/><line x1="96" y1="96" x2="160" y2="160" stroke="currentColor" stroke-width="20" stroke-linecap="round"/><line x1="160" y1="96" x2="96" y2="160" stroke="currentColor" stroke-width="20" stroke-linecap="round"/></svg>',
  info: '<svg viewBox="0 0 256 256" width="14" height="14" aria-hidden="true"><circle cx="128" cy="128" r="96" fill="none" stroke="currentColor" stroke-width="20"/><line x1="128" y1="120" x2="128" y2="176" stroke="currentColor" stroke-width="20" stroke-linecap="round"/><circle cx="128" cy="88" r="12" fill="currentColor"/></svg>',
  caret: '<svg viewBox="0 0 256 256" width="12" height="12" aria-hidden="true"><polyline points="196 96 128 164 60 96" fill="none" stroke="currentColor" stroke-width="28" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  copy: '<svg viewBox="0 0 256 256" width="14" height="14" aria-hidden="true"><rect x="88" y="88" width="112" height="112" rx="16" fill="none" stroke="currentColor" stroke-width="20"/><path d="M168 88V64a16 16 0 0 0-16-16H64a16 16 0 0 0-16 16v88a16 16 0 0 0 16 16h24" fill="none" stroke="currentColor" stroke-width="20" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  expand: '<svg viewBox="0 0 256 256" width="13" height="13" aria-hidden="true"><polyline points="160 48 96 48 48 96 48 160" fill="none" stroke="currentColor" stroke-width="24" stroke-linecap="round" stroke-linejoin="round" transform="rotate(180 104 104)"/><line x1="112" y1="144" x2="208" y2="48" stroke="currentColor" stroke-width="24" stroke-linecap="round"/><polyline points="144 48 208 48 208 112" fill="none" stroke="currentColor" stroke-width="24" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  collapse: '<svg viewBox="0 0 256 256" width="13" height="13" aria-hidden="true"><line x1="208" y1="48" x2="112" y2="144" stroke="currentColor" stroke-width="24" stroke-linecap="round"/><polyline points="144 48 208 48 208 112" fill="none" stroke="currentColor" stroke-width="24" stroke-linecap="round" stroke-linejoin="round"/><polyline points="96 208 48 208 48 160" fill="none" stroke="currentColor" stroke-width="24" stroke-linecap="round" stroke-linejoin="round"/></svg>',
} as const;

type IconKind = keyof typeof ICONS;

/** A status pill: icon + text, never color alone. */
function badge(kind: IconKind, text: string): string {
  return `<span class="badge ${kind}">${ICONS[kind]}<span>${esc(text)}</span></span>`;
}

function statusBadge(c: CertInfo, warnDays: number): string {
  if (c.certStatus === 'expired') return badge('bad', 'expired');
  if (c.certStatus === 'notYetValid') return badge('warn', `not yet valid (from ${c.notBefore.slice(0, 10)})`);
  if (c.daysUntilExpiry <= warnDays) return badge('warn', `expires in ${c.daysUntilExpiry}d`);
  return badge('ok', 'valid');
}

/** A collapsible disclosure: styled summary with a chevron that rotates on open. */
function disclosure(label: string, content: string): string {
  return `<details class="disclosure"><summary>${ICONS.caret}<span>${esc(label)}</span></summary><div class="disclosure-body">${content}</div></details>`;
}

/** Copy-to-clipboard button; targets the PEM <pre> by id so the text isn't duplicated. */
function copyButton(targetId: string): string {
  return `<button type="button" class="copy-btn" data-clipboard-target="${esc(targetId)}" aria-label="copy PEM to clipboard" title="Copy">${ICONS.copy}<span>copy</span></button>`;
}

/** PEM block: the copy button sits inside the summary, right beside the
 *  "PEM" label, so it keeps its position whether the block is open or closed.
 *  Its click handler stops propagation so copying never toggles the block. */
function pemSection(id: string, pem: string): string {
  return (
    `<details class="disclosure pem-disclosure"><summary>${ICONS.caret}<span>PEM</span>` +
    copyButton(id) +
    `</summary>` +
    `<div class="disclosure-body"><pre id="${esc(id)}">${esc(pem)}</pre></div></details>`
  );
}

/** Modulus: short preview shown next to the toggle; the icon reveals the full value in place. */
function modulusHtml(hex: string): string {
  if (hex.length <= 48) return `<code>${esc(hex)}</code>`;
  const preview = `${hex.slice(0, 32)}…${hex.slice(-16)}`;
  return (
    `<span class="modulus-line">` +
    `<span class="modulus-row"><code class="modulus-preview">${esc(preview)}</code>` +
    `<details class="modulus-toggle">` +
    `<summary class="icon-only" aria-label="toggle full modulus" title="toggle full modulus"><span class="toggle-icon">${ICONS.expand}${ICONS.collapse}</span></summary>` +
    `</details></span>` +
    `<code class="modulus-full">${esc(hex)}</code>` +
    `</span>`
  );
}

/** One-line status note with an icon; empty when there is nothing to say. */
function noteHtml(kind: IconKind, text: string): string {
  return `<p class="note ${kind}">${ICONS[kind]}<span>${text}</span></p>`;
}

function trustNoteHtml(trust: TrustStatus | undefined): string {
  if (!trust) return '';
  if (trust.trusted) {
    if (trust.reason === 'issued-by-trusted-root') {
      return noteHtml('ok', `issued by trusted root CA provider (${esc(trust.root ?? '')}) — validated against the provider's public certificate`);
    }
    if (trust.reason === 'issued-by-trusted-root-via-chain') {
      return noteHtml('ok', `issued by a CA that chains to trusted root (${esc(trust.root ?? '')})`);
    }
    return noteHtml('ok', 'trusted root CA provider — not self-signed; validated against the provider\'s public certificate');
  }
  if (trust.reason === 'self-signed-but-unknown') {
    return noteHtml('warn', 'self-signed root, not found in the trusted root list');
  }
  return '';
}

/** One rendered object (certificate, private key, or decode error) within the panel. */
export type PanelItem =
  | { kind: 'cert'; cert: CertInfo; chain: ChainResult; label: string; entryType?: string; pairedKey?: string | null; trust?: TrustStatus }
  | { kind: 'key'; key: KeyInfo; label: string; entryType?: string; paired?: boolean }
  | { kind: 'error'; message: string };

function renderCertSection(item: Extract<PanelItem, { kind: 'cert' }>, warnDays: number, index: number): string {
  const { cert: c, chain, label, pairedKey, trust } = item;
  const link = chain.links[0];
  const chainBadge = link
    ? link.isRoot
      ? badge('info', 'self-signed root')
      : link.issuerCert && link.signatureValid
        ? badge('ok', `signed by ${link.issuerCert.commonName ?? link.issuerCert.subject}`)
        : badge('bad', link.issuerCert ? 'bad signature' : 'issuer not found in file')
    : '';

  const trustNote = trustNoteHtml(trust);
  const pairNote =
    pairedKey === undefined
      ? ''
      : pairedKey
        ? noteHtml('ok', `private key present: ${esc(pairedKey)}`)
        : noteHtml('bad', 'no private key with this modulus in this file');
  const chainHtml = chain.complete
    ? noteHtml('ok', 'chain validates — each certificate is signed by the next, terminating at a self-signed root')
    : `<div class="issue" role="alert"><p class="note bad">${ICONS.bad}<span>chain issues:</span></p><ul>${chain.issues.map((s) => `<li>${esc(s)}</li>`).join('')}</ul></div>`;

  return `
<section id="sec-${index}" class="card">
  <h2>${esc(label)} ${statusBadge(c, warnDays)} ${chainBadge} ${c.isCA ? badge('info', 'CA') : ''}</h2>
  ${trustNote}
  ${pairNote}
  ${chainHtml}
  <table>
    <colgroup><col class="k-col"><col></colgroup>
    ${row('Subject', esc(c.subject))}
    ${row('Issuer', esc(c.issuer))}
    ${row('Serial', esc(c.serialNumber))}
    ${row('Valid from', esc(c.notBefore))}
    ${row('Valid until', esc(c.notAfter) + ` (${c.daysUntilExpiry} days)`)}
    ${row('Key', esc(`${c.keyAlgorithm} ${c.keyBits}-bit`))}
    ${c.modulusHex ? row('Modulus', modulusHtml(c.modulusHex)) : ''}
    ${c.sanDns.length ? row('SAN (DNS)', esc(c.sanDns.join(', '))) : ''}
    ${c.sanIp.length ? row('SAN (IP)', esc(c.sanIp.join(', '))) : ''}
    ${row('SHA-256', `<code>${esc(c.fingerprints.sha256)}</code>`)}
    ${row('SHA-1', `<code>${esc(c.fingerprints.sha1)}</code>`)}
  </table>
  ${pemSection(`pem-${index}`, c.pem)}
</section>`;
}

function renderKeySection(item: Extract<PanelItem, { kind: 'key' }>, index: number): string {
  const { key, label, paired } = item;

  const pairBadge =
    paired === undefined
      ? ''
      : paired
        ? badge('ok', 'modulus matches a certificate in this file')
        : badge('bad', 'no certificate with this modulus found');
  return `
<section id="sec-${index}" class="card">
  <h2>${esc(label)} ${pairBadge}</h2>
  <table>
    <colgroup><col class="k-col"><col></colgroup>
    ${row('Algorithm', esc(key.algorithm))}
    ${row('Bits', String(key.bits))}
    ${row('Format', esc(key.format))}
    ${key.modulusHex ? row('Modulus', modulusHtml(key.modulusHex)) : ''}
    ${key.publicKeyFingerprint ? row('Public key SHA-256', `<code>${esc(key.publicKeyFingerprint)}</code>`) : ''}
  </table>
  ${pemSection(`pem-${index}`, key.pem)}
</section>`;
}

function renderErrorSection(item: Extract<PanelItem, { kind: 'error' }>, index: number): string {
  return `
<section id="sec-${index}" class="card" role="alert">
  <h2>${ICONS.bad}<span class="err-title">${esc(item.message)}</span></h2>
</section>`;
}

/** Render the details panel for one or more items (one block, or the whole file). */
export function renderPanel(items: PanelItem[], title: string, warnDays: number, focusIndex = -1): string {
  if (items.length === 0) {
    return page(title, '<p class="meta">No certificate or key blocks found in this file.</p>', focusIndex);
  }
  const sections = items
    .map((item, index) =>
      item.kind === 'cert'
        ? renderCertSection(item, warnDays, index)
        : item.kind === 'key'
          ? renderKeySection(item, index)
          : renderErrorSection(item, index)
    )
    .join('');
  const certs = items.filter((i) => i.kind === 'cert').length;
  const keys = items.filter((i) => i.kind === 'key').length;
  const summary =
    items.length === 1
      ? ''
      : `<p class="meta">${items.length} objects in scope: ${certs} certificate(s), ${keys} key(s).</p>`;
  return page(title, summary + sections, focusIndex);
}

function page(title: string, body: string, focusIndex: number): string {
  return `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:;">
<style>
  :root {
    /* Status colors: theme-aware with accessible fallbacks. Text uses the
       foreground token; the status hue is carried by icon + border + tint so
       color is never the only indicator. */
    --st-ok: var(--vscode-testing-iconPassed, #3fb950);
    --st-warn: var(--vscode-editor-warning-foreground, #d29922);
    --st-bad: var(--vscode-inputValidation-errorBorder, #f85149);
    --st-info: var(--vscode-charts-blue, #58a6ff);
    --st-ok-bg: rgba(63, 185, 80, 0.14);
    --st-ok-bg: color-mix(in srgb, var(--st-ok) 14%, transparent);
    --st-warn-bg: rgba(210, 153, 34, 0.16);
    --st-warn-bg: color-mix(in srgb, var(--st-warn) 16%, transparent);
    --st-bad-bg: rgba(248, 81, 73, 0.10);
    --st-bad-bg: color-mix(in srgb, var(--st-bad) 10%, transparent);
    --st-info-bg: rgba(88, 166, 255, 0.14);
    --st-info-bg: color-mix(in srgb, var(--st-info) 14%, transparent);
  }
  /* VS Code injects .vscode-dark / .vscode-light on <body>. Dark hues are
     light-on-dark; light themes need darker hues to hold contrast on white. */
  body.vscode-light {
    --st-ok: #1a7f37;
    --st-warn: #9a6700;
    --st-bad: #cf222e;
    --st-info: #0969da;
  }
  body.vscode-dark {
    --st-ok: #3fb950;
    --st-warn: #d29922;
    --st-bad: #f85149;
    --st-info: #58a6ff;
  }
  body { font-family: var(--vscode-font-family); padding: 20px 24px; color: var(--vscode-foreground); line-height: 1.5; }
  h1 { font-size: 1.3em; margin: 0 0 16px; }
  h2 { font-size: 1.05em; margin: 0 0 12px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .card { border: 1px solid var(--vscode-panel-border, #444); border-radius: 6px; padding: 16px; margin: 16px 0; }
  table { border-collapse: collapse; margin: 12px 0; width: 100%; table-layout: fixed; }
  col.k-col { width: 130px; }
  td { padding: 4px 16px 4px 0; vertical-align: top; }
  td.k { color: var(--vscode-descriptionForeground); white-space: nowrap; }
  td.v { min-width: 0; overflow-wrap: anywhere; }
  code { font-family: var(--vscode-editor-font-family, monospace); font-size: 0.9em; word-break: break-all; }
  code.modulus { display: block; max-width: 560px; }
  pre { white-space: pre-wrap; word-break: break-all; font-size: 0.85em; margin: 0; }
  .badge { display: inline-flex; align-items: center; gap: 5px; border-radius: 4px; padding: 2px 8px; font-size: 0.85em; font-weight: 500; border: 1px solid transparent; color: var(--vscode-foreground); }
  .badge svg { flex: none; }
  .badge.ok { background: var(--st-ok-bg); border-color: var(--st-ok); }
  .badge.ok svg { color: var(--st-ok); }
  .badge.warn { background: var(--st-warn-bg); border-color: var(--st-warn); }
  .badge.warn svg { color: var(--st-warn); }
  .badge.bad { background: var(--st-bad-bg); border-color: var(--st-bad); }
  .badge.bad svg { color: var(--st-bad); }
  .badge.info { background: var(--st-info-bg); border-color: var(--st-info); }
  .badge.info svg { color: var(--st-info); }
  .note { display: flex; align-items: flex-start; gap: 7px; margin: 8px 0; color: var(--vscode-foreground); }
  .note svg { flex: none; margin-top: 2px; }
  .note.ok svg { color: var(--st-ok); }
  .note.warn svg { color: var(--st-warn); }
  .note.bad svg { color: var(--st-bad); }
  .issue ul { margin: 4px 0 0; padding-left: 22px; }
  .issue li { margin: 2px 0; }
  .meta { color: var(--vscode-descriptionForeground); margin: 4px 0; }
  .err-title { display: inline-flex; align-items: center; gap: 8px; color: var(--vscode-foreground); }
  .err-title svg { color: var(--st-bad); }
  /* Disclosure (details/summary): clear interactive affordance, chevron rotates
     on open, hover/focus states, no default browser triangle. */
  .disclosure { margin: 10px 0; }
  .disclosure > summary {
    display: inline-flex; align-items: center; gap: 6px; cursor: pointer;
    color: var(--vscode-textLink-foreground); font-size: 0.9em; font-weight: 500;
    list-style: none; padding: 3px 8px 3px 4px; margin-left: -4px; border-radius: 4px;
    user-select: none;
  }
  .disclosure > summary::-webkit-details-marker { display: none; }
  .disclosure > summary:focus-visible { outline: 1px solid var(--vscode-focusBorder, #007fd4); outline-offset: 1px; }
  .disclosure > summary > svg { flex: none; transition: transform 0.15s ease; }
  .disclosure[open] > summary > svg { transform: rotate(180deg); }
  .disclosure-body { margin-top: 8px; padding: 10px 12px; border: 1px solid var(--vscode-panel-border, #444); border-radius: 4px; background: var(--vscode-textCodeBlock-background, rgba(128, 128, 128, 0.08)); }
  /* Modulus: preview by default; the expand icon reveals the full value in place. */
  .modulus-toggle { display: inline-block; }
  .modulus-toggle > summary.icon-only {
    display: inline-flex; align-items: center; cursor: pointer; list-style: none;
    padding: 2px 4px; margin: 0 0 0 4px; border-radius: 4px; color: var(--vscode-textLink-foreground);
    vertical-align: middle; user-select: none;
  }
  .modulus-toggle > summary.icon-only::-webkit-details-marker { display: none; }
  .modulus-toggle > summary.icon-only:hover { background: var(--vscode-list-hoverBackground, rgba(128, 128, 128, 0.12)); }
  .modulus-toggle > summary.icon-only:focus-visible { outline: 1px solid var(--vscode-focusBorder, #007fd4); outline-offset: 1px; }
  /* Icon stack: show expand when closed, collapse when open. */
  .modulus-toggle > summary.icon-only .toggle-icon { display: inline-flex; }
  .modulus-toggle > summary.icon-only .toggle-icon svg { flex: none; }
  .modulus-toggle > summary.icon-only .toggle-icon svg:last-child { display: none; }
  .modulus-toggle[open] > summary.icon-only .toggle-icon svg:first-child { display: none; }
  .modulus-toggle[open] > summary.icon-only .toggle-icon svg:last-child { display: inline-flex; }
  .modulus-line { display: block; }
  .modulus-row { display: inline-flex; align-items: center; gap: 4px; }
  .modulus-full { display: none; }
  .modulus-toggle[open] ~ .modulus-full, .modulus-line:has(.modulus-toggle[open]) .modulus-full { display: block; margin-top: 6px; }
  /* The short preview stays visible even while the full value is expanded. */
  /* PEM summary: the copy button lives inside the summary, right beside the
     "PEM" label, so it keeps its position whether open or closed. */
  .pem-disclosure > summary { gap: 8px; }
  .pem-disclosure > summary .copy-btn { margin-left: 4px; }
  /* Copy-to-clipboard button. */
  .copy-btn {
    display: inline-flex; align-items: center; gap: 6px; cursor: pointer;
    font-family: inherit; font-size: 0.85em; color: var(--vscode-foreground);
    background: var(--vscode-button-secondaryBackground, rgba(128, 128, 128, 0.16));
    border: 1px solid var(--vscode-panel-border, #444); border-radius: 4px; padding: 4px 10px;
  }
  .copy-btn:hover { background: var(--vscode-button-secondaryHoverBackground, rgba(128, 128, 128, 0.26)); }
  .copy-btn:focus-visible { outline: 1px solid var(--vscode-focusBorder, #007fd4); outline-offset: 1px; }
  .copy-btn svg { flex: none; }
  .copy-btn.copied { color: var(--st-ok); border-color: var(--st-ok); }
  /* Export button: prominent action at the top of the panel. */
  .export-btn {
    display: inline-flex; align-items: center; gap: 6px; cursor: pointer;
    font-family: inherit; font-size: 0.9em; font-weight: 500;
    color: var(--vscode-button-foreground, #fff);
    background: var(--vscode-button-background, #0e639c);
    border: none; border-radius: 4px; padding: 6px 14px; margin: 8px 0 16px 0;
  }
  .export-btn:hover { background: var(--vscode-button-hoverBackground, #1177bb); }
  .export-btn:focus-visible { outline: 1px solid var(--vscode-focusBorder, #007fd4); outline-offset: 1px; }
</style>
</head>
<body${focusIndex >= 0 ? ` data-focus="sec-${focusIndex}"` : ''}>
<h1>${esc(title)}</h1>
<button type="button" id="export-btn" class="export-btn">Export</button>
${body}
<script>
  // Scroll the focused section into view on load (data-focus is embedded by the host).
  const focusId = document.body.getAttribute('data-focus');
  if (focusId) {
    const el = document.getElementById(focusId);
    if (el) el.scrollIntoView({ block: 'start' });
  }
  // Same-HTML reuse: the host can postMessage a reveal without re-rendering.
  window.addEventListener('message', (event) => {
    const msg = event.data;
    if (msg && msg.type === 'reveal' && msg.id) {
      const el = document.getElementById(msg.id);
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  });
  // Copy-to-clipboard: the button targets a <pre> by id; text is read from it
  // (not duplicated). Primary path posts to the extension host for the
  // reliable vscode.env.clipboard; client-side clipboard is the fallback.
  const vscode = acquireVsCodeApi();
  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', (event) => {
      // The button sits inside a <summary>; keep the click from toggling it.
      event.stopPropagation();
      const targetId = btn.getAttribute('data-clipboard-target');
      const pre = targetId ? document.getElementById(targetId) : null;
      const text = pre ? pre.textContent ?? '' : '';
      if (!text) return;
      vscode.postMessage({ type: 'copy', text });
      // Optimistic client-side copy as well, for hosts that allow it.
      navigator.clipboard?.writeText(text).catch(() => {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      });
      const label = btn.querySelector('span');
      const prev = label ? label.textContent : '';
      btn.classList.add('copied');
      if (label) label.textContent = 'copied';
      setTimeout(() => {
        btn.classList.remove('copied');
        if (label) label.textContent = prev;
      }, 1500);
    });
  });
  // Export button: post a message to the extension host to trigger the export.
  const exportBtn = document.getElementById('export-btn');
  if (exportBtn) {
    exportBtn.addEventListener('click', () => {
      vscode.postMessage({ type: 'export' });
    });
  }
</script>
</body>
</html>`;
}
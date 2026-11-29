// Shared by the report and the settings page: report.rs and settings.rs put
// this file and the page's own script into one script block (one hash in
// the CSP), inside one function in strict mode.
//
// h('div.a.b', {title: 'x', onclick: fn}, child, 'text', [more]) makes one
// element. Only the attributes below are set: anything else (a style, an
// attribute that holds markup) is a mistake in this file and throws.
// The attributes do nothing by themselves: no handler, style, source or
// markup among them (the scenario t_report_script_has_no_html_sinks checks
// the list).
var ATTRS = ['type', 'title', 'role', 'id', 'href', 'target', 'rel', 'referrerpolicy', 'placeholder',
  'aria-label', 'aria-pressed', 'aria-expanded', 'aria-invalid', 'aria-describedby', 'aria-live',
  'aria-hidden', 'aria-controls',
  'for', 'name', 'min', 'max', 'step', 'inputmode', 'spellcheck', 'autocomplete', 'accept'];
var PROPS = ['checked', 'value', 'open', 'disabled', 'selected'];
var EVENTS = ['onclick', 'onchange', 'oninput', 'ontoggle'];
function h(spec, attrs) {
  var parts = spec.split('.');
  var e = document.createElement(parts[0] || 'div');
  if (parts.length > 1) e.className = parts.slice(1).join(' ');
  if (attrs) {
    Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (EVENTS.indexOf(k) >= 0 && typeof v === 'function') e.addEventListener(k.slice(2), v);
      else if (PROPS.indexOf(k) >= 0) e[k] = v;
      // Links are built by the tool from checked numbers, all https, and
      // the one link from the report to the settings page the tool writes
      // next to it (report.rs SETTINGS_PAGE).
      else if (k === 'href') { if (/^https:\/\//.test(String(v)) || v === 'settings.html') e.setAttribute(k, String(v)); }
      else if (ATTRS.indexOf(k) >= 0) e.setAttribute(k, v === true ? '' : String(v));
      else throw new Error('h: attribute not allowed: ' + k);
    });
  }
  for (var i = 2; i < arguments.length; i++) add(e, arguments[i]);
  return e;
}
function add(e, c) {
  if (c === null || c === undefined || c === false) return;
  if (Array.isArray(c)) { c.forEach(function (x) { add(e, x); }); return; }
  e.appendChild(typeof c === 'object' ? c : document.createTextNode(String(c)));
}
// An icon of report.css (.ic-<name>), drawn in the text colour. It says
// nothing to a screen reader: the button around it carries the words.
function icon(name, size) {
  return h('span.ic.ic-' + name + (size ? '.s' + size : ''), {'aria-hidden': 'true'});
}
// Light or dark: the system's colours unless the reader chose ('auto' is
// no choice). The choice is kept in the browser where it keeps anything
// for a file page (some keep it per file, so the report and the settings
// page may each have their own; a page already open follows at its next
// load). The styles hang every dark value on the class "dark" of the root
// element, set here and nowhere else.
var darkQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
var theme = 'auto';
try {
  var kept = window.localStorage.getItem('seqnix-theme');
  if (kept === 'light' || kept === 'dark') theme = kept;
} catch (e) { theme = 'auto'; }
function systemDark() { return !!darkQuery && darkQuery.matches; }
function isDark() { return theme === 'dark' || (theme === 'auto' && systemDark()); }
var themeButtons = [];
function applyTheme() {
  document.documentElement.className = isDark() ? 'dark' : 'light';
  themeButtons.forEach(drawThemeButton);
}
function setTheme(t) {
  theme = t;
  // A browser that keeps nothing for a file page: the choice lasts until the page is closed.
  try {
    if (t === 'auto') window.localStorage.removeItem('seqnix-theme');
    else window.localStorage.setItem('seqnix-theme', t);
  } catch (e) { /* not kept */ }
  applyTheme();
}
if (darkQuery && darkQuery.addEventListener) darkQuery.addEventListener('change', applyTheme);
applyTheme();
// One button: it shows the colours in use (a sun or a moon) and a click
// takes the other ones. Taking the colours the system has is no choice:
// the page follows the system again, and its tooltip says so.
function drawThemeButton(b) {
  var dark = isDark();
  var tip = (dark ? 'Use light colours' : 'Use dark colours') +
    (theme === 'auto' ? ' (now: the colours of your system)' : '');
  b.textContent = '';
  b.appendChild(icon(dark ? 'moon' : 'sun'));
  b.title = tip;
  b.ariaLabel = tip;
}
function themeButton() {
  var b = h('button.icon.themebtn', {type: 'button', id: 'theme', onclick: function () {
    var want = isDark() ? 'light' : 'dark';
    setTheme(want === (systemDark() ? 'dark' : 'light') ? 'auto' : want);
  }});
  themeButtons.push(b);
  drawThemeButton(b);
  return b;
}
function toast(t) {
  var x = document.getElementById('toast');
  x.textContent = t;
  x.className = 'on';
  setTimeout(function () { x.className = ''; }, 2200);
}
// The clipboard, or a hidden text field and the old copy command where the
// browser does not allow the clipboard to a file page.
function copyText(text, done) {
  function fallback() {
    var ta = h('textarea.offscreen');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    toast(ok ? done : 'Could not copy, select the text by hand');
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function () { toast(done); }, fallback);
  } else {
    fallback();
  }
}

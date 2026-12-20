// The report of seqnix. Every value in D comes from the tool's state, and
// part of it from external feeds: it is placed only as text (h() of
// base.js makes every element and sets text as text nodes), never parsed
// as markup. No HTML from strings anywhere: the scenario
// t_report_script_has_no_html_sinks scans the page's script, and the CSP
// turns on Trusted Types, so a browser that knows them refuses every HTML
// sink. report.rs puts base.js and this file into one script block.
//
// The page: what needs attention, then the open findings above "low"
// grouped by what to do (the action id of display::action), then "low"
// when it is turned on, then the closed and ignored ones on request. A row
// opens the card of its finding. Addresses are built only from values that
// pass a strict pattern, and h() sets https addresses only.
var D = JSON.parse(document.getElementById('data').textContent);
// "Now": the reader's clock, or for a demo page (D.demo) the time it was
// built, so that a page made once still reads as it did that day.
function nowMs() { return D.demo ? Date.parse(D.generated) : Date.now(); }
// The EPSS score from which a finding is high (matching.rs EPSS_THRESHOLD), as a percentage.
var EPSS_PCT = String(Math.round(D.epss_threshold * 1000) / 10);
var LEVELS = ['critical', 'high', 'watch', 'info'];
var RANK = {critical: 0, high: 1, watch: 2, info: 3};
// The levels shown when the page opens: the settings' report_levels.
var view = {levels: {}, open: {}, hidden: false, sources: false, more: {}, tab: 'vulns', openApp: {}};
LEVELS.forEach(function (l) { view.levels[l] = (D.levels_shown || []).indexOf(l) >= 0; });

function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }
function cap(t) { return t ? t.charAt(0).toUpperCase() + t.slice(1) : ''; }
function sentence(t) { t = cap(t); return /[.!?]$/.test(t) ? t : t + '.'; }
function helpOf(level) {
  var row = D.help.levels.filter(function (p) { return p[0] === level; })[0];
  return row ? row[2] : '';
}
function labelHelp(name) {
  var row = D.help.labels.filter(function (p) { return p[0] === name; })[0];
  return row ? row[1] : '';
}

// ── What to do, by the action id of report.rs ───────────────────────────
// The title is the page's, the advice under it the finding's own: a hint
// from the settings or one of the tool's sentences, the same for every
// finding of one id, except where it names a pin and a release (a group is
// one id and one text). The order breaks ties between groups of one level.
var ACTIONS = [
  ['malicious-remove', 'Remove the harmful version'],
  ['malicious-update', 'Update the system now'],
  ['move', 'Move a pin'],
  ['update', 'Update the system'],
  ['rebuild', 'Rebuild the system'],
  ['reboot-kernel', 'Restart the computer'],
  ['reboot-built', 'Restart into the new system'],
  ['reboot', 'Restart the computer or the programs'],
  ['kernel', 'Update the kernel'],
  ['update-check', 'Update, then check the versions by hand'],
  ['update-verify', 'Update, then check the version'],
  ['nofix', 'No fix yet'],
  ['check', 'Check by hand']
];
function actionTitle(a) {
  var row = ACTIONS.filter(function (p) { return p[0] === a; })[0];
  return row ? row[1] : 'What to do';
}
function actionRank(a) {
  for (var i = 0; i < ACTIONS.length; i++) if (ACTIONS[i][0] === a) return i;
  return ACTIONS.length;
}

// ── Addresses, only from checked values ─────────────────────────────────
var CVE_RE = /^CVE-\d{4}-\d{4,}$/;
// The demo's made-up CVE numbers (CVE-2099-...) lead nowhere: no links.
function linkedCve(id) { return CVE_RE.test(id) && !(D.demo && /^CVE-2099-/.test(id)); }
function cveHref(id) { return linkedCve(id) ? 'https://www.cve.org/CVERecord?id=' + id : null; }
function kevHref(id) { return linkedCve(id) ? 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=' + id : null; }
function channelOf(release) {
  if (/^nixos-\d\d\.\d\dpre/.test(release) || /^nixos-unstable/.test(release)) return 'unstable';
  var m = /^nixos-(\d\d\.\d\d)\./.exec(release);
  return m ? m[1] : '';
}
function pkgHref(name, channel) {
  if (!/^[A-Za-z0-9._+-]+$/.test(name || '')) return null;
  if (D.demo) channel = ''; // the demo's channels are long gone from the search
  return 'https://search.nixos.org/packages?' + (channel ? 'channel=' + channel + '&' : '') + 'query=' + encodeURIComponent(name);
}
function commitHref(release) {
  var m = /^(?:nixos|nixpkgs)-[0-9a-z.]+\.([0-9a-f]{7,40})$/.exec(release || '');
  return m ? 'https://github.com/NixOS/nixpkgs/commit/' + m[1] : null;
}
// An advice as a sentence, each release name in it a link to its commit
// (the pin advice of pins.rs names them).
var RELEASE_IN_TEXT = /((?:nixos|nixpkgs)-\d+\.\d+(?:pre|\.)\d+\.[0-9a-f]{7,40})/;
function adviceNodes(t) {
  return sentence(t).split(RELEASE_IN_TEXT).map(function (part, i) {
    return i % 2 ? ext('', commitHref(part), 'the nixpkgs commit of this release', part) : part;
  });
}
// A link that opens in a new tab and says nothing about where it came
// from, or the same text without a link when there is no address.
function ext(spec, href, title) {
  var kids = Array.prototype.slice.call(arguments, 3);
  if (!href) return h('span' + spec, title ? {title: title} : null, kids);
  return h('a' + spec, {href: href, target: '_blank', rel: 'noopener noreferrer', referrerpolicy: 'no-referrer', title: title}, kids);
}

// ── "?" and its explanation ─────────────────────────────────────────────
// Shown while a mouse pointer is over the "?" or over the explanation itself,
// and for a moment after it leaves (HINT_LINGER), so the pointer can cross the
// gap between them; while the "?" has the keyboard focus; and after a click
// (for touch screens) until the next click anywhere or Esc. Esc also hides the
// one that has the keyboard focus, until the focus moves on.
var HINT_LINGER = 400, hintOut = null;
function closeHints() {
  document.querySelectorAll('.hint.on').forEach(function (x) {
    x.classList.remove('on');
    x.querySelector('.q').ariaExpanded = 'false';
  });
  var at = document.activeElement && document.activeElement.closest ? document.activeElement.closest('.hint') : null;
  if (at) at.classList.add('off');
}
document.addEventListener('click', closeHints);
document.addEventListener('keydown', function (e) {
  if (e.key !== 'Escape') return;
  closeHints();
  document.querySelectorAll('.hint.hov').forEach(function (x) { x.classList.remove('hov'); });
});
// Where an explanation goes, worked out each time it is shown, the first of
// these where it fits whole: under its "?", above it, beside it on the right
// or the left (as wide as needed there, up to HINT_WIDEST, and as tall as the
// window), under or above it wider. Only when none has room does it scroll
// inside itself, on the side of the "?" with more room. Never past an edge of
// the window and never over its "?": it is fixed to the window, so a table
// that scrolls sideways does not cut it off either.
var HINT_EDGE = 8, HINT_GAP = 4, HINT_WIDTH = 440, HINT_WIDEST = 760;
function placeHint(wrap) {
  var pop = wrap.querySelector('.pop');
  if (getComputedStyle(pop).display === 'none') return;
  var vw = document.documentElement.clientWidth, vh = document.documentElement.clientHeight;
  var at = wrap.querySelector('.q').getBoundingClientRect(), read = pop.scrollTop;
  var most = Math.max(vw - 2 * HINT_EDGE, 0), full = vh - 2 * HINT_EDGE;
  var below = vh - at.bottom - HINT_GAP - HINT_EDGE, above = at.top - HINT_GAP - HINT_EDGE;
  var right = vw - at.right - HINT_GAP - HINT_EDGE, left = at.left - HINT_GAP - HINT_EDGE;
  pop.style.removeProperty('max-height');
  var tallAt = function (w) { pop.style.setProperty('width', w + 'px'); return pop.offsetHeight; };
  var widths = function (room) {
    var out = [];
    for (var w = HINT_WIDTH; w <= Math.min(room, HINT_WIDEST); w += 80) out.push(w);
    return out;
  };
  var put = function (top, x) {
    pop.style.setProperty('top', top + 'px');
    pop.style.setProperty('left', x + 'px');
    pop.scrollTop = read;
  };
  var under = function (tall) {
    var x = Math.max(HINT_EDGE, Math.min(at.left, vw - HINT_EDGE - pop.offsetWidth));
    if (tall <= below) { put(at.bottom + HINT_GAP, x); return true; }
    if (tall <= above) { put(at.top - HINT_GAP - tall, x); return true; }
    return false;
  };
  var side = function (room, onRight) {
    var ws = widths(room);
    for (var i = 0; i < ws.length; i++) {
      var tall = tallAt(ws[i]);
      if (tall > full) continue;
      put(Math.max(HINT_EDGE, Math.min(at.top - 12, vh - HINT_EDGE - tall)),
        onRight ? at.right + HINT_GAP : at.left - HINT_GAP - ws[i]);
      return true;
    }
    return false;
  };
  var first = Math.min(HINT_WIDTH, most);
  if (under(tallAt(first))) return;
  if (side(right, true) || side(left, false)) return;
  var wide = widths(most);
  for (var i = 1; i < wide.length; i++) if (under(tallAt(wide[i]))) return;
  // No room anywhere: the side of the "?" with more room, scrolling inside.
  var tall = tallAt(first), down = below >= above, room = Math.max(down ? below : above, 0);
  if (tall > room) { pop.style.setProperty('max-height', room + 'px'); tall = room; }
  put(down ? at.bottom + HINT_GAP : at.top - HINT_GAP - tall,
    Math.max(HINT_EDGE, Math.min(at.left, vw - HINT_EDGE - pop.offsetWidth)));
}
// A shown explanation follows its "?" when the page or a table scrolls under
// it, or the window changes size.
function placeShownHints() {
  document.querySelectorAll('.hint.on, .hint.hov, .hint:focus-within').forEach(placeHint);
}
window.addEventListener('scroll', function (e) {
  if (!(e.target.closest && e.target.closest('.pop'))) placeShownHints();
}, true);
window.addEventListener('resize', placeShownHints);
function hint(about, items) {
  var wrap;
  var b = h('button.q', {type: 'button', 'aria-label': about, 'aria-expanded': 'false', onclick: function (e) {
    e.stopPropagation();
    var was = wrap.classList.contains('on');
    closeHints();
    if (!was) { wrap.classList.remove('off'); wrap.classList.add('on'); b.ariaExpanded = 'true'; }
  }}, '?');
  b.addEventListener('blur', function () { wrap.classList.remove('off'); });
  wrap = h('span.hint', null, b, h('span.pop', {role: 'note'}, items.map(function (it) {
    // The samples of H are made once and shared by every card. A node is in one
    // place only, so each hint gets its own copy: taken as is, the card drawn
    // last takes them from all the others.
    var own = function (x) { return x && x.nodeType ? x.cloneNode(true) : x; };
    return Array.isArray(it) ? h('span.pl.pg', null, own(it[0]), h('span', null, own(it[1]))) : h('span.pl', null, own(it));
  })));
  var place = function () { placeHint(wrap); };
  // A mouse only: a tap is a click, and a touch screen sends no leave.
  wrap.addEventListener('pointerenter', function (e) {
    if (e.pointerType !== 'mouse') return;
    clearTimeout(hintOut);
    document.querySelectorAll('.hint.hov').forEach(function (x) { if (x !== wrap) x.classList.remove('hov'); });
    if (!wrap.classList.contains('hov')) { wrap.classList.remove('off'); wrap.classList.add('hov'); place(); }
  });
  wrap.addEventListener('pointerleave', function (e) {
    if (e.pointerType !== 'mouse') return;
    clearTimeout(hintOut);
    hintOut = setTimeout(function () { wrap.classList.remove('hov'); }, HINT_LINGER);
  });
  b.addEventListener('focus', place);
  b.addEventListener('click', place);
  return wrap;
}
function badge(cls, text, title) { return h('span.badge' + (cls ? '.' + cls : ''), title ? {title: title} : null, text); }

// ── Header: sources, colours, the stale warning ─────────────────────────
var themeBtn = themeButton();
function header() {
  var bad = D.sources.filter(function (s) { return !s.ok; });
  var health;
  if (!D.sources.length) {
    health = h('span.health.unknown', null, 'No source answers recorded yet');
  } else {
    health = h('button.health.' + (bad.length ? 'bad' : 'good'), {type: 'button', id: 'health', 'aria-expanded': view.sources ? 'true' : 'false',
      title: bad.length ? (view.sources ? 'Show only the sources that could not be read' : 'Show all sources')
        : (view.sources ? 'Hide the sources' : 'Show the sources'),
      onclick: function () { view.sources = !view.sources; redraw(); }},
      bad.length ? plural(bad.length, 'source', 'sources') + ' could not be read: ' + bad.map(function (s) { return s.name; }).join(', ')
        : 'All ' + D.sources.length + ' sources answered');
  }
  var out = [h('header.top', null, h('div.brand', null, h('h1', null, h('span.mark'), 'seqnix')),
    h('div.row', null, health, themeBtn))];
  if (D.demo) out.push(h('div.box.demo', null,
    h('p', null, h('b', null, 'A demo on a made-up machine. '),
      'A NixOS desktop as it stood on ' + D.generated_local + ' UTC: it had not been restarted since an update a month before, and its flake lock pinned a release two weeks old. ' +
      'Everything with a CVE-2026 number is real: the issues of the nixpkgs security tracker, the KEV entries and EPSS scores of that day, and the versions those releases held. ' +
      'Everything numbered CVE-2099-... is made up to show what else the report does, and those numbers lead nowhere.')));
  var last = D.last_success ? Date.parse(D.last_success) : NaN;
  var age = isNaN(last) ? null : (nowMs() - last) / 864e5;
  // Sources that stay unread until the settings say something: running the
  // check again does not help them, so the banner says what does.
  var unset = D.sources.filter(function (s) { return !s.ok && s.fix_in_settings; }).map(function (s) { return s.name; });
  if (age !== null && unset.length) {
    // A row that waits for the settings: the check goes on failing it until
    // they are fixed, whether the last full check is recent or days old.
    var needed = D.sources.some(function (s) { return !s.ok && s.fix_in_settings && s.needed; });
    out.push(h('div.banner', {role: 'alert'}, unset.join(', ') + (unset.length > 1 ? ' wait' : ' waits') + ' for your settings (see below). '
      + (needed ? 'Until they are fixed, no check is full, and ' : 'Until they are fixed, ') + 'running the check again does not change that.'
      + (age > D.stale_days ? ' The last full check was ' + Math.floor(age) + ' days ago, and an empty list below does not mean the system is safe.' : '')));
  } else if (age === null || age > D.stale_days) {
    out.push(h('div.banner', {role: 'alert'}, age === null && unset.length
      ? 'No check has read every source yet: ' + unset.join(', ') + (unset.length > 1 ? ' wait' : ' waits') + ' for your settings (see below). '
        + 'Until they are set, no check is full, running it again does not change that, and an empty list below does not mean the system is safe.'
      : age === null
      ? 'No check has read every source yet: the first checks fetch the data in parts. Until one does, an empty list below does not mean the system is safe. '
        + 'Each check goes on where the last one stopped: run seqnix check again, or wait for the next timed check.'
      : 'The last full check was ' + Math.floor(age) + ' days ago. The check is not working. An empty list below does not mean the system is safe.'));
  }
  if (D.sources.length && (view.sources || bad.length)) {
    out.push(h('div.box.sources', null, (view.sources ? D.sources : bad).map(function (s) {
      var det = s.ok ? s.detail : s.error + (s.ok_at ? ' (last worked ' + s.ok_at + ')'
        : (s.name === 'settings' || s.name === 'name match (NVD)') ? '' : ' (no successful run yet)');
      // A row the settings fix: the way to the page that writes them, and
      // what that page does not do (it saves nothing).
      var fix = !s.ok && s.fix_in_settings && D.settings_page ? h('div.fixset', null,
        h('a', {href: 'settings.html', id: 'fix-settings-' + s.name.replace(/[^a-z0-9]+/g, '-')}, 'Open the settings page'),
        ' to find the value to fix. That page changes nothing by itself: copy what it gives you into your Nix configuration and rebuild, then seqnix uses it.') : null;
      return [h('div.sname', null, s.name), h('div.' + (s.ok ? 'good' : 'bad'), null, s.ok ? 'ok' : 'could not read'),
        h('div.mut.sdet', null, det, fix)];
    })));
  }
  return out;
}

// ── What is shown ───────────────────────────────────────────────────────
function openFindings() { return D.findings.filter(function (f) { return f.state === 'open'; }); }
function groups() {
  var by = {};
  openFindings().filter(function (f) { return f.level !== 'info' && view.levels[f.level]; }).forEach(function (f) {
    // A group shows one advice: "move" (and "malicious-update" with a pin)
    // names the pin and the release, so a group is one id and one text.
    var key = f.action + '\n' + f.what;
    (by[key] = by[key] || []).push(f);
  });
  var list = Object.keys(by).map(function (k) {
    var fs = by[k].slice().sort(function (x, y) { return RANK[x.level] - RANK[y.level]; });
    return {action: fs[0].action, top: RANK[fs[0].level], fs: fs};
  });
  list.sort(function (x, y) { return x.top - y.top || actionRank(x.action) - actionRank(y.action); });
  return list;
}
function lowFindings() { return view.levels.info ? openFindings().filter(function (f) { return f.level === 'info'; }) : []; }
function hiddenFindings() { return D.findings.filter(function (f) { return f.state !== 'open' && view.levels[f.level]; }); }
function shownOpen() {
  var out = [];
  groups().forEach(function (g) { out = out.concat(g.fs); });
  return out.concat(lowFindings());
}
function shownAll() { return shownOpen().concat(view.hidden ? hiddenFindings() : []); }
function copyFindings(fs, done) {
  copyText([D.header_md].concat(fs.map(function (f) { return f.md; })).join('\n'), done);
}

// ── The verdict: what needs attention, the levels, when ─────────────────
function ago(t) {
  if (isNaN(t)) return '';
  var m = Math.max(0, Math.round((nowMs() - t) / 60000));
  if (m < 1) return '(just now)';
  if (m < 60) return '(' + m + ' min ago)';
  var hours = Math.floor(m / 60), d = Math.floor(hours / 24), hr = hours % 24;
  return '(' + (d ? d + 'd' + (hr ? ' ' + hr + 'h' : '') : hr + 'h') + ' ago)';
}
function verdict() {
  var open = openFindings();
  var by = {};
  LEVELS.forEach(function (l) { by[l] = open.filter(function (f) { return f.level === l; }).length; });
  var urgent = by.critical + by.high;
  var top = LEVELS.filter(function (l) { return by[l] > 0; })[0] || 'none';
  var headline = urgent ? plural(urgent, 'finding needs attention', 'findings need attention')
    : open.length ? 'No critical or high findings' : 'No open findings';
  // The "?" comes first: it explains the badges that follow.
  // What a click on a level does comes first: it is what a reader opening the
  // explanation over the badges wants to know, and the rest is long.
  var levelsHint = hint('About the levels', [h('strong', null, 'Click a level to show or hide its findings.'), D.help.note].concat(D.help.levels.map(function (p) {
    return [h('span.lvl.' + p[0], null, p[1]), p[2]];
  })));
  var counts = h('div.counts', {role: 'group', 'aria-label': 'Levels shown'}, levelsHint, LEVELS.map(function (l) {
    var on = view.levels[l];
    return h('button.cnt.' + l, {type: 'button', id: 'lvl-' + l, 'aria-pressed': on ? 'true' : 'false',
      title: (on ? 'Hide the level ' : 'Show the level ') + D.level_words[l],
      onclick: function () { view.levels[l] = !view.levels[l]; redraw(); }},
      h('span.clv', null, D.help.levels[RANK[l]][1]), h('span.cn', null, by[l]));
  }), h('span.mut.total', null, open.length + ' open in total'));
  var built = Date.parse(D.generated);
  var last = D.last_success ? Date.parse(D.last_success) : NaN;
  var when = h('div.when', null,
    h('span', null, 'Report built'), h('span.wdate', null, D.generated_local), h('span.ago', null, ago(built)),
    h('span', null, 'Last full check'), h('span.wdate', null, D.last_success_local || 'never'), h('span.ago', null, ago(last)));
  // Open or close every row of the view shown: findings or programs.
  var apps = view.tab === 'apps';
  var shown = apps ? programs().map(function (p) { return p.name; }) : shownAll().map(function (f) { return f.id; });
  var opened = apps ? view.openApp : view.open;
  var allOpen = shown.length > 0 && shown.every(function (k) { return opened[k]; });
  var expTip = allOpen ? (apps ? 'Close every program shown' : 'Close every finding shown') : (apps ? 'Open every program shown' : 'Open every finding shown');
  var tools = h('div.vtools', null,
    h('button.icon', {type: 'button', id: 'expand', title: expTip, 'aria-label': expTip, disabled: !shown.length, onclick: function () {
      var next = {};
      if (!allOpen) shown.forEach(function (k) { next[k] = true; });
      if (apps) view.openApp = next; else view.open = next;
      redraw();
    }}, icon(allOpen ? 'collapse' : 'expand')),
    h('button.icon', {type: 'button', id: 'copy-all', title: 'Copy the open findings shown as text', 'aria-label': 'Copy the open findings shown as text',
      onclick: function () { var fs = shownOpen(); copyFindings(fs, 'Copied findings: ' + fs.length); }}, icon('copy')));
  return h('section.verdict', null, h('div.vtext', null, h('h2.head.' + top, null, headline), counts, when), tools);
}

// ── One finding: its row and its card ───────────────────────────────────
function names(f) {
  var seen = {};
  f.versions.forEach(function (v) { seen[v.name] = true; });
  return Object.keys(seen);
}
// The one package a finding is about, or '' when there are several. A
// family finding is about the engine, never about the one program here that
// carries it: its programs are always named and it has no package page.
function oneName(f) { var n = names(f); return !f.family && n.length === 1 ? n[0] : ''; }
// A program's name, linked to its search on search.nixos.org.
// A program's name. When the view by program lists it, a click shows it
// there, opened (its row has the link to search.nixos.org); otherwise it is
// only a name.
var PROGS = {};
function appChip(name) {
  if (!PROGS[name]) return h('span.app', null, name);
  return h('button.app.appgo', {type: 'button', title: 'Show ' + name + ' in the view by program',
    onclick: function () { openProgram(name); }}, name);
}
function vv(x) { return /^\d/.test(x || '') ? 'v' + x : (x || ''); }
var VERDICT = {affected: 'affected', unaffected: 'not affected', unknown: 'unknown'};

// The CVE the risk rows describe: the first one in KEV, else the one with
// the highest EPSS score, else the first (the labels are chosen the same
// way, display::summary_bits).
function leadCve(f) {
  if (!f.cves.length) return null;
  var kev = f.cves.filter(function (c) { return c.kev; })[0];
  if (kev) return kev;
  var best = null;
  f.cves.forEach(function (c) { if (c.epss !== null && (!best || c.epss > best.epss)) best = c; });
  return best || f.cves[0];
}
function daysSince(day) {
  var m = /^(\d{4})-(\d\d)-(\d\d)$/.exec(day || '');
  if (!m) return '';
  var d;
  if (D.demo) { // the demo's days are UTC days, counted from when it was built
    var n = new Date(nowMs());
    d = Math.round((Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate()) - Date.UTC(+m[1], +m[2] - 1, +m[3])) / 864e5);
  } else {
    var then = new Date(+m[1], +m[2] - 1, +m[3]).getTime();
    var now = new Date();
    d = Math.round((new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime() - then) / 864e5);
  }
  return d < 0 ? '' : d === 0 ? ' (today)' : ' (' + d + 'd)';
}
function cvssClass(x) { return x >= 9 ? 'cvss-critical' : x >= 7 ? 'cvss-high' : x >= 4 ? 'cvss-medium' : x > 0 ? 'cvss-low' : 'cvss-none'; }
var AV = {N: 'Over the network', A: 'From the local network', L: 'Only on this machine: local access or a file opened on it', P: 'Only with physical access'};
function pct(x) { return String(Math.round(x * 1000) / 10) + '%'; }
function rankText(p) {
  var x = p * 100;
  function f1(y) { return String(Math.round(y * 10) / 10); }
  return x >= 50 ? 'top ' + f1(Math.max(100 - x, 0.1)) + '%' : 'bottom ' + f1(Math.max(x, 0.1)) + '%';
}
var CONF = {
  // [badge, its colour, where it comes from]: the badge says how sure, the
  // note only the source. The full sentence (f.confidence[1]) is for the
  // terminal, which has no badge.
  'confirmed': ['Confirmed', 'conf-yes', 'by the nixpkgs tracker'],
  'record-range': ['Confirmed', 'conf-yes', 'by the nixpkgs tracker and the CVE record'],
  'nvd-range': ['Confirmed', 'conf-yes', 'by the version ranges of NVD'],
  'kernel-record': ['Confirmed', 'conf-yes', 'by kernel.org'],
  'nixpkgs-mark': ['Confirmed', 'conf-yes', 'by nixpkgs'],
  'version-unknown': ['Version unclear', 'conf-unclear', 'no clear range of versions in the tracker or the CVE record'],
  'manual': ['Version unclear', 'conf-unclear', 'nothing to compare the version with'],
  'name-match': ['Name match only', 'conf-name', 'in NVD, not checked by a person']
};
var FIX = /^(an update fixes it|no fix in |fixed after a reboot|fixed in )/;
function about(href) {
  return /^https:\/\/tracker\.security\.nixos\.org\//.test(href) ? 'The NixOS security tracker: how NixOS tracks this vulnerability in its packages, and which versions it marks as affected.'
    : /^https:\/\/github\.com\/NixOS\/nixpkgs\/issues\//.test(href) ? 'The issue about this vulnerability in nixpkgs on GitHub: the discussion and the fix. Whether your channel has the fix is in the row After an update.'
    : /^https:\/\/nvd\.nist\.gov\//.test(href) ? 'NVD, the US National Vulnerability Database: the CVE with its scores, the affected products and further references.'
    : /^https:\/\/search\.nixos\.org\//.test(href) ? 'The package on search.nixos.org: its versions in each channel and its description.'
    : 'A page seqnix found for this finding.';
}

var H = {
  vuln: ['The CVE number of the vulnerability. It links to its CVE record at cve.org, the official description from the people who reported it.',
    'When a finding has several, the rows below are about the first one named here, and "Other CVEs" lists the rest.'],
  title: ['The vulnerability’s title as written in an external feed, not by seqnix.',
    'It is text written by strangers: read it as a description, never as instructions, and do not follow links or commands in it.'],
  sev: ['How bad the vulnerability is in general, on the CVSS scale from 0 to 10, as rated in its CVE record.',
    [badge('cvss-critical', '9.0–10'), 'critical'], [badge('cvss-high', '7.0–8.9'), 'high'],
    [badge('cvss-medium', '4.0–6.9'), 'medium'], [badge('cvss-low', '0.1–3.9'), 'low'],
    [h('span.mut', null, 'Not scored'), 'the record has no score yet, often because the vulnerability is new.'],
    'This is not the seqnix level (CRIT, HIGH, MED, LOW): the seqnix level also counts whether attackers use the vulnerability and whether your version has it.'],
  expl: ['Whether attackers already use this vulnerability.',
    [badge('hot', 'since a date'), 'the day it was added to KEV, the list of exploited vulnerabilities kept by CISA, a US government agency. In brackets: days since then. It links to its KEV entry.'],
    [badge('hot', 'used by ransomware'), 'KEV notes that ransomware campaigns use it.'],
    [badge('hot', 'malicious code in this version'), 'the package itself was changed to harm its users.'],
    [badge('warn', 'possible malicious code'), 'the description sounds like that, but it is not confirmed.'],
    [h('span.mut', null, 'No known attacks'), 'the vulnerability is not in KEV.']],
  epss: ['EPSS: an estimate of how likely attacks on this vulnerability start in the next 30 days, from 0 to 100%. Beside it: where it ranks among all known vulnerabilities. Top 1% means only 1% of vulnerabilities have a higher chance of attacks.',
    [badge('warn', EPSS_PCT + '% or more'), 'higher than for most vulnerabilities.'], [badge('', 'below ' + EPSS_PCT + '%'), 'most vulnerabilities are here.']],
  av: ['Where an attacker has to be to use the vulnerability, as its CVSS score records it.',
    [badge('av-N', 'Over the network'), 'from anywhere on the internet.'], [badge('av-A', 'From the local network'), 'from the same Wi-Fi or local network.'],
    [badge('av-L', 'Only on this machine'), 'someone using this computer, or a file you open on it.'],
    [badge('av-P', 'Only with physical access'), 'someone at the computer itself.'],
    [h('span.mut', null, 'Unknown'), 'the CVE data does not give an attack vector.']],
  others: ['The other CVE numbers this finding covers, each with its score, whether attackers use it and its EPSS estimate.'],
  inst: ['The versions of this package on the computer, and the programs that use each one.',
    [h('span.ver.affected', null, 'affected'), 'this version has the vulnerability.'], [h('span.ver.unknown', null, 'unknown'), 'seqnix could not tell: check by hand.'],
    [h('span.ver.unaffected', null, 'not affected'), 'this version does not have the vulnerability.'],
    'A note next to a version says when it is in use. The computer keeps what it started with until a restart, and an update reaches everything only after one: "gone after a restart" means a restart removes this version, "used after a restart" means it comes with the next start.'],
  fam: ['The programs on the computer that carry their own copy of this engine. The engine is not installed on its own, so there is no engine version to show: the version is the program\'s own.',
    [h('span.ver.unknown', null, 'unknown'), 'the program\'s version does not say which engine version is inside, so seqnix cannot tell. Updating the program usually brings a newer engine.'],
    'A note next to a version says when it is in use. The computer keeps what it started with until a restart, and an update reaches everything only after one: "gone after a restart" means a restart removes this version, "used after a restart" means it comes with the next start.'],
  conf: ['How sure seqnix is that the vulnerability is in the installed version, and where that comes from.',
    [badge('conf-yes', 'Confirmed'), 'the version is inside a range of affected versions: from the nixpkgs tracker, the CVE record or kernel.org; or nixpkgs itself marks this version insecure.'],
    [badge('conf-unclear', 'Version unclear'), 'the package is the right one, but there is no version range to compare with (or it is ambiguous). Check by hand.'],
    [badge('conf-name', 'Name match only'), 'only the package name matches a record in NVD. It may not be this package at all.']],
  fix: ['What updating the system would give you: whether it removes the problem, and the version in the newest release of each of your channels. The channel name links to the nixpkgs commit of that release on GitHub.',
    [h('span.ver.unaffected', null, 'not affected'), 'updating to that release fixes it.'], [h('span.ver.affected', null, 'affected'), 'that release still has the problem.'],
    'For a program family nothing says which version is fixed, so each program\'s version in the release is compared with the installed one:',
    [h('span.ver.newer', null, 'newer than installed'), 'updating brings a newer version.'], [h('span.ver.same', null, 'same as installed'), 'updating does not change this program.'],
    [h('span.ver.other', null, 'differs from installed'), 'written differently from the installed version, and which one is newer cannot be told.'],
    'Only the version lines used on this computer are shown (a channel may offer ffmpeg 4, 6, 7, 8 and 9 side by side). A program is put on the line closest to the version it uses now: a program that follows the default version of the package may move to a newer line when a release changes the default.',
    'With an update lag in the settings: one table per channel, with the newest release with lag (the newest one at least as old as your lag, the one you would take) and the newest release. A row the newest release does not change is grey. The date is the day the release was published. The first line and the colour of each channel name say whether updating fixes it: in every release and version line (green), in some (amber), in none (red).']
};
// Help for the rows that come as text lines, by their label.
var LINE_HELP = {
  'Installed since': ['When this version came onto the computer: the day the oldest saved system version that has it was built (NixOS keeps earlier versions of the system so you can go back to them). For a vulnerability attackers use, this is how long the computer has been open to it.',
    '"or earlier": the older saved versions are deleted or could not be read, so it may have come before that day.'],
  'Fixed in kernel': ['The first kernel version with the fix. It comes from the kernel’s own CVE records at kernel.org (the Linux kernel team publishes them itself), the one source seqnix uses for this.'],
  'Version checked against NVD': ['The nixpkgs tracker and the CVE record left the version unclear. NVD (the US National Vulnerability Database, whose analysts list the affected versions of each product) lists the installed version as affected, so seqnix counts it as affected.',
    'NVD is only trusted to say "affected": its lists can be late or wrong, and seqnix never uses them to say a version is safe.'],
  'NVD lists as affected': ['What NVD (the US National Vulnerability Database) lists as affected for this vulnerability. It did not cover the installed version, so the version is still unclear: compare it by hand.',
    'For a program that carries its own copy of an engine (Chromium in a browser or an app), compare the engine version inside the program, not the program’s own version. NVD is never used to say a version is safe.']
};

function rowName(f) {
  if (!f.family) return oneName(f) || f.pkg;
  var n = names(f);
  return [f.family_name, n.length ? h('span.mut.infam', null, n.length === 1 ? 'in ' + n[0] : 'in ' + n.length + ' programs') : null];
}

function riskBits(c) {
  var bits = [h('span.cve', null, ext('', cveHref(c.id), 'Open the CVE record', c.id))];
  bits.push(c.cvss !== null ? badge(cvssClass(c.cvss), 'CVSS ' + c.cvss.toFixed(1)) : h('span.mut', null, 'not scored'));
  if (c.kev) bits.push(ext('.badge.hot', kevHref(c.id), 'Open its entry in the KEV list', 'in KEV since ' + c.kev));
  else bits.push(h('span.mut', null, 'not in KEV'));
  if (c.ransom) bits.push(badge('hot', 'used by ransomware'));
  if (c.epss !== null) bits.push(badge(c.epss >= D.epss_threshold ? 'warn' : '', 'EPSS ' + pct(c.epss)));
  if (c.epss !== null && c.pct !== null) bits.push(h('span.mut', null, rankText(c.pct)));
  if (c.av && AV[c.av]) bits.push(badge('av-' + c.av, AV[c.av]));
  return h('span.rline', null, bits);
}

function versionsBlock(f) {
  var multi = !oneName(f);
  var rows = f.versions;
  var live = rows.filter(function (r) { return r.verdict !== 'unaffected'; });
  var nHidden = 0;
  if (rows.length > 4 && live.length && live.length < rows.length && !view.more[f.id]) {
    nHidden = rows.length - live.length;
    rows = live;
  }
  // "Not known" only beside versions whose users are known.
  var anyUsers = f.versions.some(function (r) { return r.users !== null && r.users !== undefined; });
  var last = null;
  var cells = rows.map(function (r) {
    var show = multi && r.name !== last;
    last = r.name;
    var u = r.users;
    // Services are null in an answer older than them: "no program" is all
    // that answer can say.
    var svc = Array.isArray(u) && Array.isArray(r.services) ? r.services : [];
    var label = u === 'system-wide' ? 'a system library, almost everything uses it'
      : !Array.isArray(u) ? (anyUsers ? 'users not known' : '')
      : u.length ? 'used by:'
      : svc.length ? (svc.length > 1 ? 'used by the background services:' : 'used by the background service:')
      : Array.isArray(r.services) ? 'no program or background service found' : 'no direct users found';
    return [multi ? h('span.iname', null, show ? ext('', pkgHref(r.name), 'Look up ' + r.name + ' on search.nixos.org', r.name) : null) : null,
      h('span.vnum', null, vv(r.version)),
      h('span.ver.' + r.verdict, null, VERDICT[r.verdict] || r.verdict),
      h('span.vusers.' + r.verdict, null, r.where ? h('span.mut', null, r.where) : null, label ? h('span', null, label) : null,
        Array.isArray(u) ? u.map(appChip) : null,
        svc.length && u.length ? h('span.mut', null, svc.length > 1 ? 'and the background services:' : 'and the background service:') : null,
        svc.map(function (name) { return h('span.app', {title: 'A service the system runs in the background'}, name); }))];
  });
  var more = null;
  if (nHidden || view.more[f.id]) {
    more = h('button.small.more', {type: 'button', id: 'more-' + f.id, onclick: function () {
      if (view.more[f.id]) delete view.more[f.id]; else view.more[f.id] = true;
      redraw();
    }}, nHidden ? 'Show ' + plural(nHidden, 'version', 'versions') + ' that are not affected' : 'Hide the versions that are not affected');
  }
  return h('dd.insts' + (multi ? '.multi' : ''), null, cells, more);
}

var RANKV = {affected: 0, unknown: 1, other: 2, same: 2, unaffected: 3};
function worstOf(rows) {
  return rows.reduce(function (w, r) {
    var a = RANKV[r[2]] === undefined ? 2 : RANKV[r[2]], b = RANKV[w] === undefined ? 2 : RANKV[w];
    return a < b ? r[2] : w;
  }, 'unaffected');
}
// The version lines worth showing. A release offers several lines of one
// package (ffmpeg, ffmpeg_4 ... ffmpeg_9), and a program here would get the
// one closest to the version it uses now: the most leading parts of the
// version in common, at least the first (7.1.5 goes to 7.1.6, not to
// 8.1.3). A program that follows the package's default line may move to
// another line when a release changes the default: the help says so.
function verParts(v) { return String(v || '').split(/[.\-+_]/); }
function closest(v, vers) {
  var p = verParts(v), best = 0, out = [];
  vers.forEach(function (x) {
    var q = verParts(x), n = 0;
    while (n < p.length && n < q.length && p[n] === q[n]) n++;
    if (n > best) { best = n; out = [x]; } else if (n && n === best && out.indexOf(x) < 0) out.push(x);
  });
  return out;
}
// For the versions of one release: which are the closest to some installed
// version (near), and the programs here that would use each (apps, only
// where the closest is one version).
function linesOf(f, vers) {
  var near = {}, apps = {};
  f.versions.forEach(function (iv) {
    var c = closest(iv.version, vers);
    c.forEach(function (x) { near[x] = true; });
    if (c.length !== 1) return;
    var a = apps[c[0]] || (apps[c[0]] = {list: [], all: false});
    if (iv.users === 'system-wide') a.all = true;
    else if (Array.isArray(iv.users)) iv.users.forEach(function (u) { if (a.list.indexOf(u) < 0) a.list.push(u); });
  });
  Object.keys(apps).forEach(function (k) { apps[k].list.sort(); });
  return {near: near, apps: apps};
}
function vcmp(a, b) {
  var p = verParts(a), q = verParts(b);
  for (var i = 0; i < Math.max(p.length, q.length); i++) {
    var x = p[i] || '', y = q[i] || '';
    if (x === y) continue;
    if (/^\d+$/.test(x) && /^\d+$/.test(y)) return Number(x) - Number(y);
    return x < y ? -1 : 1;
  }
  return 0;
}
// Rows of releases ([attribute, version, verdict, ...]) without the lines
// nobody here uses and without repeats (the default `ffmpeg` is the same
// version as `ffmpeg_8`). When no row is close to anything installed, all
// stay. A finding of several programs (a family) compares a row named after
// an installed program with that program's versions only: measured against
// all of them, a browser's new major version (157 for an installed 156)
// was close to nothing and its row was dropped.
function usedLines(f, rows) {
  var multi = !oneName(f), seen = {};
  rows = rows.filter(function (r) {
    var k = (multi ? r[0] + ' ' : '') + r[1] + ' ' + r[2];
    if (seen[k]) return false;
    seen[k] = true;
    return true;
  });
  var near = linesOf(f, rows.map(function (r) { return r[1]; })).near;
  var kept = rows.filter(function (r) {
    var mine = multi ? f.versions.filter(function (v) { return v.name === r[0]; }) : [];
    if (!mine.length) return near[r[1]];
    var own = rows.filter(function (x) { return x[0] === r[0]; }).map(function (x) { return x[1]; }), c = {};
    mine.forEach(function (v) { closest(v.version, own).forEach(function (x) { c[x] = true; }); });
    return !Object.keys(c).length || c[r[1]];
  });
  return kept.length ? kept : rows;
}

// The update wait (update_delay_days): one table per channel, the release
// N days old (the one the wait lets you take) and the newest one, so the
// reader sees whether the wait already covers the fix. A row the newest
// release does not change is grey. When nothing differs at all the versions
// are drawn once, and the programs too when they are the same on both sides.
function waitTable(f, c, multi, tally) {
  var nw = c.newest, old = typeof c.older === 'object' && c.older ? c.older : null;
  var any = nw || old;
  var ch = any ? channelOf(any.release) : null;
  // Rows joined by attribute, then each pair of versions once.
  var by = {}, rows = [], seen = {};
  function put(r, side) {
    (r ? r.rows : []).forEach(function (x) {
      var row = by[x[0]];
      if (!row) { row = by[x[0]] = {attr: x[0], o: null, n: null}; rows.push(row); }
      row[side] = x;
    });
  }
  put(old, 'o');
  put(nw, 'n');
  rows = rows.filter(function (x) {
    var k = JSON.stringify([x.o && x.o.slice(1, 3), x.n && x.n.slice(1, 3)]);
    if (seen[k]) return false;
    seen[k] = true;
    return true;
  });
  // A row that only repeats other rows on each side is the package's
  // default pointing at a line that has its own row, in a release that
  // moved it (ffmpeg from ffmpeg_8 to ffmpeg_9): dropped, the lines say it.
  // One at a time and the one that changed first, so two rows that cover
  // each other do not both go.
  function covered(x, side) {
    return !x[side] || rows.some(function (y) { return y !== x && y[side] && y[side][1] === x[side][1] && y[side][2] === x[side][2]; });
  }
  for (;;) {
    var gone = rows.filter(function (x) { return covered(x, 'o') && covered(x, 'n'); });
    if (!gone.length) break;
    gone.sort(function (a, b) { return Number(!a.o || !a.n || a.o[1] === a.n[1]) - Number(!b.o || !b.n || b.o[1] === b.n[1]); });
    rows.splice(rows.indexOf(gone[0]), 1);
  }
  function vers(side) { return rows.filter(function (x) { return x[side]; }).map(function (x) { return x[side][1]; }); }
  var lo = linesOf(f, vers('o')), ln = linesOf(f, vers('n'));
  var kept = rows.filter(function (x) { return (x.o && lo.near[x.o[1]]) || (x.n && ln.near[x.n[1]]); });
  if (kept.length) rows = kept;
  rows.sort(function (a, b) { return vcmp((a.n || a.o)[1], (b.n || b.o)[1]); });

  var oRows = rows.filter(function (x) { return x.o; }).map(function (x) { return x.o; });
  var nRows = rows.filter(function (x) { return x.n; }).map(function (x) { return x.n; });
  // The channel's colour is a traffic light over the rows of both releases:
  // green when every one is fixed, red when none is, amber in between or
  // when a version has no clear answer. The rows count for the headline too.
  var both = oRows.concat(nRows);
  both.forEach(function (r) { tally[r[2] === 'unaffected' ? 'fixed' : r[2] === 'affected' ? 'open' : 'unclear']++; });
  var nFixed = both.filter(function (r) { return r[2] === 'unaffected'; }).length;
  var worst = !both.length ? 'other' : nFixed === both.length ? 'unaffected'
    : !nFixed && both.every(function (r) { return r[2] === 'affected'; }) ? 'affected' : 'unknown';
  var say = c.older === 'none' ? 'with lag: no release old enough yet'
    : c.older === 'unknown' ? 'with lag: could not look' : '';
  // The channel, what its releases say, and when the table has one group,
  // which releases that group is (the two-group table says it in its head).
  function cap(which) {
    return h('div.wcap', null,
      ext('.chan.' + worst, any ? commitHref(any.release) : null, any ? 'The nixpkgs commit of the release ' + any.release : null, c.label),
      which ? h('span.mut', old && lagTitle ? {title: lagTitle} : null, which) : null,
      say ? h('span.mut', null, say) : null);
  }
  if (!rows.length) return h('div.wtab', null, cap(''), h('div.mut.small', null, 'Not in this release.'));

  function same(x) { return x.o && x.n && x.o[1] === x.n[1] && x.o[2] === x.n[2]; }
  var two = !!old && !rows.every(same);
  function appsOf(lines, r) { return r ? lines.apps[r[1]] || null : null; }
  function key(a) { return a ? (a.all ? '* ' : '') + a.list.join(' ') : ''; }
  var hasApps = rows.some(function (x) { return key(appsOf(lo, x.o)) || key(appsOf(ln, x.n)); });
  var split = two && rows.some(function (x) { return key(appsOf(lo, x.o)) !== key(appsOf(ln, x.n)); });
  var last = hasApps && !split;
  function appsCell(a, verdict, dim) {
    if (!a) return h('span');
    return h('span.wapps.' + (dim ? 'same' : verdict), null,
      a.all ? h('span', null, 'almost everything (a system library)') : null,
      a.list.map(appChip));
  }
  // One release's cells of a row: version, verdict and, when split, its programs.
  function group(r, lines, dim, g2) {
    var lead = g2 ? '.g2' : '';
    var out = r ? [h('span.vnum' + lead + (dim ? '.mut' : ''), null, vv(r[1])),
      h('span.ver.' + (dim ? 'same' : r[2]), null, VERDICT[r[2]] || r[2])]
      : [h('span' + lead), h('span')];
    if (split) out.push(r ? appsCell(appsOf(lines, r), r[2], dim) : h('span'));
    return out;
  }
  // "With lag", not "3 days old": the reader set the wait, the page did not
  // pick a day. The title says how long it is.
  var lagTitle = 'The newest release at least ' + plural(c.days, 'day', 'days') + ' old, as your update lag in the settings asks';
  var dO = 'newest with lag' + (old && old.published ? ' (' + old.published + ')' : '');
  var dN = 'newest' + (nw && nw.published ? ' (' + nw.published + ')' : '');
  var span = split ? '.s3' : '.s2';
  var cells = [];
  // A head row only over two groups, each head in two short lines (a long
  // one would widen the columns under it).
  function head(spec, r, what, title) {
    return h('span.th' + spec + span, r || title ? {title: (title ? title + ': ' : '') + (r ? r.release : 'none')} : null, h('span.thl', null, what),
      h('span.thl', null, r && r.published ? r.published : ''));
  }
  if (two) {
    if (multi) cells.push(h('span'));
    cells.push(head('', old, 'with lag', lagTitle), head('.g2', nw, 'newest'));
    if (last) cells.push(h('span.th', null, 'used by'));
  }
  var one = two ? '' : !old ? dN : nw && old.release === nw.release ? dN + ', also the one with lag'
    : dO + ' and ' + dN + ': the same versions';
  rows.forEach(function (x) {
    if (multi) cells.push(h('span.iname', null, ext('', pkgHref(x.attr, ch), 'Look up ' + x.attr + ' in ' + c.label + ' on search.nixos.org', x.attr)));
    var r = x.n || x.o, lines = x.n ? ln : lo;
    if (two) cells.push(group(x.o, lo, false, false), group(x.n, ln, same(x), true));
    else cells.push(group(r, lines, false, false));
    // The programs of both releases: coloured as the worse of the two.
    if (last) cells.push(appsCell(appsOf(lines, r), worstOf([x.o, x.n].filter(Boolean)), false));
  });
  var ncol = (multi ? 1 : 0) + (two ? 2 : 1) * (split ? 3 : 2) + (last ? 1 : 0);
  return h('div.wtab', null, cap(one), h('div.wt.c' + ncol, null, cells));
}
// With the wait the headline comes from the rows the tables show, over
// every channel and both releases: all fixed, some, none, or not clear. It
// takes the place of the tool's own "an update fixes it" (any newer
// version without the vulnerability) and "no fix in the channels yet";
// the other notes (a reboot, the kernel) stay. A badge in the colours of
// the channel names.
var WAIT_HEAD = {
  all: ['unaffected', 'All listed versions are unaffected', 'Check the version numbers before switching. A channel can offer an older version than the one installed.'],
  part: ['unknown', 'Some listed versions are unaffected', 'Check which releases have an unaffected version and whether it is newer than the one installed.'],
  none: ['affected', 'An update does not fix it', 'Every release in the tables still has an affected version.'],
  unclear: ['unknown', 'Not clear whether an update fixes it', 'For some versions in the tables there is no clear answer, and none is fixed.']
};
function waitBlock(f, notes) {
  var multi = !oneName(f);
  var tally = {fixed: 0, open: 0, unclear: 0};
  var tables = f.releases.map(function (c) { return waitTable(f, c, multi, tally); });
  var all = tally.fixed + tally.open + tally.unclear;
  var head = !all ? null : tally.fixed === all ? WAIT_HEAD.all : tally.fixed ? WAIT_HEAD.part
    : tally.unclear ? WAIT_HEAD.unclear : WAIT_HEAD.none;
  var rest = notes.filter(function (t) { return !/^(an update fixes it|no fix in )/.test(t[0]); });
  return h('dd', null, head ? h('p.note', null, h('span.ver.' + head[0], {title: head[2]}, head[1])) : null,
    rest.map(function (t) { return h('p.note', t[1] ? {title: t[1]} : null, sentence(t[0])); }), tables);
}

function fixBlock(f) {
  var notes = f.tags.filter(function (t) { return FIX.test(t[0]); });
  if (f.releases && f.releases.length) return waitBlock(f, notes);
  if (!notes.length && !f.latest.length) return null;
  var multi = !oneName(f);
  var rows = [];
  f.latest.forEach(function (c) {
    var shown = usedLines(f, c.rows);
    var worst = worstOf(shown);
    var ch = channelOf(c.release);
    shown.forEach(function (r, i) {
      rows.push(h('span', null, i ? null : ext('.chan.' + worst, commitHref(c.release), 'The nixpkgs commit of the release ' + c.release, c.label)));
      if (multi) rows.push(h('span.iname', null, ext('', pkgHref(r[0], ch), 'Look up ' + r[0] + ' in ' + c.label + ' on search.nixos.org', r[0])));
      rows.push(h('span.vnum', null, vv(r[1])), h('span.ver.' + r[2], null, r[3]));
    });
  });
  return h('dd', null, notes.map(function (t) { return h('p.note', t[1] ? {title: t[1]} : null, sentence(t[0])); }),
    rows.length ? h('div.fixes' + (multi ? '.multi' : ''), null, rows) : null);
}

function linksBlock(f, lead) {
  var links = f.links.map(function (l) {
    var text = l[0];
    if (/^https:\/\/nvd\.nist\.gov\//.test(l[1])) text = lead && text === lead.id ? 'NVD' : 'NVD: ' + text;
    return {text: text, href: l[1]};
  });
  var one = oneName(f);
  var ph = one ? pkgHref(one) : null;
  if (ph) links.push({text: 'Package page', href: ph});
  links = links.filter(function (l) { return /^https:\/\//.test(l.href) && !(D.demo && /CVE-2099-/.test(l.href)); });
  if (!links.length) return null;
  return h('dd.links', null, links.map(function (l) {
    // The state of a GitHub issue is left out: closed or open, it says
    // nothing about the fix in your channel (the Fix row does).
    return [ext('', l.href, null, l.text), hint('Where ' + l.text + ' leads', [about(l.href)])];
  }));
}

// The history as a table: the day, what happened and the levels it names,
// as the badges of the list (HIGH → CRIT). Empty for a history of one event.
function historyBlock(f) {
  if (!f.history || !f.history.length) return null;
  function lvl(l) { return h('span.lvl.' + l[0], {title: 'Level ' + (D.level_words[l[0]] || l[0])}, l[1]); }
  var cells = [h('span.th', null, 'Date'), h('span.th', null, 'What happened')];
  f.history.forEach(function (r) {
    var levels = [];
    r.levels.forEach(function (l, i) {
      if (i) levels.push(h('span.mut', {'aria-label': 'to'}, '→'));
      levels.push(lvl(l));
    });
    // The levels as badges right after the words ("Level raised HIGH → CRIT"), a closing says why
    // beside it, quieter ("Closed  package updated or removed").
    cells.push(h('span.hday', null, r.day), h('span.hwhat', null, h('span', null, r.what),
      levels.length ? h('span.hlv', null, levels) : null, r.note ? h('span.mut', null, r.note) : null));
  });
  return h('dd.hist', null, cells);
}

function card(f, inGroup) {
  var dl = h('dl.card', {id: 'card-' + f.id});
  function put(label, help, dd) {
    if (!dd) return;
    dl.appendChild(h('dt', null, h('span', null, label), help ? hint('About ' + label, help) : null));
    dl.appendChild(dd);
  }
  // The short form to type: no capitals, no leading zeros (find_by_id).
  var num = String(parseInt(f.id.replace(/^SQ-/, ''), 10));
  put('Finding', ['The number of this finding on this machine. Type it as just the number: seqnix show ' + num + ', seqnix ignore ' + num + '.'], h('dd', null, h('span.fid', null, f.id)));
  var lead = leadCve(f);
  var others = f.cves.filter(function (c) { return c !== lead; });
  if (lead) {
    put('Vulnerability', H.vuln, h('dd.cvelist', null, h('span.cve', null, ext('', cveHref(lead.id), 'Open the CVE record', lead.id)),
      others.length ? h('span.mut', null, 'and ' + others.length + ' more, below') : null));
  }
  if (f.title) put('Title', H.title, h('dd', null, f.title));
  if (lead) {
    put('Severity', H.sev, h('dd.rline', null, lead.cvss !== null
      ? badge(cvssClass(lead.cvss), lead.cvss.toFixed(1), 'Severity score of the vulnerability, 0 to 10. Not the level seqnix gives it.')
      : h('span.mut', null, 'Not scored')));
  }
  var expl = [];
  f.tags.forEach(function (t) {
    if (t[0] === 'malicious code') expl.push(badge('hot', 'malicious code in this version', t[1]));
    if (t[0] === 'possible malicious code') expl.push(badge('warn', 'possible malicious code', t[1]));
  });
  if (lead && lead.kev) {
    expl.push(ext('.badge.hot', kevHref(lead.id), 'Open its entry in the KEV list', 'since ' + lead.kev + daysSince(lead.kev)));
    if (lead.ransom) expl.push(badge('hot', 'used by ransomware'));
  }
  if (expl.length || lead) put('Exploited', H.expl, h('dd.rline', null, expl.length ? expl : h('span.mut', null, 'No known attacks')));
  if (lead && lead.epss !== null) {
    put('Attack probability', H.epss, h('dd.rline', null, badge(lead.epss >= D.epss_threshold ? 'warn' : '', pct(lead.epss), 'EPSS ' + lead.epss.toFixed(3)),
      lead.pct !== null ? h('span.mut', null, rankText(lead.pct)) : null));
  }
  if (lead) {
    put('Vector', H.av, h('dd', null, lead.av && AV[lead.av] ? badge('av-' + lead.av, AV[lead.av])
      : h('span.mut', null, 'Unknown: the CVE data does not say')));
  }
  if (others.length) put('Other CVEs', H.others, h('dd.others', null, others.map(riskBits)));
  // A family lists the programs that carry the engine, each with its own
  // version: "installed versions" there read as versions of the engine.
  // The rows say "used by:" themselves, the label does not repeat it.
  var was = f.state === 'resolved';
  if (f.versions.length) {
    put(f.family ? (was ? 'Programs that contained it' : 'Programs that contain it') : (was ? 'Versions that were installed' : 'Installed versions'),
      f.family ? H.fam : H.inst, versionsBlock(f));
  }
  var conf = CONF[f.confidence[0]];
  put('Confidence', H.conf, h('dd.rline', null, conf ? badge(conf[1], conf[0]) : null, h('span.mut', null, conf ? conf[2] : f.confidence[1])));
  put('After an update', H.fix, fixBlock(f));
  // Outside a group nothing above the card says what to do.
  if (!inGroup && f.state !== 'resolved' && f.what) put('What to do', null, h('dd', null, adviceNodes(f.what)));
  f.lines.forEach(function (p) { put(p[0], LINE_HELP[p[0]] || null, h('dd', null, p[1])); });
  put('History', null, historyBlock(f));
  put('Read more', null, linksBlock(f, lead));
  return dl;
}

function row(f, inGroup) {
  var open = !!view.open[f.id];
  var tip = open ? 'Hide the details' : 'Show the details';
  var hit = h('button.rowhit.cells', {type: 'button', id: 'row-' + f.id, 'aria-expanded': open ? 'true' : 'false',
    'aria-controls': 'card-' + f.id, title: tip, onclick: function () {
      if (view.open[f.id]) delete view.open[f.id]; else view.open[f.id] = true;
      redraw();
    }},
    h('span.c-lvl', null, h('span.lvl.' + f.level, null, f.level_label)),
    h('span.pkg', null, rowName(f)),
    h('span.c-why', null, f.type, f.state === 'open' ? null : h('span.st', {title: labelHelp(f.state === 'resolved' ? 'closed' : 'ignored')},
      f.state === 'resolved' ? 'closed' : 'ignored')),
    h('span.c-date', null, h('span.nlabel', null, 'First seen '), f.since),
    h('span.c-chev', null, icon('chev', 16)));
  var copy = h('button.icon.rowcopy', {type: 'button', id: 'copy-' + f.id, title: 'Copy this finding as text',
    'aria-label': 'Copy ' + f.id + ' as text', onclick: function () { copyFindings([f], 'Copied ' + f.id); }}, icon('copy'));
  return h('div.item' + (f.state === 'open' ? '' : '.closed'), {id: f.id}, h('div.irow', null, hit, copy), open ? card(f, inGroup) : null);
}

function list(fs, inGroup) {
  var head = h('div.thead', {'aria-hidden': 'true'}, h('div.irow', null, h('div.cells', null,
    h('span', null, 'Level'), h('span', null, 'Package'), h('span', null, 'Why it is listed'), h('span.r', null, 'First seen'), h('span')), h('span')));
  return h('div.list', null, head, fs.map(function (f) { return row(f, inGroup); }));
}

function copyButton(what, fs) {
  var tip = 'Copy ' + what + ' as text';
  return h('button.icon', {type: 'button', title: tip, 'aria-label': tip, onclick: function () {
    copyFindings(fs, 'Copied findings: ' + fs.length);
  }}, icon('copy'));
}

// ── By program: which programs here are most at risk ────────────────────
// A program is listed for a finding when one of the versions it uses is
// affected (or not clear). A version without known users counts for the
// package itself (a program installed directly, the kernel), a system
// library for every program (one row under its own name).
var AVR = {N: 0, A: 1, L: 2, P: 3};
var AV_SHORT = {N: 'from the internet', A: 'from the local network', L: 'local access or a file', P: 'physical access'};
var FIX_WORDS = {
  all: ['unaffected', 'unaffected versions available', 'Every matched release offers an unaffected version of what this program uses. It may be older than the installed version.'],
  part: ['unknown', 'some unaffected versions', 'Check the releases and version lines for what this program uses.'],
  none: ['affected', 'no fix yet', 'No release of your channels has a fixed version of what this program uses.'],
  unclear: ['unknown', 'not clear', 'For some versions there is no clear answer, and none is fixed.']
};
function tallyWord(t) {
  var all = t.fixed + t.open + t.unclear;
  return !all ? null : t.fixed === all ? 'all' : t.fixed ? 'part' : t.unclear ? 'unclear' : 'none';
}
// Whether updating fixes what one program uses of one finding: the rows of
// every release (lagged and newest with the wait, the newest without) that
// the program's versions go to, by the same closest-line rule as the tables.
function fixFor(f, vers) {
  var t = {fixed: 0, open: 0, unclear: 0};
  function count(rows) {
    var vs = rows.map(function (r) { return r[1]; });
    vers.forEach(function (iv) {
      var c = closest(iv.version, vs);
      if (c.length !== 1) return;
      var r = rows.filter(function (x) { return x[1] === c[0]; })[0];
      t[r[2] === 'unaffected' ? 'fixed' : r[2] === 'affected' ? 'open' : 'unclear']++;
    });
  }
  if (f.releases && f.releases.length) {
    f.releases.forEach(function (c) {
      if (c.newest) count(c.newest.rows);
      if (typeof c.older === 'object' && c.older) count(c.older.rows);
    });
  } else {
    (f.latest || []).forEach(function (c) { count(c.rows); });
  }
  var w = tallyWord(t);
  if (w) return w;
  // No release row to go by: the tool's own word.
  var tags = f.tags.map(function (x) { return x[0]; });
  return tags.indexOf('an update fixes it') >= 0 ? 'part' : tags.indexOf('no fix in the channels yet') >= 0 ? 'none' : 'unclear';
}
function exploited(f) { return f.cves.some(function (c) { return c.kev; }); }
function programs() {
  var by = {};
  openFindings().filter(function (f) { return view.levels[f.level]; }).forEach(function (f) {
    f.versions.forEach(function (v) {
      if (v.verdict === 'unaffected') return;
      var sys = v.users === 'system-wide';
      var who = sys ? [v.name] : Array.isArray(v.users) && v.users.length ? v.users : [v.name];
      who.forEach(function (name) {
        var p = by[name] || (by[name] = {name: name, sys: false, hits: []});
        if (sys) p.sys = true;
        var hit = p.hits.filter(function (x) { return x.f === f; })[0];
        if (!hit) { hit = {f: f, vers: []}; p.hits.push(hit); }
        hit.vers.push(v);
      });
    });
  });
  return Object.keys(by).map(function (k) {
    var p = by[k];
    p.hits.forEach(function (x) {
      x.fix = fixFor(x.f, x.vers);
      var c = leadCve(x.f);
      x.av = c && AV[c.av] ? c.av : null;
    });
    p.hits.sort(function (a, b) { return RANK[a.f.level] - RANK[b.f.level] || Number(exploited(b.f)) - Number(exploited(a.f)); });
    p.level = p.hits[0].f.level;
    p.kev = p.hits.filter(function (x) { return exploited(x.f); }).length;
    p.av = p.hits.map(function (x) { return x.av; }).filter(Boolean).sort(function (a, b) { return AVR[a] - AVR[b]; })[0] || null;
    var words = p.hits.map(function (x) { return x.fix; });
    p.fix = words.every(function (w) { return w === 'all'; }) ? 'all' : words.every(function (w) { return w === 'none'; }) ? 'none'
      : words.some(function (w) { return w === 'all' || w === 'part'; }) ? 'part' : words.indexOf('none') >= 0 ? 'none' : 'unclear';
    return p;
  }).sort(function (a, b) {
    // Most dangerous first: the level, then exploited, then how an attack
    // can come in, then no fix before a fix, then more findings.
    var fr = {none: 0, unclear: 1, part: 2, all: 3};
    return RANK[a.level] - RANK[b.level] || b.kev - a.kev
      || (a.av ? AVR[a.av] : 9) - (b.av ? AVR[b.av] : 9) || fr[a.fix] - fr[b.fix]
      || b.hits.length - a.hits.length || (a.name < b.name ? -1 : 1);
  });
}
function fixBadge(w, title) { var x = FIX_WORDS[w]; return h('span.ver.' + x[0], {title: title || x[2]}, x[1]); }
function avBadge(av) { return av ? badge('av-' + av, AV_SHORT[av], AV[av]) : badge('grey', 'way in not known', 'The vulnerability record does not say how an attack gets in'); }
function appId(p) { return 'app-' + p.name.replace(/[^A-Za-z0-9._-]/g, '_'); }
// The view is kept in the address (#programs, or the finding opened from
// it), so a reload comes back to it. replaceState: no history entry and no
// jump, a page that refuses it (some file:// settings) still works.
function setHash(h) {
  try { history.replaceState(null, '', h ? '#' + h : location.pathname + location.search); } catch (e) { /* the view still changes */ }
}
function openProgram(name) {
  view.tab = 'apps';
  view.openApp[name] = true;
  setHash('programs/' + encodeURIComponent(name));
  redraw();
  // The row's item, not its button: the button is sticky, and scrolling to a
  // stuck element lands in the middle of its card.
  var el = document.getElementById(appId({name: name}));
  if (el) el.closest('.item').scrollIntoView();
}
function openFinding(id) {
  var f = D.findings.filter(function (x) { return x.id === id; })[0];
  if (!f) return;
  view.tab = 'vulns';
  setHash(id);
  view.open[id] = true;
  view.levels[f.level] = true;
  if (f.state !== 'open') view.hidden = true;
  redraw();
  var el = document.getElementById(id);
  if (el) el.scrollIntoView();
}
// The card of one program: each finding that reaches it, one line each.
function appCard(p) {
  var rows = p.hits.map(function (x) {
    var f = x.f;
    var vers = x.vers.map(function (v) { return (oneName(f) ? '' : v.name + ' ') + vv(v.version); }).join(', ');
    // The same columns as the program's row above: level, package, what, and the finding's number.
    return h('div.afrow', null, h('span', null, h('span.lvl.' + f.level, null, f.level_label)),
      h('span', null, h('span.pkg', null, f.family ? f.family_name : rowName(f)), h('span.mut.avers', null, vers)),
      h('span', null, h('span.abits', null, avBadge(x.av), exploited(f) ? badge('hot', 'exploited') : null, fixBadge(x.fix)),
        h('span.mut.small.awhy', null, sentence(f.type))),
      h('span', null, h('button.small', {type: 'button', id: appId(p) + '-' + f.id, title: 'Show ' + f.id + ' with all its details',
        onclick: function () { openFinding(f.id); }}, f.id)));
  });
  // The findings sit inside the program, on a tinted ground and in boxes of
  // their own, so they never read as more programs.
  return h('div.acard', null,
    h('div.ahead', null, h('h3', null, 'Vulnerabilities in what ' + p.name + ' uses')),
    p.sys ? h('p.mut.small', null, 'A system library: almost every program on this computer uses it.') : null,
    h('div.afinds', null, rows));
}
function appRow(p) {
  var open = !!view.openApp[p.name];
  var tip = open ? 'Hide what reaches ' + p.name : 'Show what reaches ' + p.name;
  var hit = h('button.rowhit.cells', {type: 'button', id: appId(p), 'aria-expanded': open ? 'true' : 'false', title: tip,
    onclick: function () {
      if (view.openApp[p.name]) delete view.openApp[p.name]; else view.openApp[p.name] = true;
      redraw();
    }},
    h('span.c-lvl', null, h('span.lvl.' + p.level, null, D.help.levels[RANK[p.level]][1])),
    h('span.pkg', null, p.name, p.sys ? h('span.mut.small', null, ' (system library)') : null, pkgHref(p.name) ? h('span.extsp') : null),
    h('span.c-why.abits', null, avBadge(p.av), p.kev ? badge('hot', 'exploited') : null, fixBadge(p.fix)),
    h('span.c-date', null, plural(p.hits.length, 'finding', 'findings')),
    h('span.c-chev', null, icon('chev', 16)));
  var fs = p.hits.map(function (x) { return x.f; });
  var copy = h('button.icon.rowcopy', {type: 'button', title: 'Copy the findings that reach ' + p.name + ' as text',
    'aria-label': 'Copy the findings that reach ' + p.name + ' as text', onclick: function () { copyFindings(fs, 'Copied findings: ' + fs.length); }}, icon('copy'));
  // The link to search.nixos.org right after the name. A link cannot sit
  // inside the row's button, so it lies over the row on the same grid, behind
  // an invisible copy of the name that puts it where the name ends.
  var look = pkgHref(p.name);
  var over = look ? h('div.cells.over', null, h('span'), h('span.pkg', null,
    h('span.ghost', {'aria-hidden': 'true'}, p.name, p.sys ? h('span.mut.small', null, ' (system library)') : null),
    h('a.extl', {href: look, target: '_blank', rel: 'noopener noreferrer', referrerpolicy: 'no-referrer',
      title: 'Look up ' + p.name + ' on search.nixos.org', 'aria-label': 'Look up ' + p.name + ' on search.nixos.org'}, icon('ext', 14)))) : null;
  return h('div.item', null, h('div.irow', null, hit, over, copy), open ? appCard(p) : null);
}
function appsBody() {
  var ps = programs();
  if (!ps.length) return [h('p.empty', null, 'No program here is reached by an open finding at the levels shown.')];
  var head = h('div.thead', {'aria-hidden': 'true'}, h('div.irow', null, h('div.cells', null,
    h('span', null, 'Level'), h('span', null, 'Program'), h('span', null, 'Way in, exploited, after an update'), h('span.r', null, 'Findings'), h('span')), h('span')));
  return [h('section.group', null, h('div.ghead', null, h('div.gtext', null, h('h2', null, 'Programs at risk ', h('span.mut.n', null, '(' + ps.length + ')')),
    h('p.how', null, 'Every program that uses an affected version, the most dangerous first: the worst level, then exploited, then how an attack gets in, then no fix before a fix.'))),
    h('div.list.apps', null, head, ps.map(appRow)))];
}
// The two views of the same findings.
function tabs() {
  var n = programs().length;
  function tab(id, text, tip) {
    return h('button', {type: 'button', id: 'tab-' + id, 'aria-pressed': view.tab === id ? 'true' : 'false', title: tip,
      onclick: function () { view.tab = id; setHash(id === 'apps' ? 'programs' : ''); redraw(); }}, text);
  }
  return h('div.tabs', null, h('div.seg', {role: 'group', 'aria-label': 'View'},
    tab('vulns', 'By vulnerability', 'Show the findings, grouped by what to do'),
    tab('apps', 'By program (' + n + ')', 'Show the programs at risk, the most dangerous first')),
    hint('About the views', ['By vulnerability: one row per finding, grouped by what to do about it. The name of a program there opens that program in the view by program.',
      'By program: one row per program that uses an affected version, with how an attack can get in, whether it is exploited, and whether an update fixes what that program uses. A program is matched to the version line closest to the one it uses now. A version whose users are not known counts for the package itself, a system library for almost everything.',
      'The levels shown above apply to both.']));
}

// ── The page ────────────────────────────────────────────────────────────
// What the page says when no step is shown: nothing is open above low, or
// what is open is at levels turned off (the settings may open the page
// without medium), and then how many and how to see them.
function emptyText() {
  var off = openFindings().filter(function (f) { return f.level !== 'info' && !view.levels[f.level]; });
  if (!off.length) {
    return ['critical', 'high', 'watch'].every(function (l) { return view.levels[l]; })
      ? 'Nothing to do: no critical, high or medium finding is open.' : 'No open finding at the levels shown.';
  }
  var words = ['critical', 'high', 'watch'].filter(function (l) {
    return off.some(function (f) { return f.level === l; });
  }).map(function (l) { return D.level_words[l]; });
  return 'No open finding at the levels shown. ' + plural(off.length, 'finding', 'findings') + ' at ' +
    (words.length > 1 ? 'the levels ' + words.slice(0, -1).join(', ') + ' and ' + words[words.length - 1] : 'the level ' + words[0]) +
    (off.length === 1 ? ' is' : ' are') + ' open: click the level above to show ' + (off.length === 1 ? 'it' : 'them') + '.';
}
function body() {
  if (view.tab === 'apps') return [tabs()].concat(appsBody());
  var out = [tabs()];
  var gs = groups();
  var step = 0;
  if (!gs.length) out.push(h('p.empty', null, emptyText()));
  gs.forEach(function (g) {
    var n = g.top <= RANK.high ? String(++step) : '';
    out.push(h('section.group', null, h('div.ghead', null, n ? h('span.step', null, n) : null,
      h('div.gtext', null, h('h2', null, actionTitle(g.action)), h('p.how', null, adviceNodes(g.fs[0].what))),
      copyButton('the findings of this step', g.fs)), list(g.fs, true)));
  });
  var low = lowFindings();
  if (low.length) {
    out.push(h('section.group.quiet', null, h('div.ghead', null,
      h('div.gtext', null, h('h2', null, 'Low ', h('span.mut.n', null, '(' + low.length + ')')), h('p.how', null, helpOf('info'))),
      copyButton('the low findings', low)), list(low, false)));
  }
  var hid = hiddenFindings();
  if (hid.length) {
    var nClosed = hid.filter(function (f) { return f.state === 'resolved'; }).length;
    var parts = [];
    if (nClosed) parts.push(nClosed + ' closed (the last check did not find it again)');
    if (hid.length - nClosed) parts.push((hid.length - nClosed) + ' ignored');
    out.push(h('section.group.quiet', null, h('div.ghead', null,
      h('div.gtext', null, h('h2', null, 'Closed and ignored ', h('span.mut.n', null, '(' + hid.length + ')')), h('p.how', null, parts.join(', ') + '.')),
      copyButton('the closed and ignored findings', hid),
      h('button.small', {type: 'button', id: 'hidden', 'aria-expanded': view.hidden ? 'true' : 'false',
        onclick: function () { view.hidden = !view.hidden; redraw(); }}, view.hidden ? 'Hide them' : 'Show them')),
      view.hidden ? list(hid, false) : null));
  }
  var rel = releasesTable();
  if (rel) out.push(rel);
  out.push(h('footer.foot', null, h('p', null, D.blind), D.notes.map(function (n) { return h('p.mut', null, n); })));
  return out;
}

// The releases of each channel side by side (check.rs release_table): the
// newest, the one the update wait lands on, the one the lock pins. A pin or
// a lagged release that is not the newest says how far behind it is (grey,
// not a warning colour: a wait is set to be behind): that is the gap an
// update of the lock (or the end of the wait) closes.
function releasesTable() {
  var rows = D.releases || [];
  if (!rows.length) return null;
  var lag = rows.filter(function (r) { return 'lagged' in r; });
  var pin = rows.some(function (r) { return 'pinned' in r; });
  var days = lag.length ? lag[0].days : 0;
  function cell(r, k) {
    if (!(k in r)) return h('td.mut', null, '');
    var v = r[k];
    var gap = v && r.newest && v !== r.newest ? behind(v, r.newest) : 0;
    if (!gap) return h('td', null, v || '');
    return h('td', {title: 'Older than the newest release of this channel'}, v,
      h('span.behind', null, gap > 0 ? gap.toLocaleString('en') + ' commits behind' : 'older'));
  }
  // How far a release is behind the newest one: the counter in the name
  // (nixos-26.05.15197.5b31ff946309, nixos-26.11pre1129576.58d0d3e9d527)
  // counts the commits of the branch, so two names of one series compare by
  // it. Another series or a name of another shape is only "older" (-1), a
  // value that is no release name is not compared at all (0).
  function behind(v, nw) {
    if (!/^nixos-|^nixpkgs-/.test(v)) return 0;
    var re = /^(?:nixos|nixpkgs)-(\d+\.\d+)(pre)?\.?(\d+)\.[0-9a-f]+$/;
    var a = re.exec(v), b = re.exec(nw);
    if (!a || !b || a[1] !== b[1] || a[2] !== b[2]) return -1;
    var d = Number(b[3]) - Number(a[3]);
    return d > 0 ? d : -1;
  }
  var head = [h('th', null, 'Label'), h('th', null, 'Channel'), h('th', null, 'Newest release')];
  if (lag.length) head.push(h('th', null, 'Newest with lag (' + plural(days, 'day', 'days') + ')'));
  if (pin) head.push(h('th', null, 'Pinned in the lock file'));
  return h('section.group.quiet', null, h('div.ghead', null,
    h('div.gtext', null, h('h2', null, 'Channels'), h('p.how', null,
      'The newest release of each channel' + (lag.length ? ', the one your update lag lands on' : '') +
      (pin ? ', and the one your lock file pins' : '') + '.' +
      (lag.length || pin ? ' An older release says how many commits it is behind.' : '')))),
    h('div.relwrap', null, h('table.rel', null, h('thead', null, h('tr', null, head)),
      h('tbody', null, rows.map(function (r) {
        var tds = [h('td', null, r.label), h('td', null, r.channel || ''), h('td', null, r.newest || '')];
        if (lag.length) tds.push(cell(r, 'lagged'));
        if (pin) tds.push(cell(r, 'pinned'));
        return h('tr', null, tds);
      })))));
}

var root = document.getElementById('app');
// A redraw rebuilds the page: the control that had the keyboard focus gets it back.
function redraw() {
  var had = document.activeElement && document.activeElement.id;
  PROGS = {};
  programs().forEach(function (p) { PROGS[p.name] = true; });
  root.textContent = '';
  add(root, header());
  root.appendChild(verdict());
  add(root, body());
  if (had) { var back = document.getElementById(had); if (back) back.focus(); }
}
// report.html#SQ-0048 opens that finding whatever its level or state,
// report.html#programs the view by program.
// report.html#programs/<name> that program, opened.
var want = (location.hash || '').slice(1).toUpperCase();
var focus = null, focusItem = false;
if (want === 'PROGRAMS') view.tab = 'apps';
if (/^PROGRAMS\//.test(want)) {
  var prog = '';
  try { prog = decodeURIComponent(location.hash.slice(10)); } catch (e) { prog = ''; }
  view.tab = 'apps';
  if (prog) {
    view.openApp[prog] = true; focus = appId({name: prog}); focusItem = true;
    // A program reached only at levels the page opens without (the
    // settings' report_levels) comes back too: its worst level is turned on.
    var shownLevels = view.levels;
    view.levels = {critical: true, high: true, watch: true, info: true};
    var reached = programs().filter(function (p) { return p.name === prog; })[0];
    view.levels = shownLevels;
    if (reached && !reached.hits.some(function (x) { return view.levels[x.f.level]; })) view.levels[reached.level] = true;
  }
}
D.findings.forEach(function (f) {
  if (f.id !== want || !/^SQ-[0-9]+$/.test(want)) return;
  focus = want;
  view.open[want] = true;
  view.levels[f.level] = true;
  if (f.state !== 'open') view.hidden = true;
});
redraw();
if (focus) {
  var target = document.getElementById(focus);
  if (target && focusItem) target = target.closest('.item');
  if (target) target.scrollIntoView();
}

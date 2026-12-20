// The settings page of seqnix (settings.rs). It cannot save anything: it
// starts from the settings in effect, checks every value as it is typed and
// gives a Nix snippet or a JSON file to copy. Text from the settings file is
// placed only as text and as values of input fields (h() of base.js).
// Opened as settings.html#selftest it runs the samples of settings.rs
// through validate() and logs "settings selftest: N ok", or throws.
var D = JSON.parse(document.getElementById('data').textContent);
var RE = {};
Object.keys(D.patterns).forEach(function (k) { RE[k] = new RegExp(D.patterns[k]); });
// Lookups by a name from the settings file: no inherited names such as
// "constructor" may answer.
function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined; }
var PROVIDERS = Object.create(null);
D.providers.forEach(function (p) { PROVIDERS[p.name] = p; });
// Words that cannot be a bare attribute name in Nix: such a label is quoted.
var NIX_KEYWORDS = ['assert', 'else', 'if', 'in', 'inherit', 'let', 'or', 'rec', 'then', 'with'];
var HINTS = [
  ['update', 'When an update fixes the problem', D.defaults.update],
  ['kernel', 'When the kernel needs a newer version', D.defaults.kernel],
  ['urgent', 'An extra line when something critical is open', '']
];
var PROVIDER_TEXT = {
  '': 'Off. Only the built-in word pattern reads the texts, and a match is shown as not confirmed (high), never as critical. Nothing is sent anywhere.',
  jev: 'TypeSafe AI. Public texts that contain words such as "backdoor" are sent to TypeSafe AI with your key.',
  gemini: 'Google Gemini. Public texts that contain words such as "backdoor" are sent to Google with your key.',
  microsoft: 'Your own Microsoft Foundry resource. It needs its address and the name of your deployment.',
  cloudflare: 'Cloudflare Workers AI. It needs the address with your account number.',
  local: 'A server on this computer. Nothing leaves the computer. It needs its address, and a key file only if your server asks for a key.'
};

// The levels the report can open with (config.rs report_levels), in the
// report's order, with the report's label and class; and those it opens
// with when the settings do not choose (config.rs REPORT_LEVELS).
var REPORT_LEVELS = [['critical', 'CRIT', 'critical'], ['high', 'HIGH', 'high'], ['medium', 'MED', 'watch'], ['low', 'LOW', 'info']];
var REPORT_DEFAULT = ['critical', 'high', 'medium'];
function levelWords(list) {
  return REPORT_LEVELS.map(function (l) { return l[0]; }).filter(function (w) { return list.indexOf(w) >= 0; });
}

// ── The values ───────────────────────────────────────────────────────────
function pairs(o) {
  return Object.keys(o || {}).map(function (k) { return [k, String(o[k])]; });
}
// A settings file (as JSON) as the fields hold it. A hint equal to the
// built-in sentence is the built-in sentence: empty.
function fromSettings(c) {
  c = c || {};
  var cl = c.classifier || {};
  var hints = {};
  HINTS.forEach(function (x) {
    var t = (c.hints || {})[x[0]];
    hints[x[0]] = typeof t === 'string' && t !== x[2] ? t : '';
  });
  // A hint the tool does not know: shown as a problem, never written out.
  var known = HINTS.map(function (x) { return x[0]; });
  var unknownHints = Object.keys(c.hints || {}).filter(function (k) { return known.indexOf(k) < 0; });
  // The report's levels: a list of one or more known words, else the default
  // with the value shown as a problem (null and [] included, as the tool has it).
  var rl = c.report_levels;
  var rlOk = Array.isArray(rl) && rl.length > 0 && rl.every(function (w) { return typeof w === 'string' && levelWords([w]).length === 1; });
  return {
    reportLevels: rlOk ? levelWords(rl) : REPORT_DEFAULT.slice(), reportLevelsBad: 'report_levels' in c && !rlOk,
    channels: pairs(c.channels), lockFile: typeof c.lock_file === 'string' ? c.lock_file : '',
    lockInputs: pairs(c.lock_inputs), hints: hints,
    provider: typeof cl.provider === 'string' ? cl.provider : '',
    url: typeof cl.url === 'string' ? cl.url : '', model: typeof cl.model === 'string' ? cl.model : '',
    keyFile: typeof cl.key_file === 'string' ? cl.key_file : '',
    threshold: typeof cl.threshold === 'number' ? String(cl.threshold) : '',
    interval: '', unknownHints: unknownHints,
    // On unless switched off. A value that is not true or false is kept to be shown as a problem.
    cveRecords: c.cve_records !== false, cveRecordsBad: 'cve_records' in c && typeof c.cve_records !== 'boolean',
    nvd: c.nvd !== false, nvdBad: 'nvd' in c && typeof c.nvd !== 'boolean',
    // Off unless switched on.
    strict: c.strict_privacy === true, strictBad: 'strict_privacy' in c && typeof c.strict_privacy !== 'boolean',
    // The findings accepted for every user, as written; judged in check().
    ignore: Array.isArray(c.ignore) ? c.ignore.map(function (e) {
      var o = e && typeof e === 'object' && !Array.isArray(e) ? e : {};
      var str = function (x) { return typeof x === 'string' ? x : null; };
      return {key: str(o.key), level: str(o.level), reason: str(o.reason),
        extra: Object.keys(o).some(function (k) { return ['key', 'level', 'reason'].indexOf(k) < 0; }) || o !== e};
    }) : [],
    ignoreBad: 'ignore' in c && c.ignore !== null && !Array.isArray(c.ignore),
    // The update wait in days, as typed. null in the file is no wait; a
    // value that is not a number is kept to be shown as a problem.
    reconcile: typeof c.tracker_reconcile_days === 'number' ? String(c.tracker_reconcile_days) : '',
    reconcileBad: 'tracker_reconcile_days' in c && typeof c.tracker_reconcile_days !== 'number',
    delay: typeof c.update_delay_days === 'number' ? String(c.update_delay_days) : '',
    // The EPSS score from which an affected version notifies, as typed;
    // empty: the default. A value that is not a number is kept as a problem.
    epss: typeof c.epss_threshold_percent === 'number' ? String(c.epss_threshold_percent) : '',
    epssBad: c.epss_threshold_percent !== undefined && c.epss_threshold_percent !== null && typeof c.epss_threshold_percent !== 'number',
    delayBad: c.update_delay_days !== undefined && c.update_delay_days !== null && typeof c.update_delay_days !== 'number',
    // The most texts asked about in one check, as typed. A value that is not
    // a number is kept to be shown as a problem.
    maxPerRun: typeof cl.max_per_run === 'number' ? String(cl.max_per_run) : '',
    maxPerRunBad: 'max_per_run' in cl && typeof cl.max_per_run !== 'number'
  };
}

// The EPSS threshold as typed ("10", "4 %", "0.8%"): the percentage, or null
// for anything else than 0.1 to 50 (config.rs EPSS_PERCENT).
function epssPercent(typed) {
  var m = /^([0-9]*\.?[0-9]+) ?%?$/.exec(typed);
  var p = m ? Number(m[1]) : NaN;
  return p >= 0.1 && p <= 50 ? p : null;
}
var CONTROL = /[\u0000-\u001f\u007f]/;
function urlProblem(provider, url) {
  var re = RE['url_' + provider];
  var m = re ? re.exec(url) : null;
  if (!m) {
    return provider === 'local' ? 'an address on this computer, such as http://127.0.0.1:8080/v1/systemone'
      : provider === 'cloudflare' ? 'https://api.cloudflare.com/client/v4/accounts/<your account>/ai/run/@cf/<model>'
      : 'the https address of your endpoint, without ? or #';
  }
  if (provider === 'local') {
    var port = Number(m[1]);
    if (port < 1 || port > 65535) return 'the port is a number from 1 to 65535';
  }
  if (url.indexOf('..') >= 0 || url.split('://')[1].indexOf('//') >= 0) return 'no ".." and no "//" in the path';
  if (url.length - url.indexOf('://') - 3 > 300) return 'too long';
  return '';
}

// A time span for the timer unit: numbers with an optional unit, plain
// spaces only, not zero. Read token by token (a single pattern with nested
// repetition would take exponential time on a long row of digits).
function intervalOk(t) {
  var re = / *([0-9]+) *(weeks?|week|days?|hours?|hr|minutes?|min|seconds?|sec|ms|us|w|d|h|m|s)? */y;
  var pos = 0;
  var some = false;
  while (pos < t.length) {
    re.lastIndex = pos;
    var m = re.exec(t);
    if (!m || re.lastIndex === pos) return false;
    if (/[1-9]/.test(m[1])) some = true;
    pos = re.lastIndex;
  }
  return some;
}

// field -> what is wrong. Fields: channels, lock_file, lock_inputs, hints,
// classifier.provider, classifier.url, classifier.model, classifier.key_file,
// classifier.threshold, classifier.max_per_run, interval.
function validate(st) {
  var err = {};
  function labels(rows, field, valueRe, what) {
    var seen = Object.create(null);
    rows.forEach(function (r, n) {
      if (err[field]) return;
      if (!r[0] && !r[1]) {
        err[field] = 'row ' + (n + 1) + ' is empty: fill it in or remove it with its X button';
      } else if (!r[0]) {
        err[field] = 'row ' + (n + 1) + ' needs a label';
      } else if (r[0] === 'schema') {
        // The channel indexes are kept under their labels next to "schema" (index.rs).
        err[field] = 'the label schema is taken by seqnix itself: choose another one';
      } else if (!RE.label.test(r[0])) {
        err[field] = 'a label is lowercase letters, digits and dashes, and starts with a letter: ' + r[0];
      } else if (!r[1]) {
        err[field] = 'row ' + (n + 1) + ' (' + r[0] + ') needs its ' + (field === 'channels' ? 'channel' : 'flake input');
      } else if (seen[r[0]]) {
        err[field] = 'the label ' + r[0] + ' is there twice';
      } else if (!valueRe.test(r[1])) {
        err[field] = r[1] + ' is not ' + what;
      }
      seen[r[0]] = true;
    });
  }
  labels(st.channels, 'channels', RE.channel, 'a channel name (such as nixos-26.05 or nixos-unstable)');
  labels(st.lockInputs, 'lock_inputs', RE.input, 'a flake input name (such as nixpkgs)');
  if (CONTROL.test(st.lockFile)) err.lock_file = 'one line, no special characters';
  if (!err.lock_inputs && st.lockInputs.length && !st.lockFile) {
    err.lock_inputs = 'these need the lock file above';
  }
  HINTS.forEach(function (x) {
    if (!err.hints && CONTROL.test(st.hints[x[0]])) err.hints = 'one line each, no special characters';
  });
  if (!err.hints && st.unknownHints.length) {
    err.hints = 'your file has a hint seqnix does not know, it is left out: ' + st.unknownHints.join(', ') +
      ' (the known ones are update, kernel and urgent)';
  }
  var p = st.provider;
  var spec = own(PROVIDERS, p);
  if (p && !spec) err['classifier.provider'] = 'the known ones are ' + Object.keys(PROVIDERS).join(', ');
  if (!p) {
    if (st.url) err['classifier.url'] = 'an address only goes with a provider';
  } else if (!spec) {
    // The provider's own problem says it; the address waits for a known one.
  } else if (spec.own_url) {
    var u = urlProblem(p, st.url);
    if (u) err['classifier.url'] = u;
  } else if (st.url) {
    err['classifier.url'] = p + ' has a fixed address: leave this empty';
  }
  // Model, key file, threshold and the limit are written only with a provider
  // (the limit is checked without one too, see below): without
  // one they are not shown and not checked.
  if (p) {
    if (st.model && !RE.model.test(st.model)) err['classifier.model'] = 'letters, digits, ".", "_" and "-" only';
    if (spec && !st.model && !spec.model) err['classifier.model'] = p + ' needs the name of your deployment';
    var k = st.keyFile;
    if (spec && spec.key && !k) err['classifier.key_file'] = 'the path of the file that holds the key is needed';
    else if (k && !(k.charAt(0) === '/' || k.slice(0, 2) === '~/')) err['classifier.key_file'] = 'a full path, or one that starts with ~/';
    else if (k === '~/' || k === '/') err['classifier.key_file'] = 'the path of a file, not of a folder';
    else if (k.indexOf('/nix/store') === 0) err['classifier.key_file'] = 'not in the Nix store: every user can read it there';
    else if (CONTROL.test(k)) err['classifier.key_file'] = 'one line, no special characters';
    if (st.threshold !== '') {
      var t = Number(st.threshold);
      if (!/^[0-9.]+$/.test(st.threshold) || isNaN(t) || t < 0.5 || t > 0.99) err['classifier.threshold'] = 'a number from 0.5 to 0.99';
    }
  }
  // Judged with or without a provider: the tool refuses a bad one either way.
  if (st.maxPerRunBad || (st.maxPerRun !== '' && !(/^[0-9]{1,4}$/.test(st.maxPerRun) && Number(st.maxPerRun) >= 1 && Number(st.maxPerRun) <= 2000))) {
    err['classifier.max_per_run'] = 'a whole number from 1 to 2000';
  }
  if (st.interval.trim() && !intervalOk(st.interval)) err.interval = 'a time such as 3h, 90min or 1d 12h';
  if (st.cveRecordsBad) err.cve_records = 'your file says something other than true or false here, press the button to choose';
  if (st.nvdBad) err.nvd = 'your file says something other than true or false here, press the button to choose';
  if (st.strictBad) err.strict_privacy = 'your file says something other than true or false here, press the button to choose';
  if (st.reportLevelsBad) err.report_levels = 'your file has something other than a list of critical, high, medium and low here: press a level to choose';
  else if (!st.reportLevels.length) err.report_levels = 'choose at least one level';
  var seenKeys = {};
  var ignoreProblem = st.ignoreBad ? 'your file has something other than a list here' : '';
  st.ignore.forEach(function (e, i) {
    if (ignoreProblem) return;
    var n = 'entry ' + (i + 1) + ': ';
    if (e.extra || e.key === null || e.level === null || e.reason === null) ignoreProblem = n + 'each entry has a key, a level and a reason, nothing else';
    else if (!/^[TVKLI]:[\x21-\x7e]{1,198}$/.test(e.key)) ignoreProblem = n + 'the key of a finding, as seqnix show prints it (not its SQ- number)';
    else if (['critical', 'high', 'medium', 'low'].indexOf(e.level) < 0) ignoreProblem = n + 'the level is critical, high, medium or low';
    else if (!e.reason.trim() || new TextEncoder().encode(e.reason).length > 200) ignoreProblem = n + 'say why, in at most 200 bytes (fewer letters outside plain English)';
    else if (seenKeys[e.key]) ignoreProblem = n + 'this finding is listed twice';
    seenKeys[e.key] = true;
  });
  if (ignoreProblem) err.ignore = ignoreProblem;
  // The NixOS module: a system service that reads no home (nix/nixos-module.nix).
  if (st.target === 'nixos') {
    // The tool's page cannot see the value in a configuration (it lives in
    // the users' notify units): there an empty choice keeps your own line.
    if (!st.failureTo && D.web) err.failure_notifications = 'choose who is told: the NixOS module has no default for this';
    // nixos-module.nix: absolute, and only these characters (they go into the unit file).
    var nixosPath = function (p) {
      return p.charAt(0) !== '/' ? 'with the NixOS module a full path, such as /home/you/...: the check runs as a system service, not in your home'
        : /^[A-Za-z0-9._\/+@-]+$/.test(p) ? '' : 'with the NixOS module only letters, digits and . _ / + @ - (the path goes into the unit file)';
    };
    if (!err.lock_file && st.lockFile && nixosPath(st.lockFile)) err.lock_file = nixosPath(st.lockFile);
    if (!err['classifier.key_file'] && st.provider && st.keyFile && nixosPath(st.keyFile)) err['classifier.key_file'] = nixosPath(st.keyFile);
  }
  if (st.epssBad) err.epss_threshold_percent = 'your file has something other than a number here: type it, or leave it empty for 10%';
  else if (st.epss !== '' && epssPercent(st.epss) === null) {
    err.epss_threshold_percent = 'a percentage from 0.1 to 50, or empty for 10%';
  }
  if (st.reconcileBad || (st.reconcile !== '' && !(/^[0-9]{1,3}$/.test(st.reconcile) && Number(st.reconcile) >= 1 && Number(st.reconcile) <= 365))) {
    err.tracker_reconcile_days = 'a whole number of days from 1 to 365, or empty for 30 days';
  }
  if (st.delayBad) err.update_delay_days = 'your file has something other than a number here: type the days, or leave it empty';
  else if (st.delay !== '' && !(/^[0-9]{1,3}$/.test(st.delay) && Number(st.delay) >= 1 && Number(st.delay) <= 365)) {
    err.update_delay_days = 'a whole number of days from 1 to 365, or empty for no lag';
  }
  return err;
}

// ── The output ───────────────────────────────────────────────────────────
// A Nix string: backslash first, then the quote, then every $ (so ${ can
// never start an interpolation), and the three escapes Nix knows.
function nixString(t) {
  return '"' + t.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\$/g, '\\$')
    .replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t') + '"';
}
function nixName(label) { return NIX_KEYWORDS.indexOf(label) >= 0 ? nixString(label) : label; }
function nixAttrs(indent, rows) {
  return '{\n' + rows.map(function (r) { return indent + '  ' + nixName(r[0]) + ' = ' + r[1] + ';\n'; }).join('') + indent + '}';
}
function wordList(ws) {
  return ws.length > 1 ? ws.slice(0, -1).join(', ') + ' and ' + ws[ws.length - 1] : ws.join('');
}
// The default, or a value still to fix: nothing is written for it.
function reportLevelsDefault(st) {
  return st.reportLevelsBad || st.reportLevels.join(' ') === REPORT_DEFAULT.join(' ');
}
function snippetNix(st) {
  var out = [['enable', 'true']];
  if (st.target === 'nixos' && st.failureTo) out.push(['failureNotifications', nixString(st.failureTo)]);
  if (st.target === 'nixos' && !st.failureTo) out.push(['# failureNotifications', 'keep your own line (it has no default)']);
  if (st.channels.length) out.push(['channels', nixAttrs('  ', st.channels.map(function (r) { return [r[0], nixString(r[1])]; }))]);
  if (st.lockFile) out.push(['lockFile', nixString(st.lockFile)]);
  if (st.lockInputs.length) out.push(['lockInputs', nixAttrs('  ', st.lockInputs.map(function (r) { return [r[0], nixString(r[1])]; }))]);
  var hints = HINTS.filter(function (x) { return st.hints[x[0]]; }).map(function (x) { return [x[0], nixString(st.hints[x[0]])]; });
  if (hints.length) out.push(['hints', nixAttrs('  ', hints)]);
  if (st.reconcile !== '') out.push(['trackerReconcileDays', String(Number(st.reconcile))]);
  if (!st.cveRecords) out.push(['cveRecords', 'false']);
  if (!st.nvd) out.push(['nvd', 'false']);
  if (st.strict) out.push(['strictPrivacy', 'true']);
  if (!reportLevelsDefault(st)) out.push(['reportLevels', '[ ' + st.reportLevels.map(nixString).join(' ') + ' ]']);
  if (st.ignore.length) {
    out.push(['ignore', '[\n' + st.ignore.map(function (e) {
      return '    { key = ' + nixString(e.key || '') + '; level = ' + nixString(e.level || '') + '; reason = ' + nixString(e.reason || '') + '; }\n';
    }).join('') + '  ]']);
  }
  if (st.epss !== '' && epssPercent(st.epss) !== 10) out.push(['epssThresholdPercent', String(epssPercent(st.epss))]);
  if (st.delay !== '') out.push(['updateDelayDays', String(Number(st.delay))]);
  if (st.provider) {
    var cl = [['provider', nixString(st.provider)]];
    if (st.url) cl.push(['url', nixString(st.url)]);
    if (st.model) cl.push(['model', nixString(st.model)]);
    if (st.keyFile) cl.push(['keyFile', nixString(st.keyFile)]);
    if (st.threshold !== '' && Number(st.threshold) !== 0.9) cl.push(['threshold', String(Number(st.threshold))]);
    if (st.maxPerRun !== '' && Number(st.maxPerRun) !== 200) cl.push(['maxPerRun', String(Number(st.maxPerRun))]);
    out.push(['classifier', nixAttrs('  ', cl)]);
  }
  if (st.interval.trim()) out.push(['interval', nixString(st.interval.trim())]);
  var text = 'services.seqnix = ' + nixAttrs('', out) + ';\n';
  // seqnix cannot see the timer: a line of your own stays yours.
  if (!st.interval.trim()) text = text.replace(/\n};\n$/, '\n  # interval: keep your own line here if you set one\n};\n');
  return text;
}
function snippetJson(st) {
  var c = {};
  function obj(rows) { var o = {}; rows.forEach(function (r) { o[r[0]] = r[1]; }); return o; }
  if (st.channels.length) c.channels = obj(st.channels);
  if (st.lockFile) c.lock_file = st.lockFile;
  if (st.lockInputs.length) c.lock_inputs = obj(st.lockInputs);
  var hints = {};
  HINTS.forEach(function (x) { if (st.hints[x[0]]) hints[x[0]] = st.hints[x[0]]; });
  if (Object.keys(hints).length) c.hints = hints;
  if (st.reconcile !== '') c.tracker_reconcile_days = Number(st.reconcile);
  if (!st.cveRecords) c.cve_records = false;
  if (!st.nvd) c.nvd = false;
  if (st.strict) c.strict_privacy = true;
  if (!reportLevelsDefault(st)) c.report_levels = st.reportLevels.slice();
  if (st.ignore.length) c.ignore = st.ignore.map(function (e) { return {key: e.key, level: e.level, reason: e.reason}; });
  if (st.epss !== '' && epssPercent(st.epss) !== 10) c.epss_threshold_percent = epssPercent(st.epss);
  if (st.delay !== '') c.update_delay_days = Number(st.delay);
  if (st.provider) {
    c.classifier = {provider: st.provider};
    if (st.url) c.classifier.url = st.url;
    if (st.model) c.classifier.model = st.model;
    if (st.keyFile) c.classifier.key_file = st.keyFile;
    if (st.threshold !== '' && Number(st.threshold) !== 0.9) c.classifier.threshold = Number(st.threshold);
    if (st.maxPerRun !== '' && Number(st.maxPerRun) !== 200) c.classifier.max_per_run = Number(st.maxPerRun);
  }
  return JSON.stringify(c, null, 2) + '\n';
}

// ── Trying it without installing (the website only) ─────────────────────
// A command for bash or zsh: the settings as a file of their own, then one
// check and the report from the flake on GitHub. The data goes where an
// installation with home-manager keeps it, so an installation after a try
// goes on from it; the tracker is read 10 days back instead of 90 for a
// first look (an installation reads the rest). Nothing is installed and no
// file of the user's configuration is written.
var TRY_FLAKE = 'github:ikskoder/seqnix';
var TRY_DAYS = 10;
function shellQuote(text) { return "'" + text.split("'").join("'\\''") + "'"; }
function snippetTry(st) {
  var json = JSON.stringify(JSON.parse(snippetJson(st)));
  var nix = "nix --extra-experimental-features 'nix-command flakes' run " + TRY_FLAKE + ' --';
  return [
    'f="${TMPDIR:-/tmp}/seqnix-try.json"',
    'printf \'%s\\n\' ' + shellQuote(json) + ' > "$f"',
    'SEQNIX_CONFIG="$f" ' + nix + ' check --backfill-days ' + TRY_DAYS,
    'SEQNIX_CONFIG="$f" ' + nix + ' html --open'
  ].join('\n') + '\n';
}
// Everything a try leaves outside the Nix store, and only that.
var TRY_CLEAN = 'rm -rf "${XDG_STATE_HOME:-$HOME/.local/state}/seqnix" "${XDG_CACHE_HOME:-$HOME/.cache}/seqnix" "${TMPDIR:-/tmp}/seqnix-try.json"\n';

// ── Self-test ────────────────────────────────────────────────────────────
function selftest() {
  var bad = [];
  D.samples.forEach(function (sm, i) {
    var err = validate(fromSettings(sm.settings));
    var fields = Object.keys(err);
    var want = sm.expect === 'ok' ? null : sm.expect.split(':')[1];
    // The named field and no other: a sample must not pass for another reason.
    if (want === null ? fields.length : !err[want] || fields.length !== 1) {
      bad.push('sample ' + i + ' (' + JSON.stringify(sm.settings) + '): expected ' + sm.expect + ', the page says ' + JSON.stringify(err));
    }
  });
  // The snippet escapes what Nix would read as code.
  var tricky = fromSettings({hints: {update: 'a ${b} "c" \\ $d'}});
  if (snippetNix(tricky).indexOf('update = "a \\${b} \\"c\\" \\\\ \\$d";') < 0) bad.push('the Nix escaping is wrong: ' + snippetNix(tricky));
  if (snippetNix(fromSettings({channels: {'in': 'nixos-26.05'}})).indexOf('"in" = "nixos-26.05";') < 0) bad.push('a keyword label is not quoted');
  // A channel branch as this tool's is_lock_channel has it (settings.rs LOCK_CHANNEL_CASES).
  D.lock_channel_cases.forEach(function (c) {
    if (RE.lock_channel.test(c[0]) !== c[1]) bad.push('the channel branch pattern says ' + !c[1] + ' for ' + c[0]);
  });
  // The timer is not in the settings file, so it has no samples there.
  [['3h', true], ['1d 12h', true], ['90min', true], ['1h2m', true], ['0', false], ['0h', false], ['3h\u00a0', false],
    ['x', false], ['', false], [new Array(5001).join('9') + 'x', false]].forEach(function (c) {
    if (intervalOk(c[0]) !== c[1]) bad.push('the timer check says ' + !c[1] + ' for ' + JSON.stringify(c[0].slice(0, 20)));
  });
  // The EPSS threshold as typed, with or without the sign.
  [['10', 10], ['4', 4], ['0.8', 0.8], ['0.1', 0.1], ['50', 50], ['4%', 4], ['4 %', 4], ['.5', 0.5],
    ['0.05', null], ['51', null], ['4 4', null], ['4%%', null], ['x', null], ['', null]].forEach(function (c) {
    if (epssPercent(c[0]) !== c[1]) bad.push('the EPSS percentage ' + JSON.stringify(c[0]) + ' reads as ' + epssPercent(c[0]) + ', not ' + c[1]);
  });
  if (snippetNix(fromSettings({epss_threshold_percent: 4})).indexOf('epssThresholdPercent = 4;') < 0) bad.push('4% is not written as 4');
  if (snippetNix(fromSettings({epss_threshold_percent: 10})).indexOf('epssThreshold') >= 0) bad.push('the default 10% is written out');
  // The report's levels in the report's order, the default not written.
  if (snippetNix(fromSettings({report_levels: ['high', 'critical', 'high']})).indexOf('reportLevels = [ "critical" "high" ];') < 0) bad.push('the report levels are not written in order');
  if (JSON.parse(snippetJson(fromSettings({report_levels: ['low']}))).report_levels.join() !== 'low') bad.push('the report levels are not in the JSON');
  if (snippetNix(fromSettings({report_levels: ['medium', 'high', 'critical']})).indexOf('reportLevels') >= 0) bad.push('the default report levels are written out');
  var nix = snippetNix(fromSettings({channels: {stable: 'nixos-26.05'}}));
  if (!/\n  # interval: keep your own line here if you set one\n};\n$/.test(nix)) bad.push('the timer line of the snippet is misplaced: ' + nix);
  // The reader's choice of colours wins over the system's, both ways.
  function brightness() {
    var m = /rgba?\((\d+), (\d+), (\d+)/.exec(getComputedStyle(document.body).backgroundColor);
    return m ? Number(m[1]) + Number(m[2]) + Number(m[3]) : -1;
  }
  var was = theme;
  setTheme('light');
  var light = brightness();
  setTheme('dark');
  var dark = brightness();
  setTheme(was);
  if (!(light > 600 && dark >= 0 && dark < 200)) bad.push('the colour choice does not hold: light ' + light + ', dark ' + dark);
  if (bad.length) throw new Error('settings selftest failed: ' + bad.join(' | '));
  console.log('settings selftest: ' + D.samples.length + ' samples ok');
}

// ── The page ─────────────────────────────────────────────────────────────
var st = fromSettings(D.settings);
st.target = D.target || 'hm';
st.failureTo = '';
var msg = {};          // field -> the element that shows its problem
var outBox, copyBtn, problemsBox;

function field(label, help, input, name) {
  var m = h('div.msg', {id: 'msg-' + name.replace('.', '-'), 'aria-live': 'polite'});
  msg[name] = m;
  return h('div.field', null, h('label.flabel', {for: input.id}, label), input, h('div.help.mut', null, help), m);
}
function text(id, value, set, placeholder) {
  return h('input.text', {type: 'text', id: id, value: value, spellcheck: 'false', autocomplete: 'off', placeholder: placeholder,
    'aria-describedby': 'msg-' + id, oninput: function (e) { set(e.target.value); update(); }});
}

// extra: a button that stands next to the add button (the lock block's fill).
function rowsEditor(name, rows, leftLabel, rightLabel, leftHint, rightHint, extra) {
  var box = h('div.rows');
  var head = h('div.rowhead.mut', null, h('span', null, leftLabel), h('span', null, rightLabel));
  function draw() {
    box.textContent = '';
    // The column names only above rows.
    head.hidden = !rows.length;
    rows.forEach(function (r, i) {
      box.appendChild(h('div.row2', null,
        h('input.text', {type: 'text', value: r[0], spellcheck: 'false', autocomplete: 'off', placeholder: leftHint,
          'aria-label': leftLabel + ' ' + (i + 1), oninput: function (e) { r[0] = e.target.value; update(); }}),
        h('input.text', {type: 'text', value: r[1], spellcheck: 'false', autocomplete: 'off', placeholder: rightHint,
          'aria-label': rightLabel + ' ' + (i + 1), oninput: function (e) { r[1] = e.target.value; update(); }}),
        h('button.icon.del', {type: 'button', title: 'Remove this row', 'aria-label': 'Remove row ' + (i + 1),
          onclick: function () {
            rows.splice(i, 1);
            draw();
            update();
            // The focus goes to the row that took this one's place, or to Add.
            var next = box.querySelectorAll('.row2')[i];
            (next ? next.querySelector('input') : document.getElementById('add-' + name)).focus();
          }}, icon('x'))));
    });
    box.appendChild(h('div.btnrow', null, h('button.icon', {type: 'button', id: 'add-' + name, title: 'Add a row', 'aria-label': 'Add a row',
      onclick: function () {
        rows.push(['', '']);
        draw();
        update();
        var inputs = box.querySelectorAll('input');
        if (inputs.length > 1) inputs[inputs.length - 2].focus();
      }}, icon('plus')), extra || null));
  }
  draw();
  var m = h('div.msg', {'aria-live': 'polite'});
  msg[name] = m;
  var out = h('div', null, head, box, m);
  out.redraw = draw;
  return out;
}

// The guide a reader of the website needs before anything else.
var INSTALL_URL = 'https://github.com/ikskoder/seqnix#installation';
function sourceBox() {
  var src = D.source;
  var out = [];
  if (src.state === 'web') {
    out.push(h('p', null, 'This page prepares the settings of seqnix before it is installed. It works in your browser alone: ' +
      'nothing you type or choose here is sent anywhere, and nothing is kept when you close it.'));
    out.push(h('div.steps', {role: 'note'},
      h('p.stephead', null, 'To use the result:'),
      h('ol', null,
        h('li', null, 'Choose in the first block whether seqnix runs for you alone (home-manager) or for the whole computer (the NixOS module), then fill in the fields.'),
        h('li', null, 'Press Copy at the bottom of the page.'),
        h('li', null, 'Add seqnix to your flake as the ', h('a', {href: INSTALL_URL, target: '_blank', rel: 'noopener noreferrer'}, 'installation guide'),
          ' says, and put the copied text in your configuration.'),
        h('li', null, 'Rebuild. Later, seqnix settings --open opens this page with your own settings filled in.'))));
    return h('div.box', null, out);
  }
  if (src.state === 'none') {
    out.push(h('p', null, 'There is no settings file. seqnix uses the channel your system was built from' +
      (D.detected ? ' (the last check used ' + D.detected + ').' : '.')));
  } else {
    out.push(h('p', null, 'The fields show the settings seqnix uses now, from ', h('code', null, src.path),
      src.from_nix ? '. That file is built from your Nix settings.' : '.'));
    // With flake inputs named, the channels come from the lock file and
    // never from the system (channels.rs channels_info).
    if (!st.channels.length && st.lockInputs.length) {
      out.push(h('p', null, 'No channel is set: seqnix takes the channels from the flake inputs in the lock file block.'));
    } else if (!st.channels.length) {
      out.push(h('p', null, 'No channel is set: seqnix uses the channel your system was built from' +
        (D.detected ? ' (the last check used ' + D.detected + ').' : '.')));
    }
  }
  if (src.state === 'broken') {
    out.push(h('div.banner', {role: 'alert'}, 'seqnix cannot use this file: ' + src.error +
      '. The fields show what could be read from it.'));
  }
  if (D.dropped.length) {
    out.push(h('div.banner', null, 'Your file has entries seqnix does not understand. They are left out of the result: ' +
      D.dropped.join(', ') + '.'));
  }
  // The one thing a reader must not miss: the page writes nothing.
  out.push(h('div.steps', {role: 'note'},
    h('p.stephead', null, 'This page saves nothing. Changing a field here does not change seqnix. To change the settings:'),
    h('ol', null,
      h('li', null, 'Change the fields below.'),
      h('li', null, 'Press Copy at the bottom of the page.'),
      h('li', null, 'Open your Nix configuration and put the copied text in place of your whole services.seqnix block.'),
      h('li', null, 'Rebuild: nixos-rebuild switch, or home-manager switch if seqnix is in your home-manager configuration.')),
    h('p', null, 'Until you rebuild, seqnix keeps the old settings. Without the Nix module, choose "JSON file" at the bottom and save it as ~/.config/seqnix/config.json instead: no rebuild then.')));
  return h('div.box', null, out);
}

// The provider list is made once (a rebuilt select would lose the keyboard
// focus at every arrow key); the fields under it follow the choice.
var providerHelp = h('div.help.mut');
var providerSel = h('select.text', {id: 'classifier-provider', 'aria-describedby': 'msg-classifier-provider',
  onchange: function (e) { st.provider = e.target.value; drawClassifier(); update(); }},
  [''].concat(Object.keys(PROVIDERS)).map(function (p) {
    return h('option', {value: p, selected: st.provider === p}, p || 'off');
  }));
if (st.provider && !own(PROVIDERS, st.provider)) providerSel.appendChild(h('option', {value: st.provider, selected: true}, st.provider));
msg['classifier.provider'] = h('div.msg', {id: 'msg-classifier-provider', 'aria-live': 'polite'});
var providerField = h('div.field', null, h('label.flabel', {for: 'classifier-provider'}, 'Provider'), providerSel, providerHelp,
  msg['classifier.provider']);
var classifierBox = h('div');
var keyHelp = null;
// The most texts asked about in one check. Shown with a provider, and
// without one only while the file holds a value (the tool judges it either
// way, so a bad one must have a place to be fixed).
function maxPerRunField() {
  return field('Most texts asked about in one check',
    'A limit on what the provider can cost you and on its rate limits: the first check after turning this on may find hundreds of texts. ' +
    'Texts left over are asked about in the next checks. From 1 to 2000. Empty: 200.',
    h('input.text.short', {type: 'text', id: 'classifier-max_per_run', value: st.maxPerRun, inputmode: 'numeric', placeholder: '200',
      'aria-describedby': 'msg-classifier-max_per_run',
      oninput: function (e) { st.maxPerRun = e.target.value.trim(); st.maxPerRunBad = false; update(); }}), 'classifier.max_per_run');
}
function drawClassifier() {
  classifierBox.textContent = '';
  keyHelp = null;
  Object.keys(msg).forEach(function (k) { if (k.indexOf('classifier.') === 0 && k !== 'classifier.provider') delete msg[k]; });
  var p = st.provider;
  var spec = own(PROVIDERS, p);
  providerHelp.textContent = own(PROVIDER_TEXT, p) || '';
  if (!p) {
    if (st.url) classifierBox.appendChild(field('Address', 'Only used with a provider.', text('classifier-url', st.url, function (v) { st.url = v; }), 'classifier.url'));
    if (st.maxPerRun || st.maxPerRunBad) classifierBox.appendChild(maxPerRunField());
    return;
  }
  if (!spec || spec.own_url || st.url) {
    classifierBox.appendChild(field('Address', 'The address of the service.',
      text('classifier-url', st.url, function (v) { st.url = v; }, p === 'local' ? 'http://127.0.0.1:8080/v1/systemone' : 'https://...'), 'classifier.url'));
  }
  classifierBox.appendChild(field('Model', spec && spec.model ? 'Empty: ' + spec.model + '.' : 'The name of your deployment.',
    text('classifier-model', st.model, function (v) { st.model = v; }, spec && spec.model ? spec.model : ''), 'classifier.model'));
  if (!spec || spec.key || spec.key_optional || st.keyFile) {
    var f = field('Key file', '', text('classifier-key_file', st.keyFile, function (v) { st.keyFile = v; }, '~/.config/seqnix/classifier.key'),
      'classifier.key_file');
    keyHelp = f.querySelector('.help');
    classifierBox.appendChild(f);
  }
  classifierBox.appendChild(field('Lowest answer that counts as yes',
    'The model answers with a number from 0 to 1: how sure it is that a text describes a compromised release. ' +
    'An answer at this number or above counts as yes. Below it the finding says "not confirmed", and at 0.4 or below it counts as no. ' +
    'From 0.5 to 0.99. Empty: 0.9.',
    h('input.text.short', {type: 'text', id: 'classifier-threshold', value: st.threshold, inputmode: 'decimal', placeholder: '0.9',
      'aria-describedby': 'msg-classifier-threshold', oninput: function (e) { st.threshold = e.target.value.trim(); update(); }}), 'classifier.threshold'));
  classifierBox.appendChild(maxPerRunField());
}

// What seqnix found in the lock file of your settings (lock_file_state in
// settings.rs), shown only while the field still names that file. The notes
// under the inputs do not stop the copy: seqnix accepts these settings, and
// most notes cost only the pin advice. The texts are set only when they
// change, so a screen reader does not repeat them at every key.
var lockInfo = h('div.help.mut', {id: 'lock-info', 'aria-live': 'polite'});
var lockNotes = h('div.note', {id: 'lock-notes', 'aria-live': 'polite'});
var lockShown = null;
// A label for a nixpkgs input of the lock file: stable or unstable by the
// branch it follows, else its own name without nixpkgs- in front.
function guessLabel(i, taken) {
  var base = /^(nixos|nixpkgs)-unstable$/.test(i.ref) ? 'unstable'
    : /^(nixos|nixpkgs)-[0-9]+\.[0-9]+$/.test(i.ref) ? 'stable'
    : i.name.toLowerCase().replace(/^nixpkgs-/, '').replace(/[^a-z0-9-]+/g, '-').replace(/^[^a-z]+/, '').slice(0, 18) || 'nixpkgs';
  var label = base;
  for (var n = 2; taken.indexOf(label) >= 0 || label === 'schema'; n++) label = base + '-' + n;
  return label;
}
var lockRows = null;
var lockFill = h('button.small', {type: 'button', id: 'fill-lock-inputs', title: 'Add a row for each nixpkgs input of this file that has none',
  onclick: function () {
    lockView().missing.forEach(function (i) {
      st.lockInputs.push([guessLabel(i, st.lockInputs.map(function (r) { return r[0]; })), i.name]);
    });
    lockRows.redraw();
    update();
  }}, 'Fill in the nixpkgs inputs');
// ── A lock file chosen in the browser (the website's page) ────────────────
// The same reading as settings.rs lock_file_state, points_at_nixpkgs and
// channels.rs lock_node, for the page that runs before seqnix is installed.
// tests/page_check.py gives both the same files and compares what the page
// shows. Known differences: JavaScript puts input names that are whole
// numbers first, reads a lastModified written as 1.0 or 1e3 as a whole
// number, and knows the characters of its own Unicode version.
var MAX_LOCK_BYTES = 16 * 1024 * 1024;
var MAX_LOCK_INPUTS = 1000;
var lockPicked = false;
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function asciiLower(t) { return t.replace(/[A-Z]/g, function (c) { return String.fromCharCode(c.charCodeAt(0) + 32); }); }
// text.rs clean: other characters as spaces, spaces folded, cut with an ellipsis.
function cleanText(t, limit) {
  var chars = Array.from(t.replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}]/gu, ' ').trim().replace(/\s+/gu, ' '));
  return chars.length > limit ? chars.slice(0, limit - 1).join('') + '…' : chars.join('');
}
function lockStep(nodes, root, node, key, budget) {
  budget.n -= 1;
  var inputs = node ? own(node, 'inputs') : undefined;
  var ref = typeof key === 'string' && isObj(inputs) ? own(inputs, key) : undefined;
  if (budget.n < 0) return null;
  if (typeof ref === 'string') { var n = own(nodes, ref); return isObj(n) ? n : null; }
  if (Array.isArray(ref) && ref.length) {
    var at = root;
    for (var i = 0; i < ref.length; i++) {
      at = lockStep(nodes, root, at, ref[i], budget);
      if (!at) return null;
    }
    return at;
  }
  return null;
}
function pointsAtNixpkgs(o) {
  if (!isObj(o)) return false;
  var text = function (k) { var v = own(o, k); return typeof v === 'string' ? v : ''; };
  var type = text('type');
  if (type === 'github' || type === 'gitlab' || type === 'sourcehut') return asciiLower(text('owner')) === 'nixos' && text('repo') === 'nixpkgs';
  if (type === 'indirect') return text('id') === 'nixpkgs';
  var url = asciiLower(text('url'));
  return ['github.com/nixos/nixpkgs', 'channels.nixos.org/', 'releases.nixos.org/', 'nixos.org/channels/'].some(function (p) { return url.indexOf(p) >= 0; });
}
// The year unpadded below 1000, as time.rs writes it.
function lockDate(v) {
  if (typeof v !== 'number' || !Number.isInteger(v)) return '';
  var ms = v * 1000;
  if (!(Math.abs(ms) <= 8.64e15)) return '';
  var d = new Date(ms);
  var y = d.getUTCFullYear();
  var two = function (n) { return (n < 10 ? '0' : '') + n; };
  return y >= 1 && y <= 9999 ? y + '-' + two(d.getUTCMonth() + 1) + '-' + two(d.getUTCDate()) : '';
}
// What json.rs refuses in a whole file: nesting deeper than 128 (MAX_DEPTH)
// and numbers too large for a double.
function lockShapeOk(v, depth) {
  if (depth > 128) return false;
  if (typeof v === 'number') return isFinite(v);
  if (v === null || typeof v !== 'object') return true;
  var keys = Object.keys(v);
  for (var i = 0; i < keys.length; i++) if (!lockShapeOk(v[keys[i]], depth + 1)) return false;
  return true;
}
function lockFromJson(lock) {
  if (!isObj(lock) || !isObj(own(lock, 'nodes')) || !lockShapeOk(lock, 1)) return {state: 'unreadable'};
  var nodes = lock.nodes;
  var rootName = own(lock, 'root');
  var root = typeof rootName === 'string' && isObj(own(nodes, rootName)) ? nodes[rootName] : null;
  var rootInputs = root ? own(root, 'inputs') : undefined;
  var names = isObj(rootInputs) ? Object.keys(rootInputs) : [];
  var inputs = names.slice(0, MAX_LOCK_INPUTS).map(function (name) {
    var node = lockStep(nodes, root, root, name, {n: 64});
    var part = function (p, k) { var x = node ? own(node, p) : undefined; return isObj(x) ? own(x, k) : undefined; };
    var ref = part('original', 'ref');
    ref = typeof ref === 'string' ? cleanText(ref, 60) : '';
    var channel = RE.lock_channel.test(ref);
    return {name: cleanText(name, 60), channel: channel, nixpkgs: channel || pointsAtNixpkgs(node ? own(node, 'original') : undefined),
      ref: ref, date: lockDate(part('locked', 'lastModified'))};
  });
  return {state: 'read', inputs: inputs, more: Math.max(0, names.length - MAX_LOCK_INPUTS)};
}
var lockPicks = 0;
function pickLock(e) {
  var file = e.target.files && e.target.files[0];
  if (!file) return;
  // Only the file chosen last counts, however long an earlier one takes.
  var pick = ++lockPicks;
  function done(lock) { if (pick !== lockPicks) return; D.lock = lock; lockPicked = true; lockShown = null; update(); }
  if (file.size > MAX_LOCK_BYTES) { done({state: 'unreadable'}); return; }
  file.arrayBuffer().then(function (buf) {
    var lock;
    try {
      // Strict: a byte that is no UTF-8 or a byte order mark makes the file
      // unreadable, as this tool's reader has it.
      lock = lockFromJson(JSON.parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(buf)));
    } catch (err) {
      lock = {state: 'unreadable'};
    }
    done(lock);
  }, function () { done({state: 'unopened'}); });
}
var LOCK_LISTED = 40;
function lockView() {
  var L = D.lock || {};
  // The tool's page shows the file of the settings while the field names
  // it; the website's page the file chosen in the browser.
  var shown = D.web ? lockPicked : !!st.lockFile && st.lockFile === own(D.settings, 'lock_file');
  if (!L.state || !shown) return {info: '', notes: [], missing: []};
  var by = Object.create(null);
  var inputs = L.inputs || [];
  inputs.forEach(function (i) { by[i.name] = i; });
  var chan = Object.create(null);
  st.channels.forEach(function (r) { if (r[0]) chan[r[0]] = r[1]; });
  // The channels a check uses (channels.rs channels_info): the ones above,
  // and for a label not above, the branch its input follows when that is a
  // channel name. A pin is looked for among the releases of all of them
  // (pins.rs sync_pins).
  var configured = st.channels.map(function (r) { return r[1]; });
  st.lockInputs.forEach(function (r) {
    var i = by[r[1]];
    if (r[0] && !chan[r[0]] && i && i.channel) configured.push(i.ref);
  });
  var notes = [];
  var info;
  if (L.state === 'missing') info = 'seqnix cannot find this file, or cannot see it.';
  else if (L.state === 'unopened') info = 'Your browser could not open this file.';
  else if (L.state === 'unreadable') info = 'This file cannot be read as a flake lock file.';
  else {
    // Only the nixpkgs inputs are worth picking: seqnix reads no other input
    // of the file, and what the others install is checked like every
    // installed package.
    var nix = inputs.filter(function (i) { return i.nixpkgs; });
    var others = inputs.length - nix.length + (L.more || 0);
    info = (nix.length
      ? 'nixpkgs inputs in this file: ' + nix.slice(0, LOCK_LISTED).map(function (i) {
        var about = [i.ref, i.date ? 'locked ' + i.date : ''].filter(Boolean).join(', ');
        return i.name + (about ? ' (' + about + ')' : '');
      }).join(', ') + (nix.length > LOCK_LISTED ? ', and ' + (nix.length - LOCK_LISTED) + ' more' : '') + '.'
      : 'This file has no nixpkgs input.') +
      (others ? ' Not listed: ' + others + (others === 1 ? ' other input' : ' other inputs') + '. seqnix does not read them, ' +
        'and what they install is checked like every other installed program.' : '');
    if (!st.lockInputs.some(function (r) { return r[0] && r[1]; })) {
      notes.push('No flake input is named here, so seqnix does not read this file: the findings work, but without the age of your pins and without advice about which pin to move. ' +
        (nix.length ? 'Press "Fill in the nixpkgs inputs" or add them by hand.' : 'Name the input of your nixpkgs below.'));
    }
    st.lockInputs.forEach(function (r) {
      if (!r[0] || !r[1]) return;
      var i = by[r[1]];
      if (!i) {
        if (!L.more) notes.push(r[0] + ': this file has no input ' + r[1] + '.');
        return;
      }
      if (!i.nixpkgs) {
        notes.push(r[0] + ': ' + r[1] + ' does not look like nixpkgs. seqnix looks for its revision among the releases of nixpkgs and will likely not find it.');
        return;
      }
      if (!chan[r[0]] && !i.channel) {
        notes.push(r[0] + ': no channel is set for it above, and ' + r[1] + ' follows no channel branch' +
          (i.ref ? ' (it follows ' + i.ref + ')' : '') + '. Set its channel above.');
      } else if (chan[r[0]] && i.channel && configured.indexOf(i.ref) < 0) {
        notes.push(r[0] + ': ' + r[1] + ' follows ' + i.ref + ', which is none of the channels seqnix compares with. ' +
          'seqnix looks for a pin only among the releases of those channels.');
      }
    });
  }
  if (D.web && L.state === 'read' && !st.lockFile) {
    notes.push('Type above where this file is on the computer that runs seqnix: the page cannot see where you chose it from.');
  }
  // With flake inputs named and no channel above, the channels come from the
  // lock file alone, and without one there the check stops with an error
  // (it never falls back to the system's channel).
  if (st.lockInputs.length && !configured.some(Boolean)) {
    notes.push('seqnix cannot tell which channels to check: no input above follows a channel branch. ' +
      'The check will stop with an error until you set a channel in the Channels block.');
  }
  // The nixpkgs inputs no row names yet: what the fill button adds.
  var named = st.lockInputs.map(function (r) { return r[1]; });
  var missing = L.state === 'read' ? (L.inputs || []).filter(function (i) { return i.nixpkgs && named.indexOf(i.name) < 0; }) : [];
  return {info: info, notes: notes, missing: missing};
}
function drawLock() {
  var v = lockView();
  lockFill.hidden = !v.missing.length;
  var key = v.info + '\n' + v.notes.join('\n');
  if (key === lockShown) return;
  lockShown = key;
  lockInfo.textContent = v.info;
  lockNotes.textContent = '';
  v.notes.forEach(function (t) { lockNotes.appendChild(h('div', null, t)); });
}

// Every block of the page, in order: the list on the right is made from it.
var SECTIONS = [];
function section(title, intro) {
  var rest = Array.prototype.slice.call(arguments, 2);
  var el = h('section.box.sec', {id: 'sec-' + SECTIONS.length}, h('h2', null, title), intro ? h('p.intro', null, intro) : null, rest);
  SECTIONS.push({title: title, el: el, btn: null});
  return el;
}
// The list of blocks: a click goes to the block, the one being read is
// marked, and a block with a value to fix gets a dot.
function tocBox() {
  return h('nav.toc', {'aria-label': 'Blocks of this page'}, h('h3', null, 'On this page'), SECTIONS.map(function (s, i) {
    s.btn = h('button', {type: 'button', id: 'toc-' + i, title: 'Go to ' + s.title,
      onclick: function () { picked = i; s.el.scrollIntoView({behavior: 'smooth', block: 'start'}); }}, s.title);
    return s.btn;
  }));
}
// The block being read: the last one whose top has passed the top of the
// window, or the last block at the very end of a page that was scrolled.
// A block picked in the list stays the marked one (a short block near the
// end never reaches the top) until the reader scrolls past it or moves the
// page by hand.
var picked = null;
function markCurrent() {
  var cur = 0;
  SECTIONS.forEach(function (s, i) { if (s.el.getBoundingClientRect().top <= 90) cur = i; });
  if (window.scrollY > 0 && window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) cur = SECTIONS.length - 1;
  if (picked !== null) {
    var top = SECTIONS[picked].el.getBoundingClientRect().top;
    if (top >= -2) cur = picked; else picked = null;
  }
  SECTIONS.forEach(function (s, i) { if (s.btn) s.btn.ariaCurrent = i === cur ? 'true' : 'false'; });
}
function markProblems() {
  SECTIONS.forEach(function (s) {
    if (!s.btn) return;
    var bad = Array.prototype.some.call(s.el.querySelectorAll('.msg:not(.all)'), function (m) { return m.textContent !== ''; });
    s.btn.className = bad ? 'bad' : '';
    s.btn.ariaLabel = bad ? s.title + ', has a value to fix' : s.title;
  });
}

function update() {
  var err = validate(st);
  if (keyHelp) {
    // What the tool saw of the key file in the settings file, while the field still names that file.
    keyHelp.textContent = ((own(PROVIDERS, st.provider) || {}).key_optional ? 'Only if your server asks for a key, sent as Authorization: Bearer. Empty: no key. ' : '') +
      'The path of a text file with only the API key in it: one line, no quotes, no name in front (not KEY=...). Never the key itself. Only you should be able to read the file (chmod 600).' +
      (D.key_file_state && st.keyFile === own(D.settings.classifier || {}, 'key_file') ? ' The file in your settings: ' + D.key_file_state + '.' : '');
  }
  Object.keys(msg).forEach(function (k) {
    msg[k].textContent = err[k] || '';
    var input = document.getElementById(k.replace('.', '-'));
    if (input && input.tagName !== 'BUTTON') input.ariaInvalid = err[k] ? 'true' : 'false';
  });
  var n = Object.keys(err).length;
  recordsState.textContent = st.cveRecordsBad ? 'Not clear: your file says neither on nor off.'
    : st.cveRecords ? 'On. This is the default, there is nothing to set.'
    : 'Off. Findings without a range stay "version not confirmed" until the tracker has one.';
  recordsState.className = 'state ' + (st.cveRecords && !st.cveRecordsBad ? 'on' : 'off');
  recordsBtn.textContent = st.cveRecordsBad ? 'Use the default (on)' : st.cveRecords ? 'Turn off' : 'Turn on';
  recordsBtn.title = st.cveRecordsBad ? 'Read the CVE records, as seqnix does by default'
    : st.cveRecords ? 'Stop reading the CVE records' : 'Read the CVE records again';
  ignoreList.textContent = '';
  if (!st.ignore.length) ignoreList.appendChild(h('p.mut', null, 'None. Every user decides for themselves with seqnix ignore.'));
  st.ignore.forEach(function (e, i) {
    ignoreList.appendChild(h('div.field', null,
      h('p', null, (e.key || '?') + ' at ' + (e.level || '?') + ': ' + (e.reason || '')),
      h('button.small', {type: 'button', id: 'ignore-drop-' + i, title: 'Take this finding off the list',
        onclick: function () { st.ignore.splice(i, 1); update(); }}, 'Take off')));
  });
  nvdState.textContent = st.nvdBad ? 'Not clear: your file says neither on nor off.'
    : st.nvd ? 'On. This is the default, there is nothing to set.'
    : 'Off. Exploited vulnerabilities that the nixpkgs tracker never tied to a package are not found, and more versions stay "not confirmed".';
  nvdState.className = 'state ' + (st.nvd && !st.nvdBad ? 'on' : 'off');
  nvdBtn.textContent = st.nvdBad ? 'Use the default (on)' : st.nvd ? 'Turn off' : 'Turn on';
  nvdBtn.title = st.nvdBad ? 'Use the NVD, as seqnix does by default'
    : st.nvd ? 'Stop using the NVD' : 'Use the NVD again';
  strictState.textContent = st.strictBad ? 'Not clear: your file says neither on nor off.'
    : st.strict ? 'On. The release of your update lag is chosen whatever is open, and pins on other releases are not looked at.'
    : 'Off. This is the default, there is nothing to set.';
  strictState.className = 'state ' + (st.strict && !st.strictBad ? 'on' : 'off');
  strictBtn.textContent = st.strictBad ? 'Use the default (off)' : st.strict ? 'Turn off' : 'Turn on';
  strictBtn.title = st.strictBad ? 'Leave strict privacy off, as seqnix does by default'
    : st.strict ? 'Stop strict privacy' : 'Start strict privacy';
  REPORT_LEVELS.forEach(function (l, i) {
    var on = !st.reportLevelsBad && st.reportLevels.indexOf(l[0]) >= 0;
    levelBtns[i].ariaPressed = on ? 'true' : 'false';
    levelBtns[i].title = (on ? 'Open the report without the level ' : 'Open the report with the level ') + l[0];
  });
  levelsState.textContent = st.reportLevelsBad ? 'Not clear: your file does not name levels seqnix knows. Until you choose, the report opens with critical, high and medium.'
    : !st.reportLevels.length ? ''
    : 'The report opens with ' + wordList(st.reportLevels) + (reportLevelsDefault(st) ? '. This is the default, there is nothing to set.' : '.');
  levelsState.className = 'state ' + (reportLevelsDefault(st) ? 'off' : 'on');
  problemsBox.textContent = n ?(n === 1 ? '1 value needs fixing' : n + ' values need fixing') + ', see the red notes above.' : '';
  outBox.textContent = st.target === 'json' ? snippetJson(st) : st.target === 'try' ? snippetTry(st) : snippetNix(st);
  copyBtn.disabled = n > 0;
  copyBtn.title = n ? 'Fix the values above first' : 'Copy the text above';
  drawLock();
  markProblems();
}

// Where seqnix runs: what the result is written for. The NixOS module runs
// one system service for the whole computer and needs to know who hears of
// a failed check (nix/nixos-module.nix failureNotifications, no default),
// and full paths: the service reads no home.
var TARGETS = [
  ['hm', 'Home Manager', 'For you alone: seqnix runs as your user, from your home-manager configuration.'],
  ['nixos', 'NixOS module', 'For the whole computer: one system service checks, and each user is told what it found.'],
  ['json', 'Settings file', 'Without a module: the settings go into ~/.config/seqnix/config.json. The timer is yours to set up.']
];
if (D.web) TARGETS.push(['try', 'Try it first', 'Nothing installed: one check with these settings, run from GitHub, then the report opens.']);
var targetHelp = h('div.help.mut');
var targetSeg = h('div.seg', {role: 'group', 'aria-label': 'Where seqnix runs'}, TARGETS.map(function (t) {
  return h('button', {type: 'button', id: 'target-' + t[0], title: t[2], onclick: function () { chooseTarget(t[0]); }}, t[1]);
}));
var failureSel = h('select.text', {id: 'failure_notifications', 'aria-describedby': 'msg-failure_notifications',
  onchange: function (e) { st.failureTo = e.target.value; update(); }},
  h('option', {value: ''}, 'choose'), h('option', {value: 'everyone'}, 'everyone'), h('option', {value: 'wheel'}, 'wheel (the administrators)'));
var failureField = field('Who is told when the check fails',
  'Required with the NixOS module, it has no default: everyone who uses this computer, or only the members of the group wheel.', failureSel, 'failure_notifications');
function chooseTarget(t) {
  st.target = t;
  targetHelp.textContent = TARGETS.filter(function (x) { return x[0] === t; })[0][2];
  targetSeg.querySelectorAll('button').forEach(function (b) { b.ariaPressed = b.id === 'target-' + t ? 'true' : 'false'; });
  failureField.hidden = t !== 'nixos';
  if (cleanBox) cleanBox.hidden = t !== 'try';
  if (outNote) {
    outNote.textContent = t === 'try'
      ? 'Paste this into a terminal (bash or zsh). It builds seqnix with its tests (a minute or two), then checks this computer and opens the report. ' +
        'The first check downloads about 250 MB and reads the nixpkgs tracker slowly on purpose: several minutes. It reads the tracker only ' + TRY_DAYS + ' days back: ' +
        'volunteers run the tracker, and many people trying seqnix at the same time must not overload it. ' +
        'An installation reads 90 days and goes on from what this check fetched. It may show a desktop notification. Nothing else is installed or changed.'
      : t === 'json'
      ? 'Save this as ~/.config/seqnix/config.json. The timer is not part of this file.'
      : 'Replace your whole services.seqnix block with this, then rebuild' + (t === 'nixos' ? ' (nixos-rebuild switch)' : ' (home-manager switch, or nixos-rebuild switch when home-manager is part of your system)') +
        '. Lines this page does not show, such as package or clipboard, stay as you have them. Nothing changes until you rebuild.';
  }
  update();
}
var outNote = null, cleanBox = null;
function outputSection() {
  outBox = h('pre.out', {id: 'out'});
  problemsBox = h('div.msg.all', {'aria-live': 'polite'});
  copyBtn = h('button.act', {type: 'button', id: 'copy',
    onclick: function () { copyText(outBox.textContent, st.target === 'json' ? 'Copied. Now save it as ~/.config/seqnix/config.json'
      : st.target === 'try' ? 'Copied. Now paste it into a terminal' : 'Copied. Now paste it into your Nix configuration and rebuild'); }}, 'Copy');
  outNote = h('p.mut');
  cleanBox = h('div', null,
    h('p.mut', null, 'Not for you? This removes every file the try left, the settings file included. If seqnix is already installed with home-manager, these folders are its own: do not run it then. ' +
      'The build itself stays in the Nix store until the next garbage collection (nix-collect-garbage).'),
    h('pre.out', {id: 'out-clean'}, TRY_CLEAN),
    h('div.row', null, h('span.grow'), h('button.act', {type: 'button', id: 'copy-clean',
      onclick: function () { copyText(TRY_CLEAN, 'Copied. Paste it into a terminal to remove what the try left'); }}, 'Copy')));
  cleanBox.hidden = true;
  return section('The result', null, outNote, outBox, h('div.row', null, problemsBox, h('span.grow'), copyBtn), cleanBox);
}

var root = document.getElementById('app');
root.appendChild(h('header.top', null, h('div.brand', null, h('h1', null, h('span.mark'), 'seqnix settings'),
  h('span.mut', null, D.web ? 'For seqnix ' + D.version : 'Page built ' + D.generated_local)), themeButton()));
var content = h('div');
var page = h('div.cols', null, content);
root.appendChild(page);
root = content;
root.appendChild(sourceBox());
root.appendChild(section('Where seqnix runs', null, targetSeg, targetHelp, failureField));
root.appendChild(section('Channels',
  'Which NixOS channels to compare with. seqnix reads the package list of each one to see whether an update already fixes a problem. ' +
  'Empty: the channel your system was built from. If you name flake inputs in the next block, the channels come from them instead: then each label needs a channel here, or an input that follows a channel branch such as nixos-26.05. ' +
  'A system built from a flake on nixos-unstable looks like a release, so name the channel here.',
  rowsEditor('channels', st.channels, 'Label', 'Channel', 'stable', 'nixos-26.05')));
root.appendChild(section('Flake lock file',
  'Optional. With it, seqnix shows how old each nixpkgs pin is, and the advice in a finding says which pin to move to which release, ' +
  'or that your lock file already holds the fix and only a rebuild is missing. A label with no channel above takes the branch its input follows, when that branch is a channel name such as nixos-26.05.',
  field('Lock file', 'Where it is on the computer that runs seqnix, for example ~/nixos-config/flake.lock.', text('lock_file', st.lockFile, function (v) { st.lockFile = v; }, '~/nixos-config/flake.lock'), 'lock_file'),
  D.web ? field('Look inside it', 'Choose the file here to see its nixpkgs inputs and fill them in below. Your browser reads it, nothing is sent anywhere.',
    h('input.file', {type: 'file', id: 'lock-pick', accept: '.lock,.json,application/json', onchange: pickLock}), 'lock_pick') : null,
  lockInfo,
  h('p.mut', null, 'For each label, the name of its input in that file:'),
  (lockRows = rowsEditor('lock_inputs', st.lockInputs, 'Label', 'Flake input', 'stable', 'nixpkgs', lockFill)),
  lockNotes,
  h('p.mut', null, 'What it costs: the package list of each pinned release that is not the newest one (about 10 MB, once per release). ' +
    'What is asked for depends on the lock file and the channels only, never on what is installed here.')));
var EPSS_URL = 'https://www.first.org/epss/using-epss';
root.appendChild(section('Likely attacks',
  'EPSS estimates, from 0 to 100%, how likely it is that attackers start using a vulnerability in the next 30 days. ' +
  'When the installed version is affected and the score is at least this much, the finding is high and you get a notification.',
  field('Notify from', 'A percentage from 0.1 to 50. Empty: 10%.',
    h('span.unit', null, h('input.text.short', {type: 'text', id: 'epss_threshold_percent', value: st.epss, inputmode: 'decimal', placeholder: '10',
      'aria-describedby': 'msg-epss_threshold_percent', oninput: function (e) { st.epss = e.target.value.trim(); st.epssBad = false; update(); }}), h('span', null, '%')), 'epss_threshold_percent'),
  h('div.help.mut', null,
    h('p', null, 'The usual choices, and who argues for them:'),
    h('ul', null,
      h('li', null, '10%, the default: quiet. Only vulnerabilities clearly more likely to be attacked than most notify. Chosen for a desktop, where every notification should matter.'),
      h('li', null, '4%: the FIRST EPSS team gives this as the same amount of work as acting on every vulnerability rated critical by CVSS, about the top tenth. More notifications, and more of what gets attacked is caught early.'),
      h('li', null, '0.8%: their equivalent of acting on CVSS high and critical, about the top half. Too many to be told of on a desktop; for a server someone looks after daily.')),
    h('p', null, 'FIRST says the choice is your own and is best adjusted over time, not picked by feel: ',
      h('a', {href: EPSS_URL, target: '_blank', rel: 'noopener noreferrer'}, 'using EPSS'), '.'))));
root.appendChild(section('Update lag',
  'Optional. If you update only to channel releases that are already some days old (so that a poisoned release is found by others first), ' +
  'say how many days. The report then shows, for each channel, the newest release that old next to the newest one, so you see whether your lag already covers a fix. ' +
  'With a lock file, the advice moves a pin to that older release when it holds the fix.',
  field('Days', 'From 1 to 365. Empty: no lag, only the newest release is shown.',
    h('input.text.short', {type: 'text', id: 'update_delay_days', value: st.delay, inputmode: 'numeric', placeholder: '3',
      'aria-describedby': 'msg-update_delay_days', oninput: function (e) { st.delay = e.target.value.trim(); st.delayBad = false; update(); }}), 'update_delay_days'),
  h('p.mut', null, 'What it costs: one small request a day per channel to the list of releases behind releases.nixos.org, ' +
    'and about 40 MB of disk per channel (up to about 70 MB with a long wait) for the package lists of the last few releases, so the older release is usually at hand. A download of about 10 MB only when it is not (or, while a critical or high finding is open, when it is not the exact one). What is installed here is never sent.')));
var hintFields = HINTS.map(function (x) {
  return h('div.field', null, h('label.flabel', {for: 'hints-' + x[0]}, x[1]),
    h('input.text', {type: 'text', id: 'hints-' + x[0], value: st.hints[x[0]], spellcheck: 'false', autocomplete: 'off',
      placeholder: x[2] || 'nothing', oninput: function (e) { st.hints[x[0]] = e.target.value; update(); }}));
});
msg.hints = h('div.msg', {'aria-live': 'polite'});
var dropHints = st.unknownHints.length ? h('button.small', {type: 'button', id: 'drop-hints', title: 'Leave out the hints seqnix does not know',
  onclick: function () { st.unknownHints = []; dropHints.remove(); update(); document.getElementById('hints-update').focus(); }}, 'Leave them out') : null;
root.appendChild(section('What to do',
  'Optional. The advice in a finding, in this computer\'s own commands: a note to yourself, so that months later you do not have to look up how you update this machine. ' +
  'If you remember your commands, leave all three empty: a finding then shows the general sentence in grey.', hintFields, msg.hints, dropHints));
// The levels as the report shows its buttons, pressed for the levels it opens with.
var levelBtns = REPORT_LEVELS.map(function (l) {
  return h('button.cnt.' + l[2], {type: 'button', id: 'report-level-' + l[0], 'aria-describedby': 'msg-report_levels',
    onclick: function () {
      var on = st.reportLevels.indexOf(l[0]) >= 0;
      st.reportLevels = levelWords(st.reportLevels.filter(function (w) { return w !== l[0]; }).concat(on ? [] : [l[0]]));
      st.reportLevelsBad = false;
      update();
    }}, h('span.clv', null, l[1]));
});
var levelsState = h('p.state', {id: 'report_levels-state', 'aria-live': 'polite'});
msg.report_levels = h('div.msg', {id: 'msg-report_levels', 'aria-live': 'polite'});
root.appendChild(section('Levels in the report',
  'Which levels the report shows when you open it. The others are still counted at the top of the report, and a click on a level there shows its findings. ' +
  'It changes only how the report opens: what is found and what you are notified of stay the same.',
  h('div.counts', {role: 'group', 'aria-label': 'Levels the report shows when it opens'}, levelBtns), levelsState, msg.report_levels));
root.appendChild(section('Tracker history',
  'Each check asks the nixpkgs tracker for new and changed issues. Reading the full window again catches deletions and missed edits. ' +
  'A shorter interval finds them sooner and makes more requests to the volunteer-run tracker.',
  field('Days between full reads', 'Enter 1 to 365 days. Leave empty for 30 days.',
    h('input.text.short', {type: 'text', id: 'tracker_reconcile_days', value: st.reconcile, inputmode: 'numeric', placeholder: '30',
      'aria-describedby': 'msg-tracker_reconcile_days', oninput: function (e) { st.reconcile = e.target.value.trim(); st.reconcileBad = false; update(); }}), 'tracker_reconcile_days')));
// No question to answer: it is on unless someone turned it off, and the
// button is the way to turn it off (or back on). A value in the file that
// is neither is settled by the first press, as "on".
var recordsState = h('p.state', {id: 'cve_records-state', 'aria-live': 'polite'});
var recordsBtn = h('button.small', {type: 'button', id: 'cve_records', 'aria-describedby': 'msg-cve_records',
  onclick: function () {
    st.cveRecords = st.cveRecordsBad ? true : !st.cveRecords;
    st.cveRecordsBad = false;
    update();
  }});
msg.cve_records = h('div.msg', {id: 'msg-cve_records', 'aria-live': 'polite'});
root.appendChild(section('CVE records',
  'The nixpkgs tracker often gives no range of affected versions, and then a finding says "version not confirmed". ' +
  'seqnix reads the CVE record itself, where the project often names the versions that have the vulnerability and the version that fixes it.',
  recordsState,
  h('p.mut', null, 'What it costs: about 300 small requests to the CVE Program (cveawg.mitre.org) the first time, ' +
    'then a few dozen a day. About 1 MB on disk.'),
  h('p.mut', null, 'What it tells others: the records asked for are the same on every computer, they come from the list of the nixpkgs tracker, not from what is installed here. ' +
    'The CVE Program sees that a seqnix user asks, and when, but not which programs you have.'),
  recordsBtn, msg.cve_records));
var nvdState = h('p.state', {id: 'nvd-state', 'aria-live': 'polite'});
var nvdBtn = h('button.small', {type: 'button', id: 'nvd', 'aria-describedby': 'msg-nvd',
  onclick: function () {
    st.nvd = st.nvdBad ? true : !st.nvd;
    st.nvdBad = false;
    update();
  }});
msg.nvd = h('div.msg', {id: 'msg-nvd', 'aria-live': 'polite'});
var ignoreList = h('div', {id: 'ignore-list'});
msg.ignore = h('div.msg', {id: 'msg-ignore', 'aria-live': 'polite'});
// Only when the settings hold some (or a value that is no list, to fix): an empty block that cannot add any
// (the key comes from seqnix show, the README says how) was text with no use.
if (st.ignore.length || st.ignoreBad) root.appendChild(section('Accepted for every user',
  'Findings the owner of this computer accepted, hidden for every user until their level rises. ' +
  'Each user can still hide others for themselves with seqnix ignore. Add an entry in your Nix code: ' +
  'services.seqnix.ignore = [ { key = "..."; level = "high"; reason = "..."; } ]; (seqnix show prints the key of a finding).',
  ignoreList, msg.ignore));
root.appendChild(section('NVD',
  'The safety net for what the nixpkgs tracker missed: seqnix compares the names and versions of the installed packages with the NVD vulnerability database on this computer. ' +
  'It finds exploited vulnerabilities the tracker never tied to a package, and its version ranges settle many versions the other sources leave unclear. ' +
  'Without it seqnix misses exactly the kind of threat it is for: leave it on.',
  nvdState,
  h('p.mut', null, 'What it costs: the whole database once (about 250 MB), then the changes every three days (about 7 MB) and the whole database again every 90 days. Turn it off only if these downloads are a real problem. ' +
    'Turning it off removes the copy, turning it on again downloads it again.'),
  h('p.mut', null, 'What it tells others: the same files for every computer, so NVD sees that someone downloads them, never what is installed here.'),
  nvdBtn, msg.nvd));
var strictState = h('p.state', {id: 'strict-state', 'aria-live': 'polite'});
var strictBtn = h('button.small', {type: 'button', id: 'strict_privacy', 'aria-describedby': 'msg-strict_privacy',
  onclick: function () {
    st.strict = st.strictBad ? false : !st.strict;
    st.strictBad = false;
    update();
  }});
msg.strict_privacy = h('div.msg', {id: 'msg-strict_privacy', 'aria-live': 'polite'});
root.appendChild(section('Strict privacy',
  'Optional, off by default. seqnix never sends the list of installed programs anywhere, and the files it asks for depend on your settings, not on what is installed. ' +
  'Two things can still show in its requests to the release server of NixOS: whether a critical or high finding is open here (the release of the update lag then moves on sooner), and which nixpkgs revision your lock file pins (seqnix downloads the package list of that release). ' +
  'Strict privacy hides both.',
  strictState,
  h('p.mut', null, 'What it costs: the advice for your pins works only for a pin on a release seqnix has anyway (the newest release of a channel, or the release of your update lag). Other pins are shown as "not looked at".'),
  h('p.mut', null, 'What it does not hide: the NixOS binary cache sees every package this computer downloads when you update. ' +
    'Your internet provider and your DNS server see which servers seqnix asks and when, and every server sees your IP address (behind a proxy set in the https_proxy variable, the proxy\'s address).'),
  strictBtn, msg.strict_privacy));
drawClassifier();
root.appendChild(section('Reading the texts with a model',
  'Optional. A decision model (Google Gemini, TypeSafe AI Jev, Microsoft-Decision-1, Cloudflare Clef, or a server on this computer) can judge whether a record describes a compromised release (a backdoor in the package itself), instead of the built-in word pattern. ' +
  'With a hosted provider, public texts are sent to that company with your key. Which texts are sent never depends on what is installed here.',
  providerField, classifierBox));
root.appendChild(section('Timer',
  'How often seqnix wakes up to see whether a check is due. It does not check at every wake-up: a check runs when the last full one is more than 20 hours old, so about once a day. ' +
  'After a check where a source failed, it tries again at the first wake-up after 2, 4, 8, 16, then 20 hours (after 2 hours while a new installation is still downloading its first copies). A longer value here only makes each of these happen later. ' +
  'seqnix cannot see this value. Leave it empty to keep yours: the result then marks where your own line goes.',
  field('Every', 'For example 3h (the default), 90min or 1d.', text('interval', st.interval, function (v) { st.interval = v; }, D.defaults.interval), 'interval')));
root.appendChild(outputSection());
page.appendChild(tocBox());
chooseTarget(st.target);
markCurrent();
window.addEventListener('scroll', markCurrent, {passive: true});
window.addEventListener('resize', markCurrent);
['wheel', 'touchmove', 'keydown'].forEach(function (name) {
  window.addEventListener(name, function () { picked = null; }, {passive: true});
});
if (location.hash === '#selftest') selftest();

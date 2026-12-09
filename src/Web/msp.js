(function () {
  'use strict';
  var C, active = null;
  var guides = [
    { id: 'start', category: 'Getting started', title: 'Getting started and customer review', effort: 'Short review', description: 'Understand one customer and the evidence available before making decisions.',
      prerequisites: 'Choose a customer and confirm that the appropriate read access is available.',
      steps: ['Open Customers and verify the customer and its access status.', 'Open Status and review the customer, the collection dates and any unavailable or partial checks.', 'Use Reports & History for assessment detail. Confirm evidence is current and relevant before deciding what needs attention.'],
      warning: 'An unavailable check or an old assessment is not an all-clear.', result: 'A customer review with known coverage and next actions.',
      links: [['Customers', '#customers'], ['Status', '#status'], ['Reports & History', '#reports']] },
    { id: 'gaps', category: 'Review', title: 'Review gaps and prepare a brief', effort: 'Focused review', description: 'Turn verified observations into a short, understandable customer update.',
      prerequisites: 'Choose one customer and inspect its cached findings and coverage.',
      steps: ['Review confirmed observations and unknown coverage in Status.', 'Choose evidence for a customer brief below; describe the possible impact and a practical next step.', 'Review the preview for accuracy, sensitive details and incomplete coverage before sharing it manually.'],
      warning: 'Missing data is not a confirmed gap, and a brief is not a compliance guarantee.', result: 'A reviewed brief with evidence dates, limitations and next steps.',
      links: [['Status', '#status'], ['Reports & History', '#reports']] },
    { id: 'rollout', category: 'Deployment', title: 'Playbook: roll out the baseline to all customers', effort: 'Planned rollout', description: 'Prepare, preview, pilot and document a safe baseline rollout.',
      prerequisites: 'Review access, customer readiness and backups before deploying.',
      steps: [
        'Customers: check that every customer is signed in (Customers page). Make your own groups in Settings > Customer groups, for example "Pilot customers" and "Wave 1"; groups by licence are made automatically.',
        'Back up first: Clone & Backup > Backup status shows who has no backup from the last 30 days - back them up with one click.',
        'See where you stand: Remediation / Deployment > Baseline status > Check now. It only reads. Accept deviations a customer has on purpose, with a note.',
        'Deploy: "Deploy what is missing", or Automatic - by licence. Pick a group in the customer step. The preview runs first and changes nothing.',
        'Readiness: the table shows per customer whether it can be changed and why not. One sign-in covers the GDAP customers with the write app approved; other customers are asked one at a time. Customers that are not ready are left out, not blocked on.',
        'Pilot: the change runs for one customer first. Check the result, then continue with the others. The run stops by itself when 3 customers in a row fail completely.',
        'Result: one line per customer. "Deploy again for these customers" repeats the run for those that failed or were not started; the page also remembers them for later ("Continue with these customers").',
        'Something is wrong: Undo / Delete > Undo, pick the whole run under "Whole runs", preview, then undo - again with a pilot customer first.',
        'Record it: create a Change report here for the runs of the rollout.'
      ],
      readiness: [
        'Not ready: GDAP sign-in - press "Sign in once for the GDAP customers" in the readiness table.',
        'Not ready: approval - the ALSecuro write app is not approved in that customer yet: "Approve the write app" in the readiness table or in Settings.',
        'Not ready: sign-in - sign in with an admin of the customer (direct customers, or GDAP without the write app).',
        'Partly ready - your GDAP roles do not cover every kind of change; the missing role is named. The covered kinds run, the others are listed as not started.',
        'Could not be read (Baseline status) - the read sign-in of that customer has ended: sign in again on the Customers page.'
      ],
      warning: 'Review the preview and pilot result before continuing. Undo coverage depends on the type of change.', result: 'A reviewed rollout and a change report in Documentation.',
      links: [['Customers', '#customers'], ['Settings', '#settings'], ['Clone & Backup', '#clone'], ['Remediation / Deployment', '#packages'], ['Undo / Delete', '#undo'], ['Change reports in Documentation', '#docs']] },
    { id: 'followup', category: 'Review', title: 'Follow-up review', effort: 'Focused review', description: 'Revisit evidence, decisions and customer next steps.',
      prerequisites: 'Have the previous review and any agreed exceptions available.',
      steps: ['Review the latest Status evidence and its coverage; refresh explicitly when current data is needed.', 'Compare only evidence collected on a comparable basis and check agreed baseline exceptions.', 'Review relevant change and backup history, then agree and document the next steps with the customer.'],
      warning: 'A change in a count can reflect different coverage rather than an improvement or regression.', result: 'A follow-up with supported observations and agreed actions.',
      links: [['Status', '#status'], ['Remediation / Deployment', '#packages'], ['Clone & Backup', '#clone'], ['Documentation', '#docs']] }
  ];
  var walkthroughs = {
    start: [
      { title: 'Choose a customer', action: 'Check the customer and its read access on Customers.', result: 'You know which customer you are reviewing and whether access is available.', link: ['Open Customers', '#customers'] },
      { title: 'Check the evidence', action: 'Review the customer in Status, including collection dates and coverage.', result: 'You know what was checked and what remains unknown.', link: ['Open Status', '#status'], warning: true },
      { title: 'Review assessment details', action: 'Use Reports & History to inspect relevant, current assessment evidence.', result: 'You have evidence to support the next conversation.', link: ['Open Reports & History', '#reports'] }
    ],
    gaps: [
      { title: 'Inspect the findings', action: 'Review confirmed findings and unknown coverage for one customer in Status.', result: 'You can distinguish observations from missing evidence.', link: ['Open Status', '#status'], warning: true },
      { title: 'Build a customer brief', action: 'Select observations and describe their possible impact and next steps.', result: 'A draft is ready for review.', brief: true, warning: true },
      { title: 'Review and share', action: 'Check the preview, evidence dates and sensitive details before sharing manually.', result: 'A reviewed brief with its limitations and next steps.', brief: true, warning: true }
    ],
    rollout: [
      { title: 'Check customers and groups', action: 'Check customer sign-in and organise pilot and rollout groups.', result: 'You know which customers and groups are ready to review.', link: ['Open Customers', '#customers'], extraLink: ['Open Settings', '#settings'] },
      { title: 'Back up first', action: 'Review Backup status and back up customers without a recent backup.', result: 'You have checked the backup safety net before making changes.', link: ['Open Clone & Backup', '#clone'] },
      { title: 'Check the baseline', action: 'Run the read-only baseline check and record intentional deviations.', result: 'You can see the baseline status and agreed exceptions.', link: ['Open Remediation / Deployment', '#packages'], readiness: [4] },
      { title: 'Preview the deployment', action: 'Choose the deployment and customer group, then review the preview.', result: 'You have reviewed the proposed changes; preview changes nothing.', link: ['Open Remediation / Deployment', '#packages'], warning: true },
      { title: 'Review customer readiness', action: 'Check each customer in the readiness table and address any blockers.', result: 'You know which customers can be changed and why others cannot.', link: ['Open Remediation / Deployment', '#packages'], readiness: [0, 1, 2, 3, 4] },
      { title: 'Run and review a pilot', action: 'Run the change for one pilot customer first and check the result.', result: 'You have reviewed the pilot before continuing with others.', link: ['Open Remediation / Deployment', '#packages'], warning: true },
      { title: 'Review rollout results', action: 'Review each customer result and decide whether to retry failed or unstarted customers.', result: 'You know what completed and what needs another attempt.', link: ['Open Remediation / Deployment', '#packages'] },
      { title: 'Recover if necessary', action: 'If something is wrong, review the whole-run Undo preview and pilot the undo.', result: 'You understand the proposed recovery before making changes.', link: ['Open Undo / Delete', '#undo'], warning: true },
      { title: 'Record the rollout', action: 'Create a change report for the rollout runs in Documentation.', result: 'A change report is available for review or sharing.', link: ['Open Documentation', '#docs'] }
    ],
    followup: [
      { title: 'Review current evidence', action: 'Check Status dates and coverage; refresh explicitly when current data is needed.', result: 'You know how current and complete the evidence is.', link: ['Open Status', '#status'] },
      { title: 'Compare and review exceptions', action: 'Compare only like-for-like evidence and check agreed baseline exceptions.', result: 'Differences and exceptions are understood in context.', link: ['Open Remediation / Deployment', '#packages'], warning: true },
      { title: 'Agree next steps', action: 'Review relevant changes and backups, then agree next steps with the customer.', result: 'The follow-up has documented actions.', link: ['Open Clone & Backup', '#clone'], extraLink: ['Open Documentation', '#docs'] }
    ]
  };
  function destroy() { if (active) { active.disposed = true; active.sequence++; active = null; } }
  function mount(main) {
    destroy();
    var el = C.el, st = { disposed: false, sequence: 0, q: '', category: '', guide: '' };
    active = st;
    var root = el('div', { class: 'msp-page' });
    main.appendChild(root);
    root.appendChild(el('div', { class: 'eyebrow', text: 'WORKSPACE / GUIDANCE' }));
    root.appendChild(el('h1', { text: 'MSP playbooks' }));
    root.appendChild(el('p', { class: 'sub', text: 'Practical guides for safe customer work and clear, evidence-led conversations.' }));
    var library = el('section', { class: 'msp-panel', 'aria-label': 'Playbook library' });
    var search = el('input', { type: 'search', placeholder: 'Search playbooks', 'aria-label': 'Search playbooks' });
    var filter = el('select', { 'aria-label': 'Playbook category' }, ['All', 'Getting started', 'Review', 'Deployment'].map(function (x) { return el('option', { value: x === 'All' ? '' : x, text: x }); }));
    var cards = el('div', { class: 'msp-grid' }), detail = el('section', { class: 'msp-detail', 'aria-label': 'Playbook detail', hidden: true });
    library.appendChild(el('h2', { text: 'Playbook library' }));
    library.appendChild(el('div', { class: 'msp-tools' }, [search, filter]));
    library.appendChild(cards); root.appendChild(library); root.appendChild(detail);
    function renderLibrary() {
      cards.textContent = '';
      var shown = guides.filter(function (g) { return (!st.category || g.category === st.category) && (g.title + ' ' + g.description + ' ' + g.steps.join(' ')).toLowerCase().indexOf(st.q) >= 0; });
      shown.forEach(function (g) {
        cards.appendChild(el('button', { type: 'button', class: 'msp-guide', onclick: function () { showGuide(g); } }, [
          el('span', { class: 'msp-tag', text: g.category + ' / ' + g.effort }), el('strong', { text: g.title }),
          el('span', { text: g.description }), el('span', { class: 'msp-link', text: 'Open guide' })
        ]));
      });
      if (!shown.length) { cards.appendChild(el('p', { class: 'muted', text: 'No playbooks match. Change the search or category.' })); }
    }
    var briefPanel;
    function showGuide(g) {
      var index = 0, steps = walkthroughs[g.id], reviewed = [], storageError = '', storageKey = 'aso-msp-guide-' + g.id + '-v1';
      try {
        var saved = JSON.parse(localStorage.getItem(storageKey) || 'null');
        if (saved && Array.isArray(saved.reviewed)) {
          reviewed = saved.reviewed.filter(function (i, n, all) { return Number.isInteger(i) && i >= 0 && i < steps.length && all.indexOf(i) === n; });
          if (Number.isInteger(saved.index) && saved.index >= 0 && saved.index < steps.length) { index = saved.index; }
        }
      } catch (e) { storageError = 'Guide progress could not be read from this browser.'; }
      function saveProgress() {
        try { localStorage.setItem(storageKey, JSON.stringify({ index: index, reviewed: reviewed })); storageError = ''; return true; }
        catch (e) { storageError = 'Guide progress could not be saved in this browser.'; return false; }
      }
      st.guide = g.id; library.hidden = true; briefPanel.hidden = true; detail.hidden = false;
      function backToLibrary() { detail.hidden = true; library.hidden = false; briefPanel.hidden = false; st.guide = ''; search.focus(); }
      function draw(focusStep) {
        var step = steps[index]; detail.textContent = '';
        detail.appendChild(el('div', { class: 'msp-detail-head' }, [
          el('div', {}, [el('span', { class: 'msp-tag', text: g.category + ' / ' + g.effort }), el('h2', { text: g.title })]),
          el('button', { type: 'button', class: 'btn', text: 'Back to library', onclick: backToLibrary })
        ]));
        detail.appendChild(el('div', { class: 'msp-overview' }, [el('strong', { text: 'Before you start' }), el('p', { text: g.prerequisites })]));
        if (step.warning) { detail.appendChild(el('p', { class: 'msp-warning', text: g.warning })); }
        detail.appendChild(el('div', { class: 'msp-progress-summary' }, [
          el('span', { text: 'Step ' + (index + 1) + ' of ' + steps.length }),
          el('span', { class: 'muted', text: reviewed.length + ' reviewed by you' }),
          el('button', { type: 'button', class: 'btn', text: 'Reset guide', onclick: function () { index = 0; reviewed = []; saveProgress(); draw(true); } })
        ]));
        detail.appendChild(el('div', { class: 'msp-progress-bar', role: 'progressbar', 'aria-label': 'Guide steps reviewed by you', 'aria-valuemin': '0', 'aria-valuemax': String(steps.length), 'aria-valuenow': String(reviewed.length) },
          [el('span', { style: 'width:' + Math.round(100 * reviewed.length / steps.length) + '%' })]));
        var progress = el('nav', { class: 'msp-progress', 'aria-label': 'Guide steps' });
        steps.forEach(function (item, i) {
          progress.appendChild(el('button', { type: 'button', class: 'msp-progress-item' + (i === index ? ' is-current' : '') + (reviewed.indexOf(i) >= 0 ? ' is-reviewed' : ''), 'aria-current': i === index ? 'step' : null,
            'aria-label': 'Go to step ' + (i + 1) + ': ' + item.title + (reviewed.indexOf(i) >= 0 ? ' (reviewed)' : ''), onclick: function () { index = i; saveProgress(); draw(true); } },
          [el('span', { class: 'msp-step-number', text: String(i + 1) }), el('span', { text: item.title })]));
        });
        detail.appendChild(progress);
        var body = el('section', { class: 'msp-active-step', 'aria-label': 'Current guide step' });
        body.appendChild(el('span', { class: 'msp-step-kicker', text: 'STEP ' + (index + 1) + ' OF ' + steps.length }));
        body.appendChild(el('h3', { tabindex: '-1', text: step.title }));
        body.appendChild(el('p', { class: 'msp-action', text: step.action }));
        body.appendChild(el('div', { class: 'msp-expected' }, [el('strong', { text: 'What to look for' }), el('p', { text: step.result })]));
        var links = [];
        if (step.link) { links.push(el('a', { class: 'btn primary', href: step.link[1], target: '_blank', rel: 'noopener noreferrer', text: step.link[0] + ' (new tab)' })); }
        if (step.extraLink) { links.push(el('a', { class: 'btn', href: step.extraLink[1], target: '_blank', rel: 'noopener noreferrer', text: step.extraLink[0] + ' (new tab)' })); }
        if (step.brief) { links.push(el('button', { type: 'button', class: 'btn primary', text: 'Go to customer brief', onclick: function () { backToLibrary(); briefPanel.scrollIntoView({ block: 'start', behavior: 'smooth' }); } })); }
        if (links.length) { body.appendChild(el('div', { class: 'msp-tools' }, links)); }
        if (g.id === 'rollout') {
          var original = el('details', { class: 'msp-help' }, [el('summary', { text: 'Full guidance for this step' }), el('p', { text: g.steps[index] })]);
          if (index === 8) { original.appendChild(el('p', { text: 'The Change report referenced above is on the Documentation page.' })); }
          body.appendChild(original);
        }
        if (step.readiness) {
          var lookup = el('details', { class: 'msp-help' }, [el('summary', { text: 'A customer is not ready - what to do' })]);
          var problems = ['GDAP sign-in', 'Write app approval', 'Customer sign-in', 'Missing GDAP role', 'Baseline could not be read'];
          step.readiness.forEach(function (i) { lookup.appendChild(el('details', { class: 'msp-problem' }, [el('summary', { text: problems[i] }), el('p', { text: g.readiness[i] })])); });
          body.appendChild(lookup);
        }
        detail.appendChild(body);
        var prev = el('button', { type: 'button', class: 'btn', text: 'Back', disabled: index === 0, onclick: function () { if (index > 0) { index--; saveProgress(); draw(true); } } });
        var next = el('button', { type: 'button', class: 'btn primary', text: index === steps.length - 1 ? 'Finish' : 'Next step', onclick: function () {
          if (reviewed.indexOf(index) < 0) { reviewed.push(index); }
          if (index === steps.length - 1) { if (saveProgress()) { backToLibrary(); } else { draw(true); } } else { index++; saveProgress(); draw(true); }
        } });
        detail.appendChild(el('div', { class: 'msp-wizard-footer' }, [prev, el('span', { class: 'muted', text: 'Next marks your review only; it does not perform or verify an action.' }), next]));
        if (storageError) { detail.appendChild(el('p', { role: 'status', class: 'msp-storage-error', text: storageError })); }
        if (focusStep) { body.querySelector('h3').focus(); }
      }
      draw(true); detail.scrollIntoView({ block: 'start', behavior: 'smooth' });
    }
    search.oninput = function () { st.q = search.value.toLowerCase(); renderLibrary(); };
    filter.onchange = function () { st.category = filter.value; renderLibrary(); };
    renderLibrary();
    briefPanel = mountBrief(root, st);
  }
  var coverageLabels = { available: 'Available', partial: 'Partial coverage', unavailable: 'Unavailable', unknown: 'Unknown', notApplicable: 'Not applicable', notConfigured: 'Not configured' };
  var coverageReasons = { partial: 'Some source data or objects could not be evaluated', unavailable: 'Source unavailable or not collected', unknown: 'Evaluation is uncertain', notConfigured: 'The check needs configuration' };
  function dateLabel(value) {
    var ms = Date.parse(value || '');
    if (!isFinite(ms) || ms > Date.now()) { return 'Not collected / invalid date'; }
    return new Date(ms).toLocaleString() + (Date.now() - ms > 30 * 86400000 ? ' (over 30 days old; review freshness)' : '');
  }
  function checkLine(c) {
    var count = typeof c.count === 'number' ? c.count + ' ' + c.unit + ' flagged' : 'Finding count unknown';
    return c.title + ': ' + count + '; ' + (coverageLabels[c.availability] || 'Unknown') + (coverageReasons[c.availability] ? ' (' + coverageReasons[c.availability] + ')' : '') + '; source observed ' + dateLabel(c.observedUtc) + (c.unknown ? '; ' + c.unknown + ' object' + (c.unknown === 1 ? '' : 's') + ' could not be evaluated' : '') + '.';
  }
  function briefText(data, selected, impact, next) {
    var picked = data.checks.filter(function (c) { return selected.indexOf(c.id) >= 0 && typeof c.count === 'number' && c.count > 0 && (c.availability === 'available' || c.availability === 'partial'); });
    var limited = data.checks.filter(function (c) { return c.availability !== 'available' && c.availability !== 'notApplicable'; });
    var notApplicable = data.checks.filter(function (c) { return c.availability === 'notApplicable'; });
    var lines = ['Customer security brief', 'Customer: ' + data.customer, 'Prepared: ' + new Date().toLocaleDateString(), '', 'Observations'];
    if (!picked.length) { lines.push('No observations selected. This is not an all-clear.'); }
    picked.forEach(function (c) { lines.push('- ' + checkLine(c)); });
    lines.push('', 'Possible impact', impact.trim() || 'To be assessed with the customer.', '', 'Recommended next steps', next.trim() || 'Review the evidence and agree next steps.');
    lines.push('', 'Coverage and limitations', 'This brief is based on locally cached Status checks. Counts may overlap and are not unique totals. It is not a compliance determination.');
    if (data.demo) { lines.push('Synthetic demo customer - not real customer evidence.'); }
    if (data.collectionError || data.state === 'failed' || data.state === 'interrupted' || data.state === 'running') { lines.push('The latest collection is incomplete, failed or still running. Review the source before relying on these observations.'); }
    if (!data.checkedUtc) { lines.push('No completed collection date is available.'); }
    else { lines.push('Last completed collection: ' + dateLabel(data.checkedUtc) + '.'); }
    if (!data.checks.length) { lines.push('No check coverage is available.'); }
    else if (limited.length) { lines.push('Limited or unknown coverage:'); limited.forEach(function (c) { lines.push('- ' + c.title + ': ' + (coverageLabels[c.availability] || 'Unknown') + ' - ' + (coverageReasons[c.availability] || 'Evaluation is uncertain') + (c.unknown ? '; ' + c.unknown + ' object' + (c.unknown === 1 ? '' : 's') + ' could not be evaluated' : '') + '.'); }); }
    else { lines.push('No limited coverage is reported among the included checks; this does not establish complete security coverage.'); }
    if (notApplicable.length) { lines.push('Not applicable: ' + notApplicable.map(function (c) { return c.title; }).join(', ') + '.'); }
    lines.push('Only supported Status checks are included; internal access-continuity and other checks may be excluded. Review other relevant sources separately.');
    return lines.join('\n');
  }
  function escapeHtml(s) { return String(s).replace(/[&<>"']/g, function (x) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[x]; }); }
  function briefHtml(text, brand) {
    var accent = /^[0-9a-f]{6}$/i.test(brand.accent || '') ? brand.accent : '0f6cbd';
    var logo = /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(brand.logo || '') ? '<img alt="" src="' + brand.logo + '" style="max-width:260px;max-height:70px">' : '';
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Customer security brief</title><style>body{font:15px/1.5 Segoe UI,Arial,sans-serif;max-width:860px;margin:32px auto;padding:0 20px;color:#1c2330}header{border-bottom:3px solid #' + accent + ';padding-bottom:12px}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit}footer{border-top:1px solid #ddd;margin-top:24px;padding-top:10px;color:#5b6677}@media print{body{margin:8mm auto}}</style></head><body><header>' + logo + '<div>' + escapeHtml(brand.name || '') + '</div></header><pre>' + escapeHtml(text) + '</pre><footer>' + escapeHtml(brand.footer || '') + '</footer></body></html>';
  }
  function mountBrief(root, st) {
    var el = C.el, data = null, selected = {}, stage = 0, reached = 0, panel = el('section', { class: 'msp-panel', id: 'msp-brief', 'aria-label': 'Customer brief' });
    var customer = el('select', { 'aria-label': 'Customer for brief' }, [el('option', { value: '', text: 'Choose one customer' })].concat(C.customerRows().map(function (c) { return el('option', { value: c.tenantId, text: c.name }); })));
    var status = el('p', { role: 'status', 'aria-live': 'polite', text: 'Choose a customer to load its local cached evidence.' });
    var checks = el('div', { class: 'msp-checks' });
    var impact = el('textarea', { rows: 3, maxlength: 1500, 'aria-label': 'Possible impact', placeholder: 'Describe a cautious, evidence-supported impact.' });
    var next = el('textarea', { rows: 3, maxlength: 1500, 'aria-label': 'Recommended next steps', placeholder: 'Describe practical next steps.' });
    var preview = el('pre', { class: 'msp-preview', 'aria-label': 'Customer brief preview' });
    var review = el('input', { type: 'checkbox', id: 'msp-reviewed' });
    var copy = el('button', { type: 'button', class: 'btn', text: 'Copy text', disabled: true });
    var download = el('button', { type: 'button', class: 'btn', text: 'Download printable HTML', disabled: true });
    var feedback = el('p', { role: 'status', 'aria-live': 'polite' });
    var titles = ['Choose customer', 'Select observations', 'Write next steps', 'Review and export'];
    var progressSummary = el('div', { class: 'msp-progress-summary' }), progressBar = el('div'), progress = el('nav', { class: 'msp-progress', 'aria-label': 'Brief steps' });
    var stages = titles.map(function (title) { return el('section', { class: 'msp-active-step', 'aria-label': title }, [el('h3', { tabindex: '-1', text: title })]); });
    var footer = el('div', { class: 'msp-wizard-footer' });
    panel.appendChild(el('h2', { text: 'Customer brief' }));
    panel.appendChild(el('p', { text: 'Build a brief for one customer using cached evidence. Nothing is refreshed or sent from here.' }));
    panel.appendChild(progressSummary); panel.appendChild(progressBar); panel.appendChild(progress);
    stages[0].appendChild(el('p', { text: 'Choose one customer. The draft stays separate from the global customer selection.' }));
    stages[0].appendChild(el('div', { class: 'msp-tools' }, [customer])); stages[0].appendChild(status);
    stages[1].appendChild(el('p', { text: 'Select confirmed observations. Unknown or missing data is not a gap or an all-clear.' }));
    stages[1].appendChild(el('p', { class: 'muted', text: 'Counts may overlap. Internal access-continuity and other checks may be excluded.' }));
    stages[1].appendChild(el('div', { class: 'msp-tools' }, [el('a', { class: 'btn', href: '#status', target: '_blank', rel: 'noopener noreferrer', text: 'Inspect evidence in Status (new tab)' })]));
    stages[1].appendChild(checks);
    stages[2].appendChild(el('p', { text: 'Describe the possible impact cautiously and suggest practical next steps.' }));
    stages[2].appendChild(el('div', { class: 'msp-editors' }, [el('label', {}, [el('strong', { text: 'Possible impact' }), impact]), el('label', {}, [el('strong', { text: 'Recommended next steps' }), next])]));
    stages[3].appendChild(el('p', { text: 'Review the customer, evidence, limitations and sensitive details before sharing manually.' }));
    stages[3].appendChild(preview);
    stages[3].appendChild(el('label', { class: 'msp-review' }, [review, ' I reviewed the customer, evidence, coverage, wording and sensitive details.']));
    stages[3].appendChild(el('div', { class: 'msp-tools' }, [copy, download])); stages[3].appendChild(feedback);
    stages[3].appendChild(el('p', { class: 'muted', text: 'Open the HTML file and use your browser to print or save as PDF. ALSecuro does not send it.' }));
    stages.forEach(function (section) { panel.appendChild(section); });
    panel.appendChild(footer); root.appendChild(panel);
    function live(seq) { return active === st && !st.disposed && seq === st.sequence; }
    function renderStage(focus) {
      progressSummary.textContent = ''; progressSummary.appendChild(el('span', { text: 'Step ' + (stage + 1) + ' of ' + titles.length }));
      progressBar.className = 'msp-progress-bar'; progressBar.setAttribute('role', 'progressbar'); progressBar.setAttribute('aria-label', 'Current brief step');
      progressBar.setAttribute('aria-valuemin', '1'); progressBar.setAttribute('aria-valuemax', String(titles.length)); progressBar.setAttribute('aria-valuenow', String(stage + 1));
      progressBar.textContent = ''; progressBar.appendChild(el('span', { style: 'width:' + Math.round(100 * (stage + 1) / titles.length) + '%' }));
      progress.textContent = '';
      titles.forEach(function (title, i) {
        progress.appendChild(el('button', { type: 'button', class: 'msp-progress-item' + (i === stage ? ' is-current' : ''), disabled: i > reached,
          'aria-current': i === stage ? 'step' : null, 'aria-label': 'Brief step ' + (i + 1) + ': ' + title,
          onclick: function () { if (i <= reached) { stage = i; renderStage(true); } } }, [el('span', { class: 'msp-step-number', text: String(i + 1) }), el('span', { text: title })]));
      });
      stages.forEach(function (section, i) { section.hidden = i !== stage; });
      footer.textContent = '';
      footer.appendChild(el('button', { type: 'button', class: 'btn', text: 'Back', disabled: stage === 0, onclick: function () { if (stage > 0) { stage--; renderStage(true); } } }));
      footer.appendChild(el('span', { class: 'muted', text: 'The brief stays on this computer until you choose to share it.' }));
      if (stage < titles.length - 1) {
        footer.appendChild(el('button', { type: 'button', class: 'btn primary', text: 'Next step', disabled: stage === 0 && !data, onclick: function () {
          if (stage === 0 && !data) { return; }
          stage++; reached = Math.max(reached, stage); renderStage(true);
        } }));
      }
      if (focus) { stages[stage].querySelector('h3').focus(); }
    }
    function update() {
      if (!data) { return; }
      review.checked = false; copy.disabled = true; download.disabled = true; feedback.textContent = '';
      preview.textContent = briefText(data, Object.keys(selected), impact.value, next.value);
    }
    review.onchange = function () { copy.disabled = !review.checked; download.disabled = !review.checked; };
    impact.oninput = next.oninput = update;
    customer.onchange = function () {
      var seq = ++st.sequence, id = customer.value;
      data = null; selected = {}; impact.value = ''; next.value = ''; review.checked = false;
      copy.disabled = true; download.disabled = true; preview.textContent = ''; checks.textContent = ''; feedback.textContent = ''; stage = 0; reached = 0; renderStage(false);
      if (!id) { status.textContent = 'Choose a customer to load its local cached evidence.'; return; }
      status.textContent = 'Loading cached evidence...';
      C.api('GET', 'msp/brief?tenant=' + encodeURIComponent(id)).then(function (r) {
        if (!live(seq)) { return; }
        if (!r || r.ok === false || !Array.isArray(r.checks)) { throw new Error((r && r.error) || 'The local brief service did not respond.'); }
        data = r;
        status.textContent = 'Cached evidence for ' + r.customer + '. Inspect details in Status; this page does not refresh data.';
        var candidates = r.checks.filter(function (c) { return typeof c.count === 'number' && c.count > 0 && (c.availability === 'available' || c.availability === 'partial'); });
        candidates.forEach(function (c) {
          var box = el('input', { type: 'checkbox' });
          box.onchange = function () { if (box.checked) { selected[c.id] = true; } else { delete selected[c.id]; } update(); };
          checks.appendChild(el('label', { class: 'msp-check' }, [box, el('span', { text: checkLine(c) })]));
        });
        if (!candidates.length) { checks.appendChild(el('p', { text: 'No confirmed observations are available to select. Review coverage and unknowns below; this is not an all-clear.' })); }
        update(); renderStage(false);
      }).catch(function (e) { if (live(seq)) { status.textContent = 'Cached evidence could not be loaded: ' + e.message; } });
    };
    copy.onclick = function () {
      if (!data || !review.checked) { return; }
      if (!navigator.clipboard || !navigator.clipboard.writeText) { feedback.textContent = 'Clipboard is unavailable. Download the HTML instead.'; return; }
      navigator.clipboard.writeText(preview.textContent).then(function () { if (active === st) { feedback.textContent = 'Brief copied. Share it manually after review.'; } }, function () { if (active === st) { feedback.textContent = 'Copy failed. Download the HTML instead.'; } });
    };
    download.onclick = function () {
      if (!data || !review.checked) { return; }
      var blob = new Blob([briefHtml(preview.textContent, data.branding || {})], { type: 'text/html;charset=utf-8' }), url = URL.createObjectURL(blob);
      var link = el('a', { href: url, download: 'customer-security-brief.html' }); document.body.appendChild(link); link.click(); link.remove(); setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
      feedback.textContent = 'HTML downloaded. Open it to print or save as PDF.';
    };
    renderStage(false);
    return panel;
  }
  window.AsoMsp = { init: function (context) { C = context; }, mount: mount, destroy: destroy, guides: guides, briefText: briefText, briefHtml: briefHtml, checkLine: checkLine };
}());

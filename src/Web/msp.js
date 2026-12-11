(function () {
  'use strict';
  var C, active = null;
  var guides = [
    { id: 'start', category: 'Getting started', title: 'Getting started and customer review', effort: 'Short review', description: 'Understand one customer and the evidence available before making decisions.',
      prerequisites: 'Choose a customer and confirm that the appropriate read access is available.',
      steps: ['Open Customers and verify the customer and its access status.', 'Open Customers > Assess customers and review the scores, the last run and any stale or failed data.', 'Use the Activity log (Assessments & history) for score history and generated reports. Confirm evidence is current and relevant before deciding what needs attention.'],
      warning: 'An unavailable check or an old assessment is not an all-clear.', result: 'A customer review with known coverage and next actions.',
      links: [['Customers', '#customers'], ['Activity log', '#activity?cat=history']] },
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
      steps: ['Review the latest assessment results and their coverage under Customers > Assess customers; refresh explicitly when current data is needed.', 'Compare only evidence collected on a comparable basis and check agreed baseline exceptions.', 'Review relevant change and backup history, then agree and document the next steps with the customer.'],
      warning: 'A change in a count can reflect different coverage rather than an improvement or regression.', result: 'A follow-up with supported observations and agreed actions.',
      links: [['Assess customers', '#customers?section=assess'], ['Remediation / Deployment', '#packages'], ['Clone & Backup', '#clone'], ['Documentation', '#docs']] }
  ];
  var walkthroughs = {
    start: [
      { title: 'Choose a customer', action: 'Check the customer and its read access on Customers.', result: 'You know which customer you are reviewing and whether access is available.', link: ['Open Customers', '#customers'] },
      { title: 'Check the evidence', action: 'Review the customer under Assess customers, including the last run and coverage.', result: 'You know what was checked and what remains unknown.', link: ['Open Assess customers', '#customers?section=assess'], warning: true },
      { title: 'Review assessment details', action: 'Use the Activity log (Assessments & history) to inspect relevant, current assessment evidence.', result: 'You have evidence to support the next conversation.', link: ['Open Activity log', '#activity?cat=history'] }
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
      { title: 'Review current evidence', action: 'Check the assessment dates and coverage; refresh explicitly when current data is needed.', result: 'You know how current and complete the evidence is.', link: ['Open Assess customers', '#customers?section=assess'] },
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
      st.guide = g.id; library.hidden = true; detail.hidden = false;
      function backToLibrary() { detail.hidden = true; library.hidden = false; st.guide = ''; search.focus(); }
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
  }
    window.AsoMsp = { init: function (context) { C = context; }, mount: mount, destroy: destroy, guides: guides };
}());

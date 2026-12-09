const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

function node(tag, attrs, children) {
  const e = { tag, attrs: attrs || {}, children: [], value: '', checked: false, disabled: !!(attrs || {}).disabled, hidden: !!(attrs || {}).hidden };
  let text = (attrs || {}).text || '';
  Object.defineProperty(e, 'textContent', {
    get() { return text + e.children.map(c => typeof c === 'string' ? c : c.textContent).join(''); },
    set(v) { text = String(v); e.children = []; }
  });
  e.appendChild = c => { e.children.push(c); return c; };
  e.setAttribute = (key, value) => { e.attrs[key] = value; };
  e.querySelector = s => find(e, x => x.tag === s);
  e.focus = e.scrollIntoView = () => {};
  e.click = () => { if (!e.disabled && e.onclick) e.onclick(); };
  e.remove = () => {};
  if (attrs && attrs.onclick) e.onclick = attrs.onclick;
  (children || []).forEach(c => e.appendChild(c));
  return e;
}
function find(root, pred) {
  if (typeof root === 'string') return null;
  if (pred(root)) return root;
  for (const child of root.children) { const result = find(child, pred); if (result) return result; }
  return null;
}
const store = {};
const localStorage = { getItem: key => store[key] || null, setItem: (key, value) => { store[key] = value; } };
const context = { window: {}, document: { body: node('body') }, localStorage, navigator: { clipboard: { writeText: () => Promise.resolve() } }, Blob, URL, setTimeout, console };
vm.runInNewContext(fs.readFileSync('src\\Web\\msp.js', 'utf8'), context);
const msp = context.window.AsoMsp;
const ago = new Date(Date.now() - 60 * 86400000).toISOString();
const sample = { ok: true, customer: 'Synthetic A', demo: true, state: 'failed', collectionError: true, checkedUtc: ago, branding: { name: '<brand>', accent: '123456', footer: 'Synthetic' }, checks: [
  { id: 'mfa', title: 'MFA not registered', unit: 'users', availability: 'partial', count: 2, unknown: 1, observedUtc: ago },
  { id: 'risk', title: 'Users at risk', unit: 'users', availability: 'unavailable', count: null, unknown: 0, observedUtc: '' },
  { id: 'os', title: 'OS minimum', unit: 'devices', availability: 'notConfigured', count: null, unknown: 0, observedUtc: '' }
] };
const text = msp.briefText(sample, ['mfa', 'risk'], '<impact>', 'Review');
assert(text.includes('2 users flagged') && text.includes('Partial coverage') && text.includes('over 30 days old'));
assert(text.includes('Unavailable') && text.includes('Not configured') && text.includes('1 object could not be evaluated'));
assert(text.includes('latest collection is incomplete') && text.includes('Synthetic demo'));
assert(!text.includes('secret@example.test'));
const html = msp.briefHtml(text, sample.branding);
assert(html.includes('&lt;impact&gt;') && html.includes('&lt;brand&gt;') && !html.includes('<impact>'));
const empty = msp.briefText({ ...sample, checks: [], checkedUtc: '' }, [], '', '');
assert(empty.includes('not an all-clear') && empty.includes('No check coverage is available.'));

const config = JSON.parse(fs.readFileSync('config\\dashboard-cards.json', 'utf8'));
const workspace = config.nav.groups.find(g => g.id === 'workspace').items;
assert.deepStrictEqual(workspace.slice(-2).map(i => i.id), ['docs', 'msp']);
const app = fs.readFileSync('src\\Web\\app.js', 'utf8');
const dashboard = fs.readFileSync('src\\Web\\dashboard.js', 'utf8');
assert(app.includes("['home', 'status', 'customers', 'assessment', 'docs', 'msp']"));
assert(dashboard.includes("{ id: 'msp', label: 'MSP playbooks'"));
const docs = app.slice(app.indexOf('  docs: function (m)'), app.indexOf('  vulns: function (m)'));
assert(docs.includes('evidenceCard()') && docs.includes('Change report') && docs.includes('Customer configuration'));
assert(!docs.includes('A customer is not ready - what to do'));
assert.equal(msp.guides.find(g => g.id === 'rollout').steps.length, 9);
assert.equal(msp.guides.find(g => g.id === 'rollout').readiness.length, 5);

let requests = [];
msp.init({ el: node, customerRows: () => [{ tenantId: 'A', name: 'Synthetic A' }, { tenantId: 'B', name: 'Synthetic B' }], api: (method, path) => new Promise(resolve => requests.push({ method, path, resolve })) });
const root = node('main');
msp.mount(root);
const search = find(root, n => n.attrs['aria-label'] === 'Search playbooks');
search.value = 'unmatched synthetic phrase'; search.oninput();
assert(root.textContent.includes('No playbooks match.'));
search.value = ''; search.oninput();
const category = find(root, n => n.attrs['aria-label'] === 'Playbook category');
category.value = 'Deployment'; category.onchange();
assert(root.textContent.includes('Playbook: roll out the baseline') && !root.textContent.includes('Getting started and customer review'));
find(root, n => n.tag === 'button' && n.textContent.includes('Open guide')).click();
const detail = find(root, n => n.attrs['aria-label'] === 'Playbook detail');
assert(detail.textContent.includes('Step 1 of 9') && detail.textContent.includes('Check customers and groups'));
assert(!find(detail, n => n.attrs['aria-label'] === 'Current guide step').textContent.includes('Review customer readiness'), 'Only the current step is displayed outside navigation.');
find(detail, n => n.tag === 'button' && n.textContent === 'Next step').click();
assert(detail.textContent.includes('1 reviewed by you') && detail.textContent.includes('Back up first'));
find(detail, n => n.attrs['aria-label'] === 'Go to step 5: Review customer readiness').click();
assert(detail.textContent.includes('A customer is not ready - what to do') && detail.textContent.includes('Missing GDAP role'));
find(detail, n => n.tag === 'button' && n.textContent === 'Back to library').click();
find(root, n => n.tag === 'button' && n.textContent.includes('Open guide')).click();
assert(detail.textContent.includes('Step 5 of 9') && detail.textContent.includes('1 reviewed by you'), 'Guide progress must persist.');
find(detail, n => n.tag === 'button' && n.textContent === 'Reset guide').click();
assert(detail.textContent.includes('Step 1 of 9') && detail.textContent.includes('0 reviewed by you'));
find(detail, n => n.tag === 'button' && n.textContent === 'Back to library').click();
const selector = find(root, n => n.attrs['aria-label'] === 'Customer for brief');
selector.value = 'A'; selector.onchange();
selector.value = 'B'; selector.onchange();
assert(requests.every(r => r.method === 'GET' && r.path.startsWith('msp/brief?tenant=')));
requests[1].resolve({ ...sample, customer: 'Synthetic B' });
requests[0].resolve(sample);
Promise.resolve().then(() => Promise.resolve()).then(() => {
  const brief = find(root, n => n.attrs['aria-label'] === 'Customer brief');
  const preview = find(root, n => n.attrs['aria-label'] === 'Customer brief preview');
  assert(preview.textContent.includes('Synthetic B') && !preview.textContent.includes('Synthetic A'), 'Late customer response leaked into draft.');
  assert(brief.textContent.includes('Step 1 of 4'));
  find(brief, n => n.tag === 'button' && n.textContent === 'Next step').click();
  assert(!find(brief, n => n.attrs['aria-label'] === 'Select observations').hidden);
  const observation = find(root, n => n.attrs.class === 'msp-check');
  observation.children[0].checked = true; observation.children[0].onchange();
  assert(preview.textContent.includes('2 users flagged'));
  find(brief, n => n.tag === 'button' && n.textContent === 'Next step').click();
  assert(!find(brief, n => n.attrs['aria-label'] === 'Write next steps').hidden);
  find(brief, n => n.tag === 'button' && n.textContent === 'Next step').click();
  assert(!find(brief, n => n.attrs['aria-label'] === 'Review and export').hidden);
  const review = find(root, n => n.attrs.id === 'msp-reviewed');
  const copy = find(root, n => n.tag === 'button' && n.textContent === 'Copy text');
  assert(copy.disabled);
  review.checked = true; review.onchange(); assert(!copy.disabled);
  const impact = find(root, n => n.attrs['aria-label'] === 'Possible impact');
  impact.value = 'Revised'; impact.oninput(); assert(copy.disabled && !review.checked, 'Edits must require renewed review.');
  find(brief, n => n.attrs['aria-label'] === 'Brief step 1: Choose customer').click();
  selector.value = 'A'; selector.onchange();
  assert(!preview.textContent && copy.disabled, 'Changing customers must clear the draft.');
  assert(find(brief, n => n.attrs['aria-label'] === 'Brief step 2: Select observations').disabled, 'Customer change must reset the flow.');
  console.log('MSP guide and brief tests passed.');
}).catch(e => { console.error(e); process.exitCode = 1; });

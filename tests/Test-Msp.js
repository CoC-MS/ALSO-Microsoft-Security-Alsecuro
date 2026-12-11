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
const config = JSON.parse(fs.readFileSync('config\\dashboard-cards.json', 'utf8'));
const workspace = config.nav.groups.find(g => g.id === 'workspace').items;
assert.deepStrictEqual(workspace.slice(-2).map(i => i.id), ['docs', 'msp']);
const app = fs.readFileSync('src\\Web\\app.js', 'utf8');
const dashboard = fs.readFileSync('src\\Web\\dashboard.js', 'utf8');
assert(dashboard.includes("{ id: 'msp', label: 'MSP playbooks'"));
const docs = app.slice(app.indexOf('  docs: function (m)'), app.indexOf('  vulns: function (m)'));
assert(docs.includes('evidenceCard()') && docs.includes('Change report') && docs.includes('Customer configuration'));
assert(!docs.includes('A customer is not ready - what to do'));
assert.equal(msp.guides.find(g => g.id === 'rollout').steps.length, 9);
assert.equal(msp.guides.find(g => g.id === 'rollout').readiness.length, 5);

msp.init({ el: node, customerRows: () => [], api: () => Promise.resolve({}) });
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
assert(!root.textContent.includes('Customer brief'), 'The Status-backed customer brief was removed.');
console.log('MSP guide tests passed.');

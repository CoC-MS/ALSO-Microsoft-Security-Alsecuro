const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const app = fs.readFileSync('src\\Web\\app.js', 'utf8');
const code = app.slice(app.indexOf('function workspaceSections('), app.indexOf('function saveUi('));
function element(tag, attrs, children) {
  const e = { tagName: tag.toUpperCase(), attrs: attrs || {}, childNodes: [], parentNode: null };
  Object.defineProperties(e, {
    children: { get() { return this.childNodes; } },
    textContent: { set() { this.childNodes.forEach(c => { c.parentNode = null; }); this.childNodes = []; } }
  });
  e.classList = {
    add(name) { e.attrs.class = ((e.attrs.class || '') + ' ' + name).trim(); },
    contains(name) { return (e.attrs.class || '').split(' ').includes(name); }
  };
  e.appendChild = function (child) {
    if (child.parentNode) child.parentNode.childNodes.splice(child.parentNode.childNodes.indexOf(child), 1);
    this.childNodes.push(child); child.parentNode = this; return child;
  };
  e.querySelector = function () {
    return this.childNodes.find(c => c.classList.contains('tw') || c.querySelector('.tw')) || null;
  };
  (children || []).forEach(c => e.appendChild(c));
  return e;
}
const context = { el: element, card: (kids, cls) => element('div', { class: 'card ' + cls }, kids) };
vm.runInNewContext(code, context);

const input = element('input');
input.value = 'Unsaved name';
let clicks = 0;
const button = element('button');
button.onclick = () => clicks++;
const heading = element('h3', { text: 'Branding' });
const rows = element('div', { class: 'tw' });
const parent = element('div', {}, [input, button, heading, rows]);
context.workspaceSections(parent, 'General & preferences');
assert.strictEqual(parent.children.length, 2);
assert.strictEqual(parent.children[0].children[1], input);
assert.strictEqual(input.value, 'Unsaved name');
assert.strictEqual(parent.children[0].children[2], button);
button.onclick();
assert.strictEqual(clicks, 1, 'Moving a control must preserve its handler.');
assert.strictEqual(parent.children[1].children[0], heading);
assert(parent.children[1].classList.contains('workspace-wide'), 'Tables need the full grid width.');
rows.appendChild(element('table'));
assert.strictEqual(parent.children[1].children[1], rows, 'Async table references must remain attached.');

parent.textContent = '';
const nextHeading = element('h2', { text: 'Where data lives' });
const nextInput = element('input');
parent.appendChild(nextHeading); parent.appendChild(nextInput);
context.workspaceSections(parent);
assert.strictEqual(parent.children.length, 1, 'Refreshing must replace, not duplicate, section cards.');
assert.deepStrictEqual(parent.children[0].children, [nextHeading, nextInput]);
assert.strictEqual(input.parentNode.parentNode, null, 'Old controls must not remain in the active page.');
console.log('Workspace section UI tests passed.');

const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');
const script = fs.readFileSync(__dirname + '/app.js', 'utf8');

function loadApp() {
  const nodes = new Map();
  const label = { dataset: {}, classList: { toggle() {} } };
  const clock = { now: Date.parse('2027-01-01T00:00:00Z'), timer: null };
  const document = {
    hidden: true,
    addEventListener() {},
    querySelectorAll(selector) {
      return selector === '[data-expiration]' ? [label] : [];
    },
    getElementById(id) {
      if (!nodes.has(id)) {
        nodes.set(id, { value: '' });
      }
      return nodes.get(id);
    },
  };
  const context = vm.createContext({
    assert,
    document,
    location: { hash: '' },
    window: { addEventListener() {} },
    Date: class extends Date { static now() { return clock.now; } },
    setTimeout(callback, delay) { clock.timer = { callback, delay }; return 1; },
    clearTimeout(id) { if (id) clock.timer = null; },
  });
  vm.runInContext(script, context, { filename: 'app.js' });
  return { context, label, clock, document };
}

test('a lost receipt cannot turn another tab’s IPA upload into success', () => {
  const { context } = loadApp();
  vm.runInContext(`
    el('ipa-file').value = 'original.ipa';
    const original = {id: 12, kind: 'ipa', instance: 'current-process', requestId: 'first', uncertain: true};
    const completed = {task_id: 12, task_kind: 'ipa', instance_id: 'current-process', busy: false, error: false, message: '导入成功'};
    operation = original;
    observeOperation({...completed, task_request_id: 'second'});
    assert.equal(fileFeedback.ipa.tone, 'warn');
    assert.equal(el('ipa-file').value, 'original.ipa');

    operation = original;
    observeOperation({...completed, task_request_id: 'first'});
    assert.equal(fileFeedback.ipa.tone, 'good');
    assert.equal(el('ipa-file').value, '');
  `, context);
});

test('the countdown expires locally while the inventory stays the same', () => {
  const { context, label, clock, document } = loadApp();
  label.dataset.expiration = '2027-01-01T01:00:00Z';
  document.hidden = false;
  vm.runInContext('state = {}; updateAppCountdowns();', context);
  assert.equal(label.textContent, '1 天');
  assert.equal(clock.timer.delay, 3600000);
  clock.now += 3600000;
  clock.timer.callback();
  assert.equal(label.textContent, '已过期');
  assert.equal(clock.timer, null);
});

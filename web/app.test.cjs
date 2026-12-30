const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');
const script = fs.readFileSync(__dirname + '/app.js', 'utf8');

function loadApp() {
  const nodes = new Map();
  const createNode = () => ({
    value: '',
    children: [],
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
  });
  const label = { dataset: {}, classList: { toggle() {} } };
  const clock = { now: Date.parse('2027-01-01T00:00:00Z'), timer: null };
  const document = {
    hidden: true,
    addEventListener() {},
    querySelectorAll(selector) {
      return selector === '[data-expiration]' ? [label] : [];
    },
    createElement: createNode,
    getElementById(id) {
      if (!nodes.has(id)) {
        nodes.set(id, createNode());
      }
      return nodes.get(id);
    },
  };
  const context = vm.createContext({
    assert,
    document,
    URL,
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

test('IPA upload checks and deadline follow the server limits', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    const maxIpa = 512 * 1024 * 1024;
    updateIpaLimits({ upload_bytes: maxIpa, unpacked_bytes: 2 * 1024 ** 3, upload_timeout_ms: 440000 });
    assert.equal(fileProblem({ size: maxIpa }, uploads.ipa), '');
    assert.match(fileProblem({ size: maxIpa + 1 }, uploads.ipa), /512\\.00 MiB/);
    assert.match(uploads.ipa.hint, /2\\.00 GiB/);

    let timeout;
    fetchJson = async (_path, _options, value) => { timeout = value; };
    await api('/api/upload/ipa', {}, true);
    assert.equal(timeout, 450000);
    await api('/api/upload/certificate', {}, true);
    assert.equal(timeout, 120000);
  })()`, context);
});

test('signing shares an App ID only after eligibility and confirms extension removal', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    state = {ipa: {extensions: 2}, shared_profile: {available: false}};
    el('expected-id').value = 'com.example.app.TEAM';
    const requests = [];
    let confirmation;
    act = async payload => { requests.push(payload); };
    confirmAction = async (_title, text) => { confirmation = text; return true; };
    renderFeedback = () => {};
    el('extension-mode').value = 'shared';
    await el('sign').onclick();
    assert.equal(requests.length, 0);

    state.shared_profile.available = true;
    el('embed-private-key').checked = true;
    await el('sign').onclick();
    assert.equal(requests[0].extension_mode, 'shared');
    assert.equal(requests[0].embed_private_key, false);
    assert.match(confirmation, /保留扩展/);

    el('extension-mode').value = 'remove';
    await el('sign').onclick();
    assert.equal(requests[1].extension_mode, 'remove');
    assert.match(confirmation, /移除扩展/);
  })()`, context);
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

test('a partial readback keeps refresh paused until the user confirms', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    const app = { team: 'TEAM' };
    state = { paired: true, logged_in: true, inventory_complete: true, selected_team: 'TEAM',
      pending_refresh: { status: 'waiting' } };
    let request;
    let accepted = false;
    confirmAction = async () => accepted;
    act = async action => { request = action; };
    const acknowledge = el('acknowledge-refresh').onclick;

    assert.equal(refreshable(app), false);
    await acknowledge();
    assert.equal(request, undefined);
    state.pending_refresh.status = 'partial';
    await acknowledge();
    assert.equal(request, undefined);
    accepted = true;
    await acknowledge();
    assert.equal(request.action, 'inventory');
    assert.equal(request.acknowledge_partial, true);
    assert.equal(refreshable(app), false);
    state.pending_refresh = null;
    assert.equal(refreshable(app), true);
  })()`, context);
});

test('installation retry requires readback, a matching signed package, and confirmation', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    state = {
      inventory_complete: false,
      selected_team: 'TEAM',
      signed: { id: 'signed-package', bundle_id: 'example.app.TEAM', archive_size: 3 * 1024 * 1024 },
      pending_installs: [{ bundle_id: 'example.app.TEAM', version: null }, { bundle_id: 'other.app.TEAM', version: '1.0' }],
    };
    const list = el('pending-install-list');
    renderPendingInstalls(state);
    assert.equal(el('read-install').hidden, false);
    assert.equal(list.children[0].children.length, 1);

    state.inventory_complete = true;
    renderPendingInstalls(state);
    assert.equal(el('read-install').hidden, true);
    const [retry, cleanup] = list.children[0].children[1].children;
    assert.equal(retry.textContent, '清理并重试安装');
    assert.equal(cleanup.textContent, '仅清理暂存');
    assert.equal(list.children[1].children[1].children[0].textContent, '重新选择 IPA');

    let accepted = false;
    const requests = [];
    const confirmations = [];
    confirmAction = async (_title, message) => {
      confirmations.push(message);
      return accepted;
    };
    act = async payload => requests.push(payload);
    await retry.onclick();
    assert.equal(requests.length, 0);
    accepted = true;
    await retry.onclick();
    assert.ok(confirmations[1].includes('上传签好的 IPA（3.00 MiB）'));
    assert.deepEqual(requests, [{ action: 'install', id: 'signed-package', confirm: true, retry: true }]);

    state.signed = null;
    renderPendingInstalls(state);
    const [chooseIpa, cleanupOnly] = list.children[0].children[1].children;
    const navigation = [];
    goTo = (tab, target) => navigation.push([tab, target]);
    el('ipa-file').click = () => navigation.push('picker');
    assert.equal(chooseIpa.textContent, '重新选择 IPA');
    assert.match(list.children[0].children[0].children[1].textContent, /当前没有可用的签名包/);
    chooseIpa.onclick();
    assert.deepEqual(navigation, [['apps', 'ipa-install'], 'picker']);
    assert.equal(requests.length, 1);

    state.ipa = { bundle_id: 'example.app' };
    renderPendingInstalls(state);
    const [continueSigning] = list.children[0].children[1].children;
    el('sign').focus = () => navigation.push('sign');
    assert.equal(continueSigning.textContent, '继续签名');
    continueSigning.onclick();
    assert.deepEqual(navigation.slice(-2), [['apps', 'ipa-install'], 'sign']);
    await cleanupOnly.onclick();
    assert.deepEqual(requests[1], { action: 'acknowledge_install', bundle_id: 'example.app.TEAM', confirm: true });
  })()`, context);
});

test('the skip control targets automatic login and preserves the task identifier', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    online = true;
    state = { task_id: 1, task_kind: 'restore_session', task_request_id: 'manual', busy: true };
    renderFeedback = () => {};
    tick = async () => {};
    let skipped;
    api = async (path, body, upload, base) => { skipped = {path, base}; };
    await el('skip-restore').onclick();
    assert.equal(skipped, undefined);

    state.task_request_id = null;
    await el('skip-restore').onclick();
    assert.equal(skipped.path, '/api/restore/skip');
    assert.equal(skipped.base, 1);
  })()`, context);
});

test('the login form submits and remembers its custom Anisette URL', () => {
  const { context } = loadApp();
  vm.runInContext(`
    const stored = new Map();
    window.localStorage = {getItem: key => stored.get(key), setItem: (key, value) => stored.set(key, value)};
    const selection = el('anisette'), field = el('anisette-url');
    const submitLogin = () => el('login-form').onsubmit({preventDefault() {}});
    let request;
    act = payload => { request = payload; };
    renderFeedback = () => {};
    field.focus = () => {};

    selection.value = 'custom';
    selection.onchange();
    assert.equal(el('anisette-custom').hidden, false);
    assert.equal(field.disabled, false);
    el('password').value = 'synthetic';
    field.value = 'http://anisette.example.invalid';
    submitLogin();
    assert.equal(request, undefined);
    assert.equal(el('password').value, 'synthetic');

    field.value = 'https://anisette.example.invalid:8443/v3-proxy/';
    submitLogin();
    assert.equal(request.server, 'https://anisette.example.invalid:8443/v3-proxy');
    assert.equal(stored.get(ANISETTE_URL_KEY), request.server);

    selection.value = 'https://ani.iloader.app';
    selection.onchange();
    assert.equal(el('anisette-custom').hidden, true);
    assert.equal(field.disabled, true);
    submitLogin();
    assert.equal(request.server, selection.value);
  `, context);
});

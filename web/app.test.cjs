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
      if (selector === '#extension-list input') return (nodes.get('extension-list')?.children || []).map(row => row.children[0]);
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

test('P12 import warns about plain keys and never sends a stale password', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    const requests = [];
    let message;
    confirmAction = async (_title, text) => { message = text; return true; };
    act = async payload => requests.push(payload);
    state = { p12_import_ready:true, p12_unprotected:true };
    el('p12-password').value = 'stale';
    renderP12(state);
    assert.equal(el('p12-password-label').hidden, true);
    assert.equal(el('p12-password').value, '');
    assert.match(el('p12-status').textContent, /未加密/);
    await el('import-p12').onclick();
    assert.match(message, /未加密/);
    assert.equal(requests[0].password, '');

    state.p12_unprotected = false;
    renderP12(state);
    assert.equal(el('p12-password-label').hidden, false);
    el('p12-password').value = 'fixture';
    await el('import-p12').onclick();
    assert.doesNotMatch(message, /未加密/);
    assert.equal(requests[1].password, 'fixture');
    assert.equal(el('p12-password').value, '');
  })()`, context);
});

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

test('selective removal sends only checked bundle IDs after confirmation and resets on import', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    state = {ipa:{extensions:[
      {bundle_id:'com.app.widget',name:'<Widget>'},
      {bundle_id:'com.app.share',name:'Share'}
    ]}, paired:true, selected_team:'TEAM'};
    online = true;
    for (const {input} of Object.values(uploads)) el(input).files = [];
    el('expected-id').value = 'com.app.TEAM';
    const requests = [];
    let confirmation, accept=false;
    act = async payload => { requests.push(payload); };
    confirmAction = async (_title, text) => { confirmation = text; return accept; };
    renderFeedback = () => {};
    resetExtensionChoices(state.ipa);
    assert.equal(el('extension-mode').value,'main_profile');
    assert.equal(el('extension-list').children[0].children[1].textContent,'<Widget>');
    el('extension-mode').value = 'custom';
    el('extension-mode').onchange();
    assert.equal(el('extension-choices').hidden,false);
    assert.match(el('extension-summary').textContent,/3 个 App ID/);
    const [widget, share] = extensionInputs();
    widget.checked=false; share.checked=false; share.onchange();
    assert.equal(el('sign').disabled,true);
    assert.equal(el('extension-mode').disabled,false);
    await el('sign').onclick();
    assert.equal(confirmation,undefined);
    share.checked=true; share.onchange();
    assert.equal(el('sign').disabled,false);
    assert.match(el('extension-summary').textContent,/2 个 App ID/);
    await el('sign').onclick();
    assert.equal(requests.length,0);
    assert.match(confirmation,/com.app.share/);
    assert.doesNotMatch(confirmation,/com.app.widget/);
    accept=true;
    await el('sign').onclick();
    assert.equal(requests[0].extension_mode, 'custom');
    assert.deepEqual(requests[0].keep_extensions, ['com.app.share']);
    el('extension-mode').value = 'remove';
    el('extension-mode').onchange();
    assert.equal(el('extension-choices').hidden,true);
    await el('sign').onclick();
    assert.equal(requests[1].extension_mode, 'remove');
    assert.equal(requests[1].keep_extensions, undefined);
    assert.match(confirmation, /移除全部扩展/);
    resetExtensionChoices(state.ipa);
    assert.equal(el('extension-mode').value,'main_profile');
    assert.equal(selectedExtensions().length,2);
  })()`, context);
});

test('device identity, saved mode and inferred extensions are distinguished before refresh', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    const app={id:'app',name:'App',team:'T',components:[{bundle_id:'app'},{bundle_id:'app.share'}]};
    assert.match(extensionSource({...app,shared_extensions:1}),/设备签名.*1 个共用、1 个独立/);
    assert.match(extensionSource({...app,shared_extensions:0}),/设备签名.*1 个独立/);
    assert.match(extensionSource({components:[{bundle_id:'app'}],shared_extensions:0,missing_extensions:['app.share']}),/设备签名.*1 个独立/);
    assert.match(extensionSource({...app,extension_mode:'custom'}),/安装记录.*按需保留/);
    assert.match(extensionSource(app),/按前缀推断/);
    state = {paired:true, logged_in:true, inventory_complete:true, selected_team:'T', managed_apps:[app]};
    let message;
    confirmAction=async (_title,text)=>{message=text;return false;};
    await refreshApps(['app']);
    assert.match(message,/前缀推断/);
    app.shared_extensions=1;
    await refreshApps(['app']);
    assert.doesNotMatch(message,/前缀推断/);
  })()`, context);
});

test('Web refresh sends the projected components and excludes incomplete installs', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    state = {paired:true, logged_in:true, inventory_complete:true, selected_team:'T', managed_apps:[
      {id:'app',name:'App',team:'T',extension_mode:'main_profile',components:[{bundle_id:'app'}]},
      {id:'other',name:'Other',team:'T',extension_mode:'custom',components:[{bundle_id:'other'},{bundle_id:'other.widget'}]},
      {id:'partial',team:'T',missing_extensions:['partial.share']}
    ]};
    assert.deepEqual(refreshIds(),['app','other']);
    let request;
    act=async payload=>{request=payload;};
    confirmAction=async()=>true;
    await refreshApps(['partial']);
    assert.equal(request,undefined);
    await refreshApps(refreshIds());
    assert.deepEqual(request.component_ids,['app','other','other.widget']);
  })()`, context);
});

test('install options are populated and key sharing starts hidden and disabled', () => {
  const html = fs.readFileSync(__dirname + '/index.html', 'utf8');
  assert.doesNotMatch(html, /<details\b[^>]*>\s*<summary>[^<]*<\/summary>\s*<\/details>/i);
  assert.match(html, /<label[^>]*id="key-embedding-option"[^>]* hidden>/);
  assert.match(html, /<input id="embed-private-key" type="checkbox" disabled>/);
});

test('only a supported IPA can request key sharing and each import needs consent', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    state = {paired:true, selected_team:'TEAM'};
    online = true;
    for (const {input} of Object.values(uploads)) el(input).files = [];
    const option = el('key-embedding-option'), key = el('embed-private-key');
    const requests = [];
    let message, accepted = true;
    confirmAction = async (_title, text) => { message = text; return accepted; };
    act = async payload => requests.push(payload);
    updateButtons();
    assert.equal(option.hidden, true);
    state.ipa = {extensions:[], supports_key_embedding:false};
    el('expected-id').value = 'com.example.app.TEAM';
    updateButtons();
    assert.equal(option.hidden, true);
    assert.equal(key.disabled, true);
    key.checked = true;
    await el('sign').onclick();
    assert.equal(requests[0].embed_private_key, false);
    assert.doesNotMatch(message, /P12/);

    state.ipa = {extensions:[], supports_key_embedding:true, main_profile_blocker:'此工具依赖专用签名配置'};
    el('expected-id').value = 'com.SideStore.SideStore.TEAM';
    resetExtensionChoices(state.ipa);
    updateButtons();
    assert.equal(el('main-profile-option').disabled, true);
    assert.equal(el('main-profile-blocker').textContent, state.ipa.main_profile_blocker);
    assert.equal(option.hidden, false);
    assert.equal(key.disabled, false);
    assert.equal(key.checked, false);
    key.checked = true;
    resetExtensionChoices(state.ipa);
    assert.equal(key.checked, false);
    key.checked = true;
    accepted = false;
    await el('sign').onclick();
    assert.match(message, /含私钥的加密 P12/);
    assert.equal(requests.length, 1);
    accepted = true;
    await el('sign').onclick();
    assert.equal(requests[1].embed_private_key, true);
    assert.equal(key.checked, false);
    resetExtensionChoices({extensions:[]});
    assert.equal(el('main-profile-option').disabled, false);
    assert.equal(el('main-profile-blocker').hidden, true);
  })()`, context);
});

test('new installs default to the main profile and updates respect the installed signing mode', () => {
  const { context } = loadApp();
  vm.runInContext(`
    const ipa = {bundle_id:'com.example.app', extensions:[{bundle_id:'com.example.app.widget', name:'Widget'}]};
    state = {ipa, selected_team:'TEAM', managed_apps:[{id:'com.example.app.TEAM'}]};
    resetExtensionChoices(ipa);
    assert.equal(el('extension-mode').value, 'separate');
    state.managed_apps[0].extension_mode = 'main_profile';
    resetExtensionChoices(ipa);
    assert.equal(el('extension-mode').value, 'main_profile');
    state.managed_apps[0].extension_mode = 'separate';
    resetExtensionChoices(ipa);
    assert.equal(el('extension-mode').value, 'separate');
    state.managed_apps = [];
    state.pending_installs = [{bundle_id:'com.example.app.TEAM',version:'1'}];
    resetExtensionChoices(ipa);
    assert.equal(el('extension-mode').value, 'separate');
    state.selected_team = 'OTHER';
    resetExtensionChoices(ipa);
    assert.equal(el('extension-mode').value, 'main_profile');
    resetExtensionChoices({...ipa,main_profile_blocker:'此工具依赖专用签名配置'});
    assert.equal(el('extension-mode').value, 'separate');
    assert.equal(el('main-profile-option').disabled, true);
    resetExtensionChoices({...ipa,extensions:[]});
    assert.equal(el('extension-mode').value, 'separate');
  `, context);
});

test('main profile signing needs confirmation and describes conditional overwrites', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    const bundle_id = 'com.example.app.TEAM';
    state = {ipa: {supports_key_embedding:true, extensions: [{bundle_id:'com.example.app.ext',name:'Ext'}]}, paired: true, selected_team: 'TEAM'};
    for (const {input} of Object.values(uploads)) el(input).files = [];
    el('expected-id').value = bundle_id;
    el('embed-private-key').checked = true;
    resetExtensionChoices(state.ipa);
    updateButtons();
    assert.equal(el('extension-mode').value, 'main_profile');
    assert.match(el('extension-summary').textContent,/使用 1 个 App ID/);
    assert.equal(el('embed-private-key').checked, false);
    assert.equal(el('key-embedding-option').hidden, true);
    assert.equal(el('main-profile-hint').hidden, false);
    assert.equal(el('extension-choices').hidden, true);
    const requests = [];
    let message;
    let accepted = false;
    confirmAction = async (_title, text) => { message = text; return accepted; };
    act = async payload => requests.push(payload);
    await el('sign').onclick();
    assert.equal(requests.length, 0);
    for (const text of ['覆盖安装', '使用主描述文件', '钥匙串', '拒装']) assert.ok(message.includes(text));
    accepted = true;
    await el('sign').onclick();
    assert.equal(requests[0].extension_mode, 'main_profile');
    assert.equal(requests[0].embed_private_key, false);
    await confirmInstall({bundle_id, extension_mode: 'main_profile', archive_size: 128});
    assert.match(message, /覆盖安装.*扩展清单.*钥匙串.*App Group/);
    assert.doesNotMatch(message, /仅限新装/);
    state.ipa.extensions = [];
    updateButtons();
    assert.equal(el('key-embedding-option').hidden, false);
    await el('sign').onclick();
    assert.equal(requests[2].extension_mode, 'separate');
    assert.equal(requests[2].embed_private_key, false);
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

test('installation and retries warn only about extensions that arrived unsigned', async () => {
  const { context } = loadApp();
  await vm.runInContext(`(async () => {
    const signed = {bundle_id:'example.app.TEAM',archive_size:1024};
    let note;
    confirmAction = async (_title, message) => { note = message; return false; };
    await confirmInstall(signed);
    assert.doesNotMatch(note, /补签/);
    signed.unsigned_extensions = ['example.app.widget'];
    for (const retry of [false, true]) {
      await confirmInstall(signed, retry);
      assert.match(note, /example\.app\.widget.*基础权限补签/);
      assert.match(note, /共享数据/);
    }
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

    state.signed.extension_mode = 'main_profile';
    renderPendingInstalls(state);
    assert.equal(list.children[0].children[1].children[0].textContent, '清理并重试安装');
    state.pending_installs[0].version = '1.0';
    renderPendingInstalls(state);
    const [retryUpdate, clearUpdate] = list.children[0].children[1].children;
    assert.equal(retryUpdate.textContent, '清理并重试安装');
    assert.equal(clearUpdate.textContent, '仅清理暂存');
    assert.match(list.children[0].children[0].children[1].textContent, /确认版本/);
    accepted = false;
    await retryUpdate.onclick();
    assert.match(confirmations.at(-1), /覆盖安装.*原签名模式/);
    assert.equal(requests.length, 1);
    state.pending_installs[0].version = null;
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
    accepted = true;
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

test('certificate list separates the active identity, P12 history and local key state', () => {
  const { context } = loadApp();
  vm.runInContext(`
    const local = {serial:'01',name:'same',active:true,local_key:'available',current:false};
    const p12 = {...local,serial:'02',current:true,p12_imported:true};
    const unavailable = {...local,serial:'03',local_key:'missing'};
    const invalid = {...p12,serial:'04',active:false,local_key:'invalid'};
    const unknown = {active:false};
    const portal = {team:{id:'TEAM',name:'Example'},certs:[local,p12,unavailable,invalid,unknown],ids:null};
    const view = {selected_team:'TEAM',portal,p12_selected:true};
    const list=el('cert-list'),history=el('cert-history');
    const flags=item=>item.children[0].children.at(-1).children.map(v=>v.textContent).join('|');
    renderCertificates(view);
    assert.equal(list.children.length,3);
    assert.equal(history.children.length,2);
    assert.equal(flags(list.children[0]),'当前使用|P12 导入|本地私钥可用');
    assert.equal(flags(list.children[1]),'本地私钥可用');
    assert.equal(flags(list.children[2]),'本地无私钥');
    assert.equal(flags(history.children[0]),'无效或未知|P12 导入|本地私钥异常');
    assert.match(flags(history.children[1]),/私钥状态未知/);
    assert.equal(el('restore-signing-identity').hidden,false);
    assert.match(el('id-list').children[0].textContent,/刷新/);
    p12.current=false;
    local.current=true;
    view.p12_selected=false;
    renderCertificates(view);
    assert.equal(flags(list.children[0]),'当前使用|本地私钥可用');
    assert.equal(flags(list.children[1]),'P12 导入|本地私钥可用');
    assert.equal(el('restore-signing-identity').hidden,true);
    portal.signing_issue='多张证书';
    local.current=false;
    renderCertificates(view);
    assert.equal(el('cert-issue').textContent,'多张证书');
    assert.equal(el('cert-issue').hidden,false);
    renderCertificates({...view,selected_team:'OTHER'});
    assert.equal(el('cert-issue').hidden,true);
    assert.equal(list.children.length,1);
    assert.match(list.children[0].textContent,/刷新/);
    assert.equal(history.children.length,1);
  `, context);
});

test('opening certificates only loads missing team data while idle', () => {
  const { context } = loadApp();
  vm.runInContext(`
    window.scrollTo=()=>{};
    let calls=0;
    act=body=>{assert.equal(body.action,'portal');calls++;};
    state={selected_team:'TEAM',busy:false};
    goTo('certs');
    online=true;
    goTo('certs');
    state.portal={};
    goTo('certs');
    state.portal=null; state.busy=true;
    goTo('certs');
    state.busy=false; state.selected_team=null;
    goTo('certs');
    assert.equal(calls,1);
  `, context);
});

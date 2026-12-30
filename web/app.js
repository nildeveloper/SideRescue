'use strict';
const el=id=>document.getElementById(id);
const SESSION_KEY='siderescue-token',BROWSER_KEY='siderescue-browser-v1';
const ANISETTE_KEY='siderescue-anisette',ANISETTE_URL_KEY='siderescue-anisette-url';
function readStore(area,key){try{return window[area].getItem(key)||'';}catch{return '';}}
function writeStore(area,key,value){try{window[area].setItem(key,value);return window[area].getItem(key)===value;}catch{return false;}}
function removeStore(area,key){try{window[area].removeItem(key);}catch{}}
let token=location.hash.slice(1)||readStore('localStorage',BROWSER_KEY)||readStore('sessionStorage',SESSION_KEY);
if(location.hash)history.replaceState(null,'',location.pathname);
let state=null, rendered={}, pending=false, online=false, pollPromise=null, pollTimer=null;
let countdownTimer=null;
let unchangedPolls=0,lastProgress='',rememberRequested=false;
let operation=null, clientFeedback=null, otpPending=false;
const labels={pairing:'导入配对文件',certificate:'暂存证书',ipa:'导入 IPA',login:'Apple 登录',logout:'退出登录',restore_session:'恢复登录',select_team:'选择团队',portal:'刷新开发者资料',inventory:'读取设备',refresh:'刷新应用',sign:'签名 IPA',install:'安装应用',acknowledge_install:'清理安装暂存',import_certificate:'导入证书',restore_signing_identity:'切回原签名身份',export_certificate:'生成证书备份',discard_signed:'丢弃签名产物'};
const uploads={
 pairing:{input:'pairing-file',button:'upload-pairing',limit:1024*1024,hint:'支持 .plist / .mobiledevicepairing（最大 1 MiB）。'},
 certificate:{input:'p12-file',button:'upload-p12',limit:1024*1024,hint:'选择 .p12 / .pfx 文件（最大 1 MiB）。'},
 ipa:{input:'ipa-file',button:'upload-ipa',hint:'选择 .ipa 文件。'}
};
const fileFeedback={};
function setText(id,value){const node=el(id),text=String(value??'—');if(node.textContent!==text)node.textContent=text;}
function show(id,visible){el(id).hidden=!visible;}
function tip(id,tone){el(id).className='hint tip '+tone;}
function label(kind){return labels[kind]||'操作';}
function error(message,kind=null){clientFeedback={tone:'error',title:kind?label(kind)+'未完成':'操作未完成',message,kind};renderFeedback();}
function fileSize(n){
 if(n>=1024**3)return (n/1024**3).toFixed(2)+' GiB';
 return n>=1024*1024?(n/(1024*1024)).toFixed(2)+' MiB':n>=1024?(n/1024).toFixed(1)+' KiB':n+' B';
}
function fileProblem(file,config){if(!file)return '请先选择文件。';if(!file.size)return '文件为空，请重新选择。';if(config.limit!==undefined&&file.size>config.limit)return '文件超过大小限制（'+fileSize(config.limit)+'）。';return '';}
function updateIpaLimits(limits){
 const config=uploads.ipa;
 config.limit=limits?.upload_bytes;
 config.timeout=limits?limits.upload_timeout_ms+10000:undefined;
 config.hint=limits?`选择 .ipa 文件（最大 ${fileSize(limits.upload_bytes)}，解压后最大 ${fileSize(limits.unpacked_bytes)}）。`:'选择 .ipa 文件。';
}
function renderFiles(){
 for(const [kind,config] of Object.entries(uploads)){
  const file=el(config.input).files[0],problem=file?fileProblem(file,config):'';
  const latest=fileFeedback[kind]||(!file&&state?.task_kind===kind?{tone:state.busy?'busy':state.error?'error':'good',message:state.message}:null);
  const node=el(config.input+'-status');
  const tone=latest?.tone||(problem?'error':'');
  node.className='file-status '+tone;
  setText(config.input+'-status',latest?.message||(file?(problem||file.name+' · '+fileSize(file.size)+' · 待导入'):config.hint));
 }
}
function goTo(tab,target){
 for(const b of document.querySelectorAll('[data-tab]')){const active=b.dataset.tab===tab;b.classList.toggle('active',active);b.setAttribute('aria-current',active?'page':'false');show(b.dataset.tab+'-panel',active);}
 if(target)el(target).scrollIntoView({block:'start',behavior:'auto'});else window.scrollTo(0,0);
 if(tab==='certs'&&online&&state?.selected_team&&!state.portal&&!state.busy&&!pending&&!operation)act({action:'portal'});
}
function canSkipRestore(){return online&&state?.busy&&state.task_kind==='restore_session'&&!state.task_request_id;}
function renderFeedback(){
 const feedback=!online&&!pending
  ?{tone:'warn',title:'连接中断',message:operation?'任务结果尚未确认。返回 Pocket Distro 后会重新查询，不会自动重试。':'请返回 Pocket Distro 确认服务仍在运行。'}
  :clientFeedback||(operation&&state?.task_request_id!==operation.requestId
    ?{tone:'busy',title:label(operation.kind),message:'任务已接收，等待状态确认…'}
    :state?.task_id?{tone:state.busy?'busy':state.error?'error':'good',title:label(state.task_kind)+(state.busy?'中':state.error?'未完成':'已完成'),message:state.message}
    :{tone:'',title:'就绪',message:state?.message||'请选择操作。'});
 el('notice').className='notice '+feedback.tone;
 setText('notice-title',feedback.title);setText('message',feedback.message);
 let next=null;
 if(state?.task_kind==='refresh'&&state.refresh_report)next=[state.busy?'查看进度':'查看结果','apps','refresh-report'];
 else if(!state?.busy&&!operation){
  if(state?.task_kind==='pairing'&&state.paired&&!state.error)next=['验证设备','settings','pairing-panel'];
  else if(state?.pending_refresh)next=['查看待核对续签','apps','pending-refresh'];
  else if(state?.pending_installs?.length)next=['查看待核对安装','apps','pending-installs'];
  else if(state?.signed)next=['查看签名','apps','signed'];
  else if(state?.refresh_report)next=['查看结果','apps','refresh-report'];
 }
 show('notice-next',!!next&&online&&!pending);
 if(next){setText('notice-next',next[0]);el('notice-next').onclick=()=>goTo(next[1],next[2]);}
 show('skip-restore',canSkipRestore());
 el('skip-restore').disabled=pending;
 renderFiles();
}
function observeOperation(s){
 if(!operation)return;
 if(s.task_id<operation.id){
  if(operation.uncertain){
   const current=operation;operation=null;
   clientFeedback={tone:'warn',title:label(current.kind)+'结果未确认',message:'服务尚未记录此次任务；请核对设备或账户状态后再决定是否操作，不会自动重试。',kind:current.kind};
   if(uploads[current.kind])fileFeedback[current.kind]=clientFeedback;
  }
  return;
 }
 const current=operation;operation=null;
 if(s.task_id!==current.id||s.task_kind!==current.kind||s.instance_id!==current.instance||s.task_request_id!==current.requestId){
  clientFeedback={tone:'warn',title:'结果未确认',message:'本次任务状态已被其他操作替换，请核对设备或会话状态。',kind:current.kind};
  if(uploads[current.kind])fileFeedback[current.kind]=clientFeedback;
  return;
 }
 clientFeedback=null;
 if(s.busy){operation=current;if(uploads[current.kind])fileFeedback[current.kind]={tone:'busy',message:s.message};return;}
 if(uploads[current.kind]){
  const config=uploads[current.kind];
  if(!s.error){
   el(config.input).value='';
   if(current.kind==='ipa')el('embed-private-key').checked=false;
  }
  fileFeedback[current.kind]={tone:s.error?'error':'good',message:s.message};
 }
 if(current.kind==='import_certificate'){
  if(!s.p12_import_ready)delete fileFeedback.certificate;
  if(!s.error)goTo('certs');
 }
 if(!s.error&&current.kind==='sign'&&s.signed)goTo('apps','signed');
 if(current.kind==='refresh'&&s.refresh_report)goTo('apps','refresh-report');
}
function date(s){if(!s)return '未知';const d=new Date(s);return Number.isFinite(d.valueOf())?d.toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'}):'未知';}
function updateAppCountdowns(){
 clearTimeout(countdownTimer);countdownTimer=null;
 if(!state||document.hidden)return;
 const now=Date.now(),day=86400000;
 let next=Infinity;
 for(const node of document.querySelectorAll('[data-expiration]')){
  const remaining=Date.parse(node.dataset.expiration)-now,days=Math.ceil(remaining/day);
  const text=Number.isFinite(days)?(days<=0?'已过期':days+' 天'):'未知';
  if(node.textContent!==text)node.textContent=text;
  node.classList.toggle('warn',remaining<=day);
  if(days>0)next=Math.min(next,remaining-(days-1)*day);
 }
 if(Number.isFinite(next))countdownTimer=setTimeout(updateAppCountdowns,next);
}
function row(title,sub,value,icon){
 const r=document.createElement('div');r.className='row';
 if(icon){const i=document.createElement('span');i.className='icon';i.textContent=icon;r.append(i);}
 const copy=document.createElement('div');copy.className='copy';const b=document.createElement('strong');b.textContent=title;copy.append(b);
 if(sub){const p=document.createElement('small');p.textContent=sub;copy.append(p);}
 r.append(copy);if(value!==undefined){const s=document.createElement('span');s.className='value';s.textContent=value;r.append(s);}return r;
}
function empty(node,text){const v=document.createElement('div');v.className='empty';v.textContent=text;node.append(v);}
function changed(key,value,fn){const serialized=JSON.stringify(value);if(rendered[key]!==serialized){rendered[key]=serialized;fn();}}
async function fetchJson(path,opts={},timeout=10000){
 const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),timeout);
 try{
  const res=await fetch(path,{...opts,cache:'no-store',signal:controller.signal});
  const data=await res.json();
  if(!res.ok){
   if(res.status===401){
     clearLocalAuth(operation||state?.busy?'本地授权已失效，任务结果尚未确认。重新授权后请核对状态，勿直接重试。':'本地授权已失效，请输入终端显示的会话密钥。');
   }
   const err=new Error(data.error||'请求被拒绝');err.rejected=true;throw err;
  }
  return data;
 }finally{clearTimeout(timer);}
}
async function api(path,body,upload=false,base=null,requestId=null){
 const headers={'X-SideRescue-Token':token};
 if(base!==null)headers['X-SideRescue-Task-Base']=String(base);
 if(requestId!==null)headers['X-SideRescue-Request-Id']=requestId;
 if(body!==undefined&&state?.instance_id)headers['X-SideRescue-Instance']=state.instance_id;
 const opts={headers};
 if(body!==undefined){opts.method='POST';headers['Content-Type']=upload?'application/octet-stream':'application/json';opts.body=upload?body:JSON.stringify(body);}
 const uploadTimeout=path==='/api/upload/ipa'?uploads.ipa.timeout:undefined;
 return fetchJson(path,opts,upload?(uploadTimeout??120000):body!==undefined?20000:8000);
}
// Browser trust is distinct from Apple login and from the per-process key.
function remembered(){return !!token&&token===readStore('localStorage',BROWSER_KEY);}
function clearLocalAuth(message,forget=false){
 if(forget||remembered())removeStore('localStorage',BROWSER_KEY);
 removeStore('sessionStorage',SESSION_KEY);
 token='';rememberRequested=false;state=null;operation=null;online=false;rendered={};
 el('embed-private-key').checked=false;updateAppCountdowns();
 clientFeedback=null;lastProgress='';unchangedPolls=0;
 show('workspace',false);show('nav',false);show('otp-modal',false);show('unlock',true);
 setText('unlock-feedback',message);
}
async function rememberBrowser(){
 const result=await api('/api/browser/remember',{});
 if(typeof result.key!=='string'||!/^[0-9a-f]{64}$/.test(result.key))throw Error('浏览器信任回执无效');
 if(!writeStore('localStorage',BROWSER_KEY,result.key)){
  // The browser cannot retain the new key. Revoke it if possible.
  try{await api('/api/browser/forget',{});}catch{}
  throw Error('当前浏览器无法保存信任，下次仍需输入会话密钥');
 }
 token=result.key;
 removeStore('sessionStorage',SESSION_KEY);
}
function renderBrowserTrust(){
 setText('browser-trust-status',remembered()?'已信任此浏览器 · 最长 30 天':'仅使用当前服务会话密钥');
 setText('browser-trust-action',remembered()?'取消信任':'记住此浏览器（30 天）');
}
async function submit(kind,path,body,upload=false){
 if(pending||operation||!state||state.busy||!online)return;
 const base=state.task_id,session=token,instance=state.instance_id;
 const requestId=Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('');
 pending=true;
 clientFeedback={tone:'busy',title:label(kind)+'中',message:upload?'正在传输文件…':'正在提交任务…',kind};
 if(upload)fileFeedback[kind]=clientFeedback;
 updateButtons();renderFeedback();
 try{
  // Drain any pre-submission poll so its stale response cannot reconcile a lost POST receipt.
  if(pollPromise)await pollPromise;
  if(!online||!state||state.busy||state.task_id!==base||state.instance_id!==instance||token!==session){
   error('任务状态已变化，请核对后重新确认。',kind);
   if(upload)fileFeedback[kind]=clientFeedback;
   return;
  }
  const result=await api(path,body,upload,base,requestId);
  if(!result.accepted||result.task_id!==base+1||!Number.isSafeInteger(result.task_id)||result.task_request_id!==requestId)throw Error('任务回执缺少有效编号');
  operation={id:result.task_id,kind,instance,requestId};
  clientFeedback={tone:'busy',title:label(kind)+'中',message:upload?'文件已接收，等待后台校验…':'请求已接收，等待执行结果…',kind};
  if(upload)fileFeedback[kind]=clientFeedback;
 }catch(e){
  if(e.rejected){error(e.message,kind);}
  else{operation={id:base+1,kind,instance,requestId,uncertain:true};online=false;clientFeedback={tone:'warn',title:label(kind)+'结果未确认',message:'连接中断或响应超时；重新连接后核对任务状态，不会自动重试。',kind};}
  if(upload)fileFeedback[kind]=clientFeedback;
 }finally{
  pending=false;updateButtons();renderFeedback();
  await tick();
 }
}
function act(body){return submit(body.action,'/api/action',body);}
function confirmAction(title,message,button='确认'){
 const dialog=el('confirm-dialog');
 if(dialog.open||pending||operation||!online||!state||state.busy)return Promise.resolve(false);
 const before=state.task_id,session=token,instance=state.instance_id;
 setText('confirm-title',title);setText('confirm-message',message);setText('confirm-accept',button);
 dialog.returnValue='cancel';
 el('confirm-accept').onclick=()=>dialog.close('ok');
 el('confirm-cancel').onclick=()=>dialog.close('cancel');
 return new Promise(resolve=>{
  dialog.addEventListener('close',()=>{
   if(dialog.returnValue!=='ok'){resolve(false);return;}
    if(!online||!state||state.busy||state.task_id!==before||state.instance_id!==instance||token!==session){
    error('设备或账户状态已经变化，请重新确认操作。');resolve(false);return;
   }
   resolve(true);
  },{once:true});
  dialog.showModal();
 });
}
async function upload(kind){
 const config=uploads[kind],file=el(config.input).files[0],problem=fileProblem(file,config);
 if(problem){fileFeedback[kind]={tone:'error',message:problem};error(problem,kind);return;}
 if(kind==='pairing'&&state?.paired&&!await confirmAction('替换配对文件','成功后需要重新连接设备。','替换'))return;
 await submit(kind,'/api/upload/'+kind,file,true);
}
const extensionLabels={separate:'各自注册',main_profile:'使用主描述文件',custom:'按需保留',remove:'仅主 App'};
function inferredExtensions(a){return a.shared_extensions==null&&!a.extension_mode&&a.components.length>1;}
function extensionSource(a){
 if(a.shared_extensions!=null){
  const own=a.components.length-1+(a.missing_extensions?.length||0);
  return '设备签名 · '+[a.shared_extensions&&a.shared_extensions+' 个共用',own&&own+' 个独立'].filter(Boolean).join('、');
 }
 if(a.extension_mode)return '安装记录 · '+extensionLabels[a.extension_mode];
 return inferredExtensions(a)?'按前缀推断扩展':'仅匹配主 App';
}
function refreshable(a,s=state){return !a.missing_extensions?.length&&!!s?.paired&&!!s.logged_in&&!!s.inventory_complete&&!s.profile_parse_failures&&!s.pending_refresh&&a.team===s.selected_team;}
function refreshIds(){return (state?.managed_apps||[]).filter(a=>refreshable(a)).map(a=>a.id);}
async function refreshApps(ids){
 const selected=(state?.managed_apps||[]).filter(a=>ids.includes(a.id)&&refreshable(a));
 if(!selected.length||selected.length!==ids.length)return;
 const component_ids=[...new Set(selected.flatMap(a=>a.components.map(p=>p.bundle_id)))].sort();
 if(component_ids.length>32){error('单次最多刷新 32 个描述文件，请分批处理。','refresh');return;}
 const team=state.selected_team;
 const note=selected.some(inferredExtensions)?'\n部分扩展按 Bundle ID 前缀推断，可能包含历史记录，请核对清单。':'';
 if(await confirmAction('刷新自签应用',selected.map(a=>a.name).join('、')+'\n共 '+component_ids.length+' 份关联描述文件。校验通过后自动安装，不覆盖原 App，不删除旧文件。'+note,'开始刷新')){
  await act({action:'refresh',app_ids:ids,team,component_ids,confirm:true});
 }
}
function renderApps(){
 const list=el('app-list');list.replaceChildren();
 const apps=state.managed_apps||[];
 if(!apps.length){const panel=document.createElement('section');panel.className='panel';empty(panel,state.inventory_complete?'暂无匹配的自签应用':'连接设备并刷新列表');list.append(panel);}
 for(const a of apps){
  const card=document.createElement('section');card.className='panel app-card';
  card.append(row(a.name,'v'+(a.version||'—')+' · '+a.id,undefined,a.name.slice(0,1).toUpperCase()));
  const meta=document.createElement('div');meta.className='app-meta';
  const life=document.createElement('div');const left=document.createElement('strong');left.dataset.expiration=a.expiration;life.append(left);
  const detail=document.createElement('small');detail.textContent='候选 Profile 到期 '+date(a.expiration);life.append(detail);meta.append(life);
  const button=document.createElement('button');button.className='app-refresh';button.textContent=refreshable(a)?'刷新':(!state.logged_in||!state.selected_team?'待登录':a.team!==state.selected_team?'其他团队':'暂不可刷新');button.dataset.appId=a.id;
  button.disabled=!!state.busy||!refreshable(a);button.onclick=()=>refreshApps([a.id]);meta.append(button);card.append(meta);
  const related=document.createElement('details');const title=document.createElement('summary');title.textContent=[a.team,extensionSource(a),a.components.length+' 个描述文件候选'].filter(Boolean).join(' · ');related.append(title);
  for(const p of a.components)related.append(row(p.bundle_id,p.history_count>1?'共 '+p.history_count+' 份，按最新候选显示':'1 份描述文件',date(p.expiration)));
  card.append(related);
  if(a.missing_extensions?.length){
   const warning=document.createElement('p');warning.className='hint tip warn';
   warning.textContent='无法完整续签，缺少可核对的扩展描述文件。'+a.missing_extensions.join('、');card.append(warning);
  }
  const report=state.refresh_report;
  if(report?.app_ids.includes(a.id)){
   const result=document.createElement('p');result.className='hint tip '+(report.status==='verified'?'good':report.status==='failed'?'warn':'info');
   result.textContent=report.status==='verified'?'描述文件已读回 · 应用有效期待核对':report.status==='failed'?'上次刷新未全部完成 · 请查看结果':'刷新处理中';
   card.append(result);
  }
  list.append(card);
 }
}
function renderProfiles(){
 const list=el('profile-list');list.replaceChildren();
 const profiles=state.profiles||[];
 if(!profiles.length)empty(list,'暂无描述文件');
 for(const p of profiles)list.append(row(p.bundle_id,p.team+' · '+(p.development?'开发':'其他'),date(p.expiration)));
}
function renderPendingRefresh(pending){
 show('pending-refresh',!!pending);
 if(!pending)return;
 setText('pending-refresh-message',pending.message);
 show('acknowledge-refresh',pending.status==='partial');
 const list=el('pending-profile-list');list.replaceChildren();
 for(const [id,verified] of Object.entries(pending.profiles||{}))list.append(row(id,null,verified?'已读回':'待确认'));
}
function installPending(s){return s.pending_installs?.find(p=>p.bundle_id===s.signed?.bundle_id);}
function ipaTarget(s){return s.ipa&&s.selected_team?s.ipa.bundle_id+'.'+s.selected_team:'';}
function canEmbedKey(mode){return state?.ipa?.supports_key_embedding===true&&mode!=='main_profile';}
function resetExtensionChoices(ipa){
 const shared=el('main-profile-option');
 shared.disabled=!!ipa?.main_profile_blocker;
 const target=state&&ipaTarget(state);
 const installed=target&&state.managed_apps?.find(app=>app.id===target);
 const knownInstalled=installed||(target&&state.pending_installs?.some(record=>record.bundle_id===target&&record.version!=null));
 const preferMain=!knownInstalled||installed?.extension_mode==='main_profile';
 el('extension-mode').value=ipa?.extensions.length&&!shared.disabled&&preferMain?'main_profile':'separate';
 shared.textContent=shared.disabled?'使用主描述文件（不可用）':'使用主描述文件（1 个 App ID）';
 setText('main-profile-blocker',ipa?.main_profile_blocker||'');
 show('main-profile-blocker',shared.disabled);
 el('embed-private-key').checked=false;
 const list=el('extension-list');list.replaceChildren();
 for(const ext of ipa?.extensions||[]){
  const label=document.createElement('label');label.className='check-row';
  const input=document.createElement('input');input.type='checkbox';input.value=ext.bundle_id;input.checked=true;
  input.onchange=updateButtons;
  const name=document.createElement('span');name.textContent=ext.name;
  if(ext.name!==ext.bundle_id){const detail=document.createElement('small');detail.textContent=ext.bundle_id;name.append(detail);}
  label.append(input,name);list.append(label);
 }
}
function extensionInputs(){return Array.from(document.querySelectorAll('#extension-list input'));}
function selectedExtensions(){return extensionInputs().filter(input=>input.checked).map(input=>input.value);}
function extensionWarning(signed){
 const ids=signed?.unsigned_extensions;
 return ids?.length?ids.join('、')+' 在原 IPA 中未签名，已按基础权限补签。依赖共享数据等权限的功能可能不可用。':'';
}
async function confirmInstall(signed,retry=false){
 const warning=extensionWarning(signed);
 const message=signed.bundle_id+'\n'+
  (retry?'请确认 iPhone 上的上次安装已经结束。将清理设备暂存并使用当前签名包重试。\n':'')+
  `上传签好的 IPA（${fileSize(signed.archive_size)}）。\n`+
  (signed.extension_mode==='main_profile'?'使用主描述文件。覆盖安装前将复核原签名模式、扩展清单、钥匙串和 App Group。':'如果应用已存在，将尝试兼容的覆盖安装。')+
  (signed.extension_mode==='custom'?'\n仅安装已选扩展，未选扩展的功能会缺失。':'')+
  (signed.extension_mode==='remove'?'\n本次安装包已省略扩展，相关功能会随替换移除。':'')+
  (warning?'\n'+warning:'');
 if(await confirmAction(retry?'重试安装应用':'安装应用',message,retry?'清理并重试':'安装')){
  await act({action:'install',id:signed.id,confirm:true,retry});
 }
}
function renderPendingInstalls(s){
 const installs=s.pending_installs||[];
 show('pending-installs',installs.length>0);
 if(!installs.length)return;
 show('read-install',!s.inventory_complete);
 setText('pending-install-hint',s.inventory_complete?'请在 iPhone 确认上次安装已经结束。':'先读回设备清单，核对安装结果。');
 const list=el('pending-install-list');list.replaceChildren();
 const importedTarget=ipaTarget(s);
 for(const install of installs){
  const signed=s.signed?.bundle_id===install.bundle_id?s.signed:null;
  const imported=importedTarget===install.bundle_id;
  const version=install.version===null?'设备清单无此 App':'设备版本 '+install.version;
  const recovery=signed?(install.version!=null?'确认版本，已安装成功时仅需清理暂存':''):imported?'原始 IPA 已导入，签名后可重试':'当前没有可用的签名包';
  const item=row(install.bundle_id,s.inventory_complete?[version,recovery].filter(Boolean).join(' · '):null);
  if(s.inventory_complete){
   const actions=document.createElement('div');actions.className='install-actions';
   const retry=document.createElement('button');retry.className='primary action';
   if(signed){
    retry.textContent='清理并重试安装';
    retry.onclick=()=>confirmInstall(signed,true);
   }else{
    retry.textContent=imported?'继续签名':'重新选择 IPA';
    retry.onclick=()=>{
     goTo('apps','ipa-install');
     if(imported)el('sign').focus();
     else el('ipa-file').click();
    };
   }
   const button=document.createElement('button');button.className='secondary action';button.textContent='仅清理暂存';
   button.onclick=async()=>{
    if(await confirmAction('清理安装暂存',install.bundle_id+'\n请确认 iPhone 上的安装已经结束。','确认并清理'))await act({action:'acknowledge_install',bundle_id:install.bundle_id,confirm:true});
   };
   actions.append(retry,button);
   item.append(actions);
  }
  list.append(item);
 }
}
function renderRefresh(){
 const report=state.refresh_report;
 show('refresh-report',!!report);
 if(!report)return;
 const verified=report.status==='verified',failed=report.status==='failed';
 const phase={fetching:'获取 Apple 资料',checking:'复核设备与权限',installing:'安装描述文件',readback:'读回核验',closing:'结束设备会话',verified:'描述文件已验证',failed:'刷新未完成'};
 setText('refresh-title',phase[report.status]||'刷新中');
 el('refresh-title').className=verified?'good':failed?'error':'info';
 el('refresh-report').className='panel report '+(verified?'good':failed?'error':'info');
 setText('refresh-names',report.app_names.join('、'));
 setText('refresh-message',report.message);
 const present=report.already_present_ids.length,acknowledged=report.acknowledged;
 setText('refresh-count-detail','设备已有 '+present+' · 安装回执 '+acknowledged+' / '+(report.total-present)+' · 已读回 '+report.verified_ids.length+' / '+report.total);
 const progress=el('refresh-progress');progress.max=Math.max(1,report.total);
 if(!verified&&!failed&&['fetching','checking','readback','closing'].includes(report.status))progress.removeAttribute('value');
 else progress.value=report.status==='installing'?present+acknowledged:report.verified_ids.length;
 const list=el('refresh-result-list');list.replaceChildren();
 let remainingAcks=acknowledged;
 for(const p of report.profiles){
  const existing=report.already_present_ids.includes(p.bundle_id);
  const received=!existing&&remainingAcks-- >0;
  const result=existing?'设备已有':report.verified_ids.includes(p.bundle_id)?'已读回':received?'已应答，待核验':'待确认';
  list.append(row(p.bundle_id,date(report.previous_expirations[p.bundle_id])+' → '+date(p.expiration),result));
 }
}
function certificateRow(cert){
 const serial=cert.serial?'序列号 '+cert.serial:cert.fingerprint?'指纹 '+cert.fingerprint.slice(0,12):'';
 const expires=cert.expires&&new Date(cert.expires);
 const expiry=expires&&Number.isFinite(expires.valueOf())?expires.toLocaleDateString('zh-CN')+' 到期':'到期日未知';
 const item=row(cert.name||'开发证书',[serial,expiry].filter(Boolean).join(' · '));
 const flags=document.createElement('div');flags.className='cert-flags';
 function badge(text,tone=''){
  const span=document.createElement('span');span.className='pill '+tone;span.textContent=text;flags.append(span);
 }
 if(!cert.active)badge('无效或未知');
 else if(cert.current&&cert.local_key==='available')badge('当前使用','good');
 if(cert.p12_imported)badge('P12 导入','imported');
 if(cert.local_key==='available')badge('本地私钥可用');
 else if(cert.local_key==='missing')badge('本地无私钥');
 else if(cert.local_key==='invalid')badge('本地私钥异常','invalid');
 else badge('私钥状态未知');
 item.children[0].append(flags);
 return item;
}
function renderCertificates(s){
 const portal=s.portal?.team.id===s.selected_team?s.portal:null;
 const active=el('cert-list'),history=el('cert-history'),ids=el('id-list');
 active.replaceChildren();history.replaceChildren();ids.replaceChildren();
 show('restore-signing-identity',!!s.selected_team&&s.p12_selected);
 const issue=portal?.signing_issue;
 show('cert-issue',!!issue);setText('cert-issue',issue||'');
 if(!portal){
  setText('cert-hint',s.p12_selected?'已选择 P12，刷新后可核对证书和本地私钥。':'查看当前团队的开发证书和本地私钥状态。');
  empty(active,s.selected_team?'点击刷新获取证书':'登录并选择开发者团队后查看证书');
  empty(history,'暂无资料');empty(ids,'暂无 App ID');return;
 }
 const valid=portal.certs.filter(c=>c.active).sort((a,b)=>Number(b.current)-Number(a.current));
 const inactive=portal.certs.filter(c=>!c.active);
 setText('cert-hint',portal.team.name+' · '+valid.length+' 张有效开发证书');
 if(!valid.length)empty(active,'没有有效开发证书');
 if(!inactive.length)empty(history,'暂无历史证书');
 for(const cert of valid)active.append(certificateRow(cert));
 for(const cert of inactive)history.append(certificateRow(cert));
 if(!portal.ids?.length)empty(ids,portal.ids?'没有 App ID':'刷新后查看 App ID 和额度');
 for(const v of portal.ids||[])ids.append(row(v.name||v.id,v.id,date(v.expires)));
}
function renderP12(s){
 const plain=s.p12_import_ready&&s.p12_unprotected;
 tip('p12-status',plain?'warn':'info');
 setText('p12-status',plain?'这份 P12 的私钥未加密，无需输入密码。请勿分享原文件，导入后可生成加密备份。':s.p12_import_ready?'P12 已暂存，输入密码后导入并启用。':s.p12_selected?'已选择 P12，后续签名和备份使用该身份。':'导入当前团队的有效 RSA 签名证书并用于后续签名。');
 show('p12-password-label',!plain);
 if(plain)el('p12-password').value='';
 show('download-p12',!!s.p12_export_id);
}
function render(s){
 state=s;show('workspace',true);show('nav',true);show('unlock',false);
 setText('device-name',s.device?.name||(s.paired?'等待设备验证':'尚未配对'));setText('device-detail',s.device?'iOS '+s.device.version+' · '+(s.inventory_complete?'清单已读取':'设备已识别'):'LocalDevVPN · Lockdown');
 setText('app-count',s.inventory_complete||s.managed_apps.length?s.managed_apps.length:'—');
 setText('refresh-count',s.inventory_complete?refreshIds().length:'—');
 setText('profile-count',s.profiles.length+(s.profile_parse_failures?' + '+s.profile_parse_failures+' 未解析':''));
 setText('quota',s.portal?.max_ids!=null&&s.portal?.available_ids!=null?(s.portal.max_ids-s.portal.available_ids)+' / '+s.portal.max_ids:'—');
 const paired=s.paired,connected=!!s.device&&s.inventory_complete;
 setText('pairing-status',connected?'设备清单读取成功':paired?'配对文件已保存':'尚未导入配对文件');
 setText('pairing-indicator',connected?'已验证':paired?'待连接':'待配置');
 el('pairing-indicator').className='pill '+(connected?'good':'');
 setText('pairing-detail',connected?'已读取 '+s.device.name+' · iOS '+s.device.version+'；不代表持续保持连接。':paired?'文件已保存，下一步验证设备连接。':'选择自己的传统 Lockdown 配对文件。');
 show('check-pairing',paired);
 const setup=!paired?['导入配对文件','先导入自己的配对文件，再连接设备。','前往设置',()=>goTo('settings','pairing-panel')]:!s.inventory_complete?['读取设备','打开 LocalDevVPN 后读取自签应用清单。','读取设备',()=>act({action:'inventory'})]:!s.logged_in||!s.selected_team?['配置 Apple 账户','登录并选择原签名所属团队后可刷新。','前往设置',()=>goTo('settings')]:null;
 show('setup-guide',!!setup);
 if(setup){setText('setup-title',setup[0]);setText('setup-detail',setup[1]);setText('setup-action',setup[2]);el('setup-action').onclick=setup[3];}
 setText('app-hint',s.profile_parse_failures?'存在未解析描述文件；刷新已暂停。':!s.inventory_complete?'请刷新设备列表；未完成的清单不能续签。':!s.selected_team?'已识别自签候选；登录并选择团队后可刷新。':'显示可使用显式描述文件续签的应用。有效期来自最早到期的候选描述文件。');
 tip('app-hint',s.profile_parse_failures||!s.inventory_complete?'warn':'info');
 setText('profile-hint',s.profile_parse_failures?'存在未解析描述文件；保守续签将停止。':'只读历史清单，不等同于实际签名有效期。');
 tip('profile-hint',s.profile_parse_failures?'warn':'info');
 changed('pending-refresh',s.pending_refresh,()=>renderPendingRefresh(s.pending_refresh));
 changed('pending-installs',[s.pending_installs,s.inventory_complete,s.signed?.id,ipaTarget(s)],()=>renderPendingInstalls(s));
 changed('apps',[s.managed_apps,s.selected_team,s.logged_in,s.inventory_complete,s.profile_parse_failures,!!s.pending_refresh,s.refresh_report?.status,s.refresh_report?.id],renderApps);
 updateAppCountdowns();
 changed('profiles',s.profiles,renderProfiles);
 changed('portal',[s.portal,s.selected_team,s.p12_selected],()=>renderCertificates(s));
 renderP12(s);
 show('login-box',!s.logged_in);show('account-box',s.logged_in);
 show('restore-box',!s.logged_in&&s.session==='saved');show('clear-session',!s.logged_in&&s.session!=='missing');
 changed('teams',[s.teams,s.selected_team],()=>{const sel=el('team');sel.replaceChildren();for(const t of s.teams){const o=document.createElement('option');o.value=t.id;o.textContent=t.name+' · '+t.kind+' ('+t.id+')';sel.append(o);}if(s.selected_team)sel.value=s.selected_team;});
 if(!s.ipa&&fileFeedback.ipa?.tone==='good')delete fileFeedback.ipa;
 changed('ipa',[s.ipa,s.selected_team],()=>{
  setText('ipa-info',s.ipa?s.ipa.name+' · '+s.ipa.bundle_id+' · '+s.ipa.extensions.length+' 个扩展':'尚未导入 IPA');
  el('expected-id').value=ipaTarget(s);
  resetExtensionChoices(s.ipa);
 });
 if(s.task_kind==='ipa'&&!s.busy&&!s.error)changed('ipa-import',s.task_id,()=>resetExtensionChoices(s.ipa));
 show('extension-options',!!s.ipa?.extensions.length);
 show('signed',!!s.signed);changed('signed',s.signed,()=>{const l=el('signed-info');l.replaceChildren();if(s.signed){l.append(row(s.signed.bundle_id,'签名描述文件 '+s.signed.profiles.length));l.append(row('IPA 安装包',fileSize(s.signed.archive_size)));for(const p of s.signed.profiles)l.append(row(p.bundle_id,'有效期',date(p.expiration)));}});
 const record=installPending(s);
 const warning=extensionWarning(s.signed);
 show('extension-warning',!!warning);setText('extension-warning',warning);
 show('install-hint',!!record);
 setText('install-hint',!s.inventory_complete?'请先在上方读回设备清单，核对这款 App 的安装结果。':
  record?.version!=null?'请核对设备版本。已成功时仅需清理暂存，重试会重新核对覆盖条件。':'可在上方清理暂存并重试安装。');
 setText('install',s.task_kind==='install'&&s.error?'重试安装':'确认安装到设备');
 renderBrowserTrust();
 renderTask(s);
}
function renderTask(s){
 changed('refresh-report',s.refresh_report,renderRefresh);
 changed('otp',s.otp,()=>{
   show('otp-modal',!!s.otp);if(!s.otp)return;
   show('otp-feedback',false);
   const {unknown,sms,options,selected_number_id,retry}=s.otp;
   const activeNumber=options.find(([id])=>id===selected_number_id)?.[1];
   let hint='输入受信任设备验证码，或选择其他方式。';
   if(unknown)hint='选择一个手机号或受信任设备接收验证码。';
   else if(sms)hint=activeNumber?`输入发送至 ${activeNumber} 的短信验证码。`:'输入短信验证码。';
   setText('otp-hint',retry?'上次验证请求未完成。'+hint:hint);
   show('otp-form',!unknown);
   show('otp-resend',!unknown);
   const select=el('otp-number');
   select.replaceChildren();
   for(const [id,name] of options){
    const option=document.createElement('option');option.value=id;option.textContent=name;select.append(option);
   }
   if(activeNumber)select.value=String(selected_number_id);
   el('otp-code').value='';
 });
 observeOperation(s);updateButtons();renderFeedback();
}
function updateButtons(){
 const busy=!online||pending||!!operation||!!state?.busy;
 for(const b of document.querySelectorAll('.action'))b.disabled=busy;
 if(!state)return;
 el('select-team').disabled=busy||!state.logged_in;
 el('portal').disabled=busy||!state.selected_team;
 el('import-p12').disabled=busy||!state.selected_team||!state.p12_import_ready;
 el('restore-signing-identity').disabled=busy||!state.selected_team||!state.p12_selected;
 el('export-p12').disabled=busy||!state.selected_team;
 el('download-p12').disabled=busy||!state.p12_export_id;
 el('inventory').disabled=busy||!state.paired;
 el('read-install').disabled=busy||!state.paired;
 el('acknowledge-refresh').disabled=busy||state.pending_refresh?.status!=='partial';
 el('check-pairing').disabled=busy||!state.paired;
 el('setup-action').disabled=busy;
 for(const [kind,config] of Object.entries(uploads)){
  el(config.input).disabled=busy;
  el(config.button).disabled=busy||!!fileProblem(el(config.input).files[0],config)||(kind==='certificate'&&!state.selected_team);
 }
 const ready=!busy;
 el('prepare').disabled=!ready||refreshIds().length===0;
 el('prepare').textContent='全部刷新'+(refreshIds().length?' · '+refreshIds().length:'');
 for(const b of document.querySelectorAll('[data-app-id]'))b.disabled=!ready||!refreshable(state.managed_apps.find(a=>a.id===b.dataset.appId)||{});
 el('sign').disabled=busy||!state.paired||!state.selected_team||!state.ipa;
 el('extension-mode').disabled=el('sign').disabled;
 const count=state.ipa?.extensions.length||0;
 const mode=count?el('extension-mode').value:'separate';
 show('main-profile-hint',mode==='main_profile');
 show('extension-choices',mode==='custom');
 if(mode==='custom')for(const input of extensionInputs())input.disabled=el('sign').disabled;
 const kept=mode==='custom'?selectedExtensions().length:mode==='remove'?0:count;
 const empty=mode==='custom'&&!kept;
 const profiles=mode==='main_profile'?1:kept+1;
 setText('extension-summary',empty?'请勾选要保留的扩展，或选择「移除全部扩展」。':`保留 ${kept}/${count} 个扩展，使用 ${profiles} 个 App ID。续签时更新 ${profiles} 份描述文件。`);
 const canEmbed=canEmbedKey(mode);
 show('key-embedding-option',canEmbed);
 el('embed-private-key').disabled=el('sign').disabled||!canEmbed;
 if(!canEmbed)el('embed-private-key').checked=false;
 if(empty)el('sign').disabled=true;
 el('install').disabled=busy||!state.signed||!!installPending(state);el('discard').disabled=busy||!state.signed;
 for(const b of document.querySelectorAll('#otp-modal button'))b.disabled=otpPending||!online;
 el('otp-sms').disabled=otpPending||!online||!state.otp?.options.length;
}
function setConnection(connected){
 online=connected;
 setText('connection',connected?'已连接':'重新连接');
 el('connection').classList.toggle('good',connected);
}
function updateAnisetteField(){
 const custom=el('anisette').value==='custom';
 show('anisette-custom',custom);
 el('anisette-url').disabled=!custom;
}
async function poll(force=false){
 if(document.hidden||pending||otpPending)return;
 if(pollPromise)return pollPromise;
 pollPromise=(async()=>{
  try{
   // A busy task needs only its progress. The full inventory is read once
   // on entry, reconnection/foreground, or when the task has completed.
   if(!force&&token&&state&&(state.busy||operation)){
    const progress=await api('/api/progress');
     if(progress.busy&&progress.instance_id===state.instance_id){
     const key=JSON.stringify(progress),wasOnline=online;
     const changedProgress=key!==lastProgress;
     unchangedPolls=changedProgress?0:Math.min(unchangedPolls+1,3);
     lastProgress=key;
     setConnection(true);
     const {refresh_report,...task}=progress;
     Object.assign(state,task);
     if(task.task_kind==='refresh')state.refresh_report=refresh_report;
     if(changedProgress||!wasOnline)renderTask(state);
     return;
    }
   }
    const next=token?await api('/api/state'):null;
    if(next&&state&&next.instance_id!==state.instance_id){
     const uncertain=!!operation||state.busy;
     operation=null;rendered={};lastProgress='';unchangedPolls=0;
     for(const key of Object.keys(fileFeedback))delete fileFeedback[key];
     clientFeedback=uncertain?{tone:'warn',title:'本地服务已重启',message:'先前任务结果未确认，请核对设备或账户状态，不要直接重试。'}:null;
    }
   const status=next?next.server:await fetchJson('/api/status',{},4000);
   updateIpaLimits(status.ipa_limits);
   changed('anisette_servers',status.anisette_servers||[],()=>{
     const select=el('anisette'),previous=select.value||readStore('localStorage',ANISETTE_KEY);
     select.replaceChildren();
     for(const server of status.anisette_servers||[]){const option=document.createElement('option');option.value=server.url;option.textContent=server.name+' · '+new URL(server.url).hostname;select.append(option);}
     const custom=document.createElement('option');
     custom.value='custom';custom.textContent='自定义';select.append(custom);
     if(previous&&[...select.options].some(o=>o.value===previous))select.value=previous;
     updateAnisetteField();
   });
   setConnection(true);setText('version','v'+status.version);setText('about-version',status.version);setText('uptime',status.uptime+' 秒');
   lastProgress='';unchangedPolls=0;
    if(next){
     if(rememberRequested){
      rememberRequested=false;
      try{await rememberBrowser();}
      catch(e){if(!token)throw e;clientFeedback={tone:'warn',title:'浏览器信任未保存',message:e.message};}
     }
     if(!remembered())writeStore('sessionStorage',SESSION_KEY,token);
     if(token)render(next);
    }else{show('unlock',true);show('workspace',false);show('nav',false);}
  }catch(e){
   setConnection(false);
   if(!state){show('unlock',true);if(!el('unlock-feedback').textContent)setText('unlock-feedback','请确认 Pocket Distro 中的 SideRescue 已启动。');}
   updateButtons();renderFeedback();
  }
 })();
 try{await pollPromise;}finally{pollPromise=null;}
}
el('unlock-form').onsubmit=e=>{
 e.preventDefault();if(pollPromise)return;
 token=el('token').value.trim();rememberRequested=el('remember-browser').checked;clientFeedback=null;
 el('token').value='';setText('unlock-feedback','正在验证会话…');tick(true);
};
el('anisette-url').value=readStore('localStorage',ANISETTE_URL_KEY);
el('anisette').onchange=()=>{
 writeStore('localStorage',ANISETTE_KEY,el('anisette').value);
 updateAnisetteField();
};
el('browser-trust-action').onclick=async()=>{
 if(pending||operation||!online||!state||state.busy)return;
 const forget=remembered();
 if(forget&&!await confirmAction('取消浏览器信任','将撤销本地浏览器授权，下次需重新输入终端会话密钥。','取消信任'))return;
 pending=true;updateButtons();
 try{
  if(pollPromise)await pollPromise;
  if(!online||!token||state?.busy)throw Error('任务状态已变化，请稍后操作');
  if(forget){
   await api('/api/browser/forget',{});
   clearLocalAuth('已取消浏览器信任，请输入会话密钥重新连接。',true);
   setConnection(false);
  }else{
   await rememberBrowser();
   clientFeedback={tone:'good',title:'已信任此浏览器',message:'下次从 Ports 打开时自动连接，最长 30 天。'};
   renderBrowserTrust();
  }
 }catch(e){error(e.message);}
 finally{pending=false;updateButtons();renderFeedback();}
};
el('login-form').onsubmit=e=>{
 e.preventDefault();
 let server=el('anisette').value;
 if(server==='custom'){
  const field=el('anisette-url');
  const address=field.value.trim();
  const invalid='请填写 Anisette V3 的 HTTPS 基础地址。';
  try{
   const url=new URL(address);
   server=url.href.replace(/\/+$/,'');
   if(url.protocol!=='https:'||url.port==='0'||url.username||url.password
     ||/[?#]/.test(url.href)||/[\s\\]/.test(address)||server.length>2048){
    throw Error(invalid);
   }
  }catch{
   error(invalid,'login');
   field.focus();
   return;
  }
  writeStore('localStorage',ANISETTE_URL_KEY,server);
 }
 const pass=el('password').value;
 el('password').value='';
 act({action:'login',email:el('email').value.trim(),password:pass,server});
};
el('inventory').onclick=()=>act({action:'inventory'});
el('read-install').onclick=()=>act({action:'inventory'});
el('acknowledge-refresh').onclick=async()=>{
 if(state?.pending_refresh?.status==='partial'&&await confirmAction('确认上次续签结果','请先在 iPhone 核对应用状态。确认后可以重新选择需要续签的应用。','确认核对'))await act({action:'inventory',acknowledge_partial:true});
};
el('portal').onclick=()=>act({action:'portal'});
el('logout').onclick=()=>act({action:'logout'});
el('select-team').onclick=()=>act({action:'select_team',team:el('team').value});
for(const [kind,config] of Object.entries(uploads)){
 el(config.input).onchange=()=>{delete fileFeedback[kind];if(clientFeedback?.kind===kind)clientFeedback=null;renderFeedback();updateButtons();};
 el(config.button).onclick=()=>upload(kind);
}
el('check-pairing').onclick=()=>act({action:'inventory'});
el('import-p12').onclick=async()=>{
 const warning=state.p12_unprotected?'原文件中的私钥未加密，请确认文件来源并妥善保管。\n':'';
 if(!await confirmAction('导入证书',warning+'导入的证书将用于当前团队的后续签名和证书备份，可在此切回原签名身份。','导入并启用'))return;
 const pass=state.p12_unprotected?'':el('p12-password').value;
 el('p12-password').value='';
 act({action:'import_certificate',password:pass,confirm:true});
};
el('restore-signing-identity').onclick=()=>act({action:'restore_signing_identity'});
el('export-p12').onclick=async()=>{const pass=el('export-password').value;el('export-password').value='';if(pass.length<8){error('导出密码至少需要 8 字符');return;}if(await confirmAction('生成加密证书备份','备份包含私钥，请妥善保存。','生成备份'))act({action:'export_certificate',password:pass,confirm:true});};
el('download-p12').onclick=async()=>{
 if(!state?.p12_export_id||pending||operation||!online)return;
 pending=true;clientFeedback={tone:'busy',title:'下载证书备份',message:'正在获取一次性加密备份…'};updateButtons();renderFeedback();
 try{
  const r=await fetch('/api/export/certificate/'+encodeURIComponent(state.p12_export_id),{headers:{'X-SideRescue-Token':token},cache:'no-store'});
  if(!r.ok)throw Error((await r.json()).error);
  const url=URL.createObjectURL(await r.blob()),a=document.createElement('a');
  a.href=url;a.download='SideRescue.p12';a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
  clientFeedback={tone:'good',title:'证书备份已交给浏览器',message:'请检查内置浏览器的下载或文件保存提示。'};
 }catch(e){error(e.message);}finally{pending=false;updateButtons();renderFeedback();await tick(true);}
};
el('prepare').onclick=()=>refreshApps(refreshIds());
el('retry-session').onclick=()=>act({action:'restore_session'});
el('skip-restore').onclick=async()=>{
 if(pending||!canSkipRestore())return;
 pending=true;renderFeedback();
 try{await api('/api/restore/skip',{},false,state.task_id);}
 catch(e){error(e.message);}
 finally{pending=false;await tick(true);}
};
el('clear-session').onclick=async()=>{if(await confirmAction('清除本地会话','下次启动时需要重新登录。','清除'))act({action:'logout'});};
el('extension-mode').onchange=updateButtons;
el('sign').onclick=async()=>{
 const id=el('expected-id').value.trim();
 if(!id){error('请先填写预期签名 Bundle ID。','sign');return;}
 const count=state?.ipa?.extensions.length||0;
 const extension_mode=count?el('extension-mode').value:'separate';
 const keep_extensions=extension_mode==='custom'?selectedExtensions():undefined;
 if(keep_extensions?.length===0){error('请选择要保留的扩展，或选择移除全部扩展。','sign');return;}
 const embed_private_key=canEmbedKey(extension_mode)&&el('embed-private-key').checked;
 const extensionNote={
  separate:'保留扩展，主 App 和扩展各自使用 App ID。',
  main_profile:'保留扩展，使用主描述文件，共用 1 个 App ID。扩展可能与主 App 共享钥匙串。iOS 可能拒装或限制扩展功能。覆盖安装要求原模式、扩展清单和数据访问权限一致。',
  custom:`保留 ${keep_extensions?.length}/${count} 个扩展，各自注册。未选扩展的功能会缺失。\n${keep_extensions?.join('\n')}`,
  remove:'移除全部扩展，仅签主 App。对应扩展功能会缺失。'
 };
 const registration='允许向 Apple 注册设备、App ID 和 App Group。优先复用开发证书，无匹配时才申请新证书。';
 const message=id+'\n'+(count?extensionNote[extension_mode]+'\n':'')+registration+'签名结束后会清理导入副本和暂存文件。'+
  (embed_private_key?'\n此工具将收到含私钥的加密 P12，可用你的证书签名其他 App。仅在确认 IPA 来源可信时继续。':'');
 if(await confirmAction(embed_private_key?'嵌入私钥并签名':'签名 IPA',message,embed_private_key?'确认嵌入并签名':'开始签名')){
  el('embed-private-key').checked=false;
  await act({action:'sign',expected_id:id,confirm:true,embed_private_key,extension_mode,keep_extensions});
 }
};
el('install').onclick=()=>{
 const signed=state?.signed;
 if(!signed||installPending(state))return;
 return confirmInstall(signed);
};
el('discard').onclick=()=>act({action:'discard_signed'});
async function otp(action,extra={}){
 if(otpPending||!online||!state?.otp)return;
 otpPending=true;show('otp-feedback',true);el('otp-feedback').className='file-status';
 setText('otp-feedback','正在提交验证请求…');updateButtons();
 try{await api('/api/otp',{action,...extra},false,state.task_id);setText('otp-feedback','已提交，等待 Apple 验证结果…');}
 catch(e){el('otp-feedback').className='file-status error';setText('otp-feedback',e.message);}
 finally{otpPending=false;updateButtons();await tick();}}
el('otp-form').onsubmit=e=>{e.preventDefault();const code=el('otp-code').value;el('otp-code').value='';otp('code',{code});};
el('otp-sms').onclick=()=>otp('sms',{number:Number(el('otp-number').value)});
el('otp-devices').onclick=()=>otp('devices');el('otp-resend').onclick=()=>otp('resend');el('otp-cancel').onclick=()=>otp('cancel');
for(const b of document.querySelectorAll('[data-tab]'))b.onclick=()=>goTo(b.dataset.tab);
async function tick(force=false){
 if(force)updateAppCountdowns();
 clearTimeout(pollTimer);pollTimer=null;
 if(force&&pollPromise)await pollPromise;
 await poll(force);
 clearTimeout(pollTimer);pollTimer=null;
 // No periodic HTTP traffic when idle, including the unlock screen.
 if(!document.hidden&&!pending&&!otpPending&&(state?.busy||operation)){
  const delay=online?Math.min(5000,1500+unchangedPolls*1500):8000;
  pollTimer=setTimeout(tick,delay);
 }
}
el('connection').onclick=()=>tick(true);
document.addEventListener('visibilitychange',()=>{clearTimeout(pollTimer);pollTimer=null;if(document.hidden)updateAppCountdowns();else tick(true);});
window.addEventListener('pageshow',e=>{if(e.persisted)tick(true);});
tick(true);

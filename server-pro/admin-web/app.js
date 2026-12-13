'use strict';
const $=id=>document.getElementById(id);
let token=null, actor=null, expires=0, tab='overview', cursor=null, busy=false, action=null, keyOwner=null;
const labels={alerts:'Уведомления',refresh_metrics:'Обновить показатели VPS',restart_metrics_timer:'Перезапустить таймер мониторинга',verify_backup:'Проверить резервную копию',create_backup:'Создать резервную копию',overview:'Обзор',accounts:'Пользователи',nodes:'VPN-узлы',audit:'Журнал',block:'Заблокировать',unblock:'Разблокировать',grant_admin:'Назначить A',remove_admin:'Снять A',revoke_sessions:'Отозвать сессии',revoke_vpn_key:'Отозвать ключ',set_vpn_limit:'Изменить лимит',node_pause:'Закрыть заявки',node_resume:'Открыть заявки',node_maintenance:'Обслуживание',node_end_maintenance:'Завершить обслуживание',node_disable:'Отключить узел',node_enable:'Включить узел',bootstrap:'Создание A+',grant_subscription:'Выдать / продлить подписку',cancel_subscription:'Отменить подписку',promotions:'Акции',create_promotion:'Создание кода',disable_promotion:'Отключить код',orders:'Финансы',set_price:'Изменение цены',confirm_order:'Подтверждение оплаты',security:'Безопасность',node_rotate_token:'Перевыпустить токен',infrastructure:'Инфраструктура'};
const errors={backup_worker_unavailable:'Служба резервного копирования недоступна.',backup_job_busy:'Другая операция выполняется или ещё действует лимит частоты.',invalid_credentials:'Неверные данные или сессия истекла.',invalid_otp:'Код неверный или уже использован. Дождитесь нового.',otp_required:'Введите код 2FA.',admin_forbidden:'Недостаточно полномочий.',admin_mfa_required:'Необходимо включить 2FA в приложении.',rate_limited:'Слишком много запросов. Повторите позже.',invalid_current_password:'Неверный текущий пароль.',limit_below_usage:'Сначала удалите лишние устройства или ключи.',active_downgrade:'Понижение действующей подписки недоступно.',subscription_term_limit:'Максимальный оставшийся срок — 730 дней.',subscription_not_found:'Подписка отсутствует.',account_blocked:'Аккаунт заблокирован.',plan_unavailable:'Тариф недоступен.',promo_unavailable:'Код недоступен.',order_unavailable:'Заказ недоступен.',payment_amount_mismatch:'Сумма не совпадает с заказом.',payment_reference_used:'Эта платёжная операция уже использована.',paid_plan_change_unavailable:'Платная смена действующего тарифа недоступна.',invalid_promotion:'Подарок — одна активация; пробный период — STANDARD до 7 дней.',node_state_conflict:'Состояние узла изменилось. Обновите список.',request_not_found:'Заявка уже удалена.',session_limit:'Достигнут лимит сессий.'};
function el(tag,text,cls){const node=document.createElement(tag);if(text!==undefined)node.textContent=String(text);if(cls)node.className=cls;return node;}
function add(parent,tag,text,cls){const node=el(tag,text,cls);parent.append(node);return node;}
function button(parent,text,fn,cls){const b=add(parent,'button',text,cls);b.type='button';b.addEventListener('click',fn);return b;}
function status(text){$('status').textContent=text;}
function date(value){if(!value)return '—';const d=new Date(value);return Number.isNaN(d.getTime())?'—':d.toLocaleString('ru-RU');}
function role(value){return value==='superadmin'?'A+':value==='admin'?'A':'Пользователь';}
function lock(message){
 token=null;actor=null;expires=0;cursor=null;action=null;keyOwner=null;
 $('alerts-tab').hidden=true;$('alerts-count').hidden=true;$('alerts-count').textContent='';alertCategory='all';alertFilter='all';
 $('workspace').hidden=true;$('logout').hidden=true;$('login').hidden=false;$('identity').textContent='';
 $('content').replaceChildren();$('keys-content').replaceChildren();$('keys-panel').hidden=true;$('login-form').reset();
 if($('action-dialog').open)$('action-dialog').close();
 $('action-form').reset();$('promo-form').reset();$('price-form').reset();$('finance-summary').replaceChildren();$('price-list').replaceChildren();$('finance-tab').hidden=true;$('security-tab').hidden=true;$('infrastructure-tab').hidden=true;hideNodeToken();hidePromo();status(message||'');
}
async function request(path,method='GET',body,auth=true){
 if(!path.startsWith('/v1/'))throw Error('Недопустимый запрос');
 if(auth&&(!token||Date.now()>=expires)){lock('Сессия истекла. Войдите снова.');throw Error('Сессия истекла.');}
 const headers={Accept:'application/json'};
 if(auth)headers.Authorization='Bearer '+token;
 if(body!==undefined)headers['Content-Type']='application/json';
 const response=await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),credentials:'omit',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(15000)});
 if(response.status===204)return {};
 const data=await response.json();
 if(!response.ok){
  if(auth&&response.status===401)lock('Сессия завершена. Войдите снова.');
  throw Error(errors[data.error]||'Ошибка сервера (HTTP '+response.status+').');
 }
 return data;
}
async function run(fn){
 if(busy)return;
 busy=true;document.documentElement.setAttribute('aria-busy','true');
 try{await fn();}catch(e){status(e instanceof TypeError?'Не удалось связаться с сервером.':e.message||'Ошибка запроса.');}
 finally{busy=false;document.documentElement.removeAttribute('aria-busy');}
}
function requireHttps(){if(location.protocol!=='https:'&&!(location.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(location.hostname)))throw Error('Панель требует HTTPS. HTTP допустим только для локального теста.');}
// Read a user-selected portable TOTP key locally. Never send or store the seed.
async function otpFromKeyFile(file,username,password){
 const header='ABYSSCORE-TOTP-2';
 const fromHex=s=>{
  if(!/^[0-9a-f]+$/.test(s)||s.length%2)throw Error('invalid key');
  return Uint8Array.from(s.match(/../g),v=>parseInt(v,16));
 };

 requireHttps();
 if(!globalThis.crypto?.subtle||file.size<1||file.size>2048)throw Error('invalid key');
 let lines=(await file.text()).replace(/[\r\n]+$/,'').split(/\r?\n/);
 if(lines[0]===header){
  if(lines.length!==4||lines[1].length!==32||lines[2].length!==24||lines[3].length<34||lines[3].length>1800||password.length<12||password.length>128)throw Error('invalid key');
  const enc=new TextEncoder(),raw=enc.encode(password);
  let plain;
  try{
   const material=await crypto.subtle.importKey('raw',raw,'PBKDF2',false,['deriveKey']);
   const key=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:fromHex(lines[1]),iterations:600000},material,{name:'AES-GCM',length:256},false,['decrypt']);
   plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:fromHex(lines[2]),additionalData:enc.encode(header),tagLength:128},key,fromHex(lines[3])));
   lines=new TextDecoder('utf-8',{fatal:true}).decode(plain).replace(/[\r\n]+$/,'').split(/\r?\n/);
  }finally{raw.fill(0);plain?.fill(0);}
 }
 if(lines.length!==4||lines[0]!=='ABYSSCORE-TOTP-1'||lines[1]!==location.origin||
    lines[2]!==username.trim().toLowerCase()||!/^[A-Z2-7]{32}$/.test(lines[3]))throw Error('invalid key');
 const key=new Uint8Array(20),alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
 let acc=0,bits=0,pos=0;
 for(const c of lines[3]){
  acc=(acc<<5)|alphabet.indexOf(c);bits+=5;
  if(bits>=8){bits-=8;key[pos++]=(acc>>>bits)&255;}
 }
 lines[3]='';
 try{
  const cryptoKey=await crypto.subtle.importKey('raw',key,{name:'HMAC',hash:'SHA-1'},false,['sign']);
  const counter=new ArrayBuffer(8);
  new DataView(counter).setBigUint64(0,BigInt(Math.floor(Date.now()/30000)));
  const hash=new Uint8Array(await crypto.subtle.sign('HMAC',cryptoKey,counter));
  try{
   const offset=hash[hash.length-1]&15;
   return String((new DataView(hash.buffer).getUint32(offset)&0x7fffffff)%1000000).padStart(6,'0');
  }finally{hash.fill(0);}
 }finally{key.fill(0);}
}
for(const field of document.querySelectorAll('input[name="otp"]')){
 const form=field.closest('form'),label=field.closest('label');
 if(!form||!label)continue;
 const picker=document.createElement('input');picker.type='file';picker.accept='.totp';picker.hidden=true;label.append(picker);
 const login=form.id==='login-form';
 const account=()=>login?form.elements.username.value:(actor?.username||'');
 let generation=0;
 const pass=document.createElement('input');pass.type='password';pass.autocomplete='off';pass.maxLength=128;pass.placeholder='Пароль файла (если защищён)';pass.setAttribute('aria-label','Пароль файла ключа 2FA');label.append(pass);
 const invalidate=()=>{generation++;field.value='';picker.value='';pass.value='';};
 form.addEventListener('reset',invalidate);
 if(login)form.elements.username.addEventListener('input',invalidate);
 const importButton=button(label,'Загрузить ключ .totp',()=>{
  if(busy)return;
  if(!account().trim()){status('Сначала укажите логин.');return;}
  picker.click();
 });
 picker.addEventListener('change',async()=>{
  const file=picker.files?.[0];picker.value='';
  if(!file)return;
  const n=++generation,username=account(),session=token,password=pass.value;pass.value='';
  field.value='';importButton.disabled=true;
  try{
   const code=await otpFromKeyFile(file,username,password);
   if(n===generation&&account()===username&&token===session&&!busy){
    field.value=code;status('Код подставлен. Подтвердите действие до его обновления.');
   }
  }catch{if(n===generation)status('Не удалось прочитать ключ: проверьте пароль файла, аккаунт, адрес сервера и HTTPS.');}
  finally{importButton.disabled=false;}
 });
}
$('login-form').addEventListener('submit',e=>{
 e.preventDefault();run(async()=>{
  requireHttps();const form=e.currentTarget||$('login-form'),d=new FormData(form);
  const payload={username:String(d.get('username')).trim(),password:String(d.get('password')),...(d.get('otp')?{otp:String(d.get('otp'))}:{}),deviceName:'ABYSSCORE Admin Web'};
  form.reset();
  const data=await request('/v1/auth/login','POST',payload,false);
  // Refresh token deliberately discarded: no persistent credentials or automatic refresh.
  token=data.accessToken;expires=Date.now()+Math.min(900,Number(data.expiresIn)||0)*1000;actor=data.account;
  for(const field of document.querySelectorAll('input[name="otp"]')){if(!field.closest('#login-form')){field.required=!!actor?.mfaEnabled;field.closest('label').hidden=!actor?.mfaEnabled;}}
  if(!['admin','superadmin'].includes(actor?.role)||(actor?.adminMfaRequired!==false&&!actor?.mfaEnabled)){
   try{await request('/v1/auth/logout','POST');}catch{}
   lock('Вход разрешён только администраторам с требуемой сервером защитой.');return;
  }
  try{await request('/v1/admin/overview');}catch(e){try{await request('/v1/auth/logout','POST');}catch{}lock(e.message);return;}
  $('login').hidden=true;$('workspace').hidden=false;$('logout').hidden=false;$('identity').textContent=actor.username+' • '+role(actor.role);
  $('search-form').reset();tab='overview';await load();await refreshAlertCount();
 });
});
$('logout').addEventListener('click',()=>run(async()=>{
 let message='Вы вышли из панели.';
 try{await request('/v1/auth/logout','POST');}catch{message='Локальный вход завершён. Серверный отзыв не подтверждён.';}
 lock(message);
}));
setInterval(()=>{if(token&&Date.now()>=expires)lock('Сессия истекла. Войдите снова.');},1000);
function manageable(user){return actor&&actor.id!==user.id&&user.role!=='superadmin'&&(actor.role==='superadmin'||user.role==='user');}
function openAction(path,name,target,warning,extra={}){
 if(busy||!token)return;
 action={path,name,extra};$('action-title').textContent=(labels[name]||name)+' — '+target;
 $('action-warning').textContent=warning;$('action-form').reset();
 const isLimit=name==='set_vpn_limit';$('limit-label').hidden=!isLimit;
 const field=$('action-form').elements.limit;field.required=isLimit;field.min=String(extra.used||0);field.value=isLimit?String(extra.current):'';
 const isGrant=name==='grant_subscription';$('subscription-fields').hidden=!isGrant;
 const plan=$('action-form').elements.planCode,days=$('action-form').elements.days;
 plan.required=isGrant;days.required=isGrant;days.disabled=false;plan.value=['standard','family'].includes(extra.plan)?extra.plan:'standard';days.value='30';
 const isPayment=name==='confirm_order';$('payment-fields').hidden=!isPayment;
 $('action-form').elements.receivedAmount.required=isPayment;$('action-form').elements.paymentReference.required=isPayment;
 $('action-dialog').showModal();
}
$('action-form').elements.lifetime.addEventListener('change',e=>{const days=$('action-form').elements.days;days.disabled=e.target.checked;days.required=!e.target.checked;});
$('cancel-action').addEventListener('click',()=>$('action-dialog').close());
$('action-dialog').addEventListener('close',()=>{action=null;$('action-form').reset();});
$('action-form').addEventListener('submit',e=>{
 e.preventDefault();run(async()=>{
  if(!action)return;const current=action,d=new FormData($('action-form'));
  const payload={reason:String(d.get('reason')).trim(),currentPassword:String(d.get('password')),...(d.get('otp')?{otp:String(d.get('otp'))}:{})};
  if(!['disable_promotion','confirm_order'].includes(current.name))payload.action=current.name;
  if(current.name==='confirm_order'){payload.amountMinor=minorUnits(String(d.get('receivedAmount')));payload.currency='RUB';payload.paymentReference=String(d.get('paymentReference')).trim();if(payload.amountMinor!==current.extra.amountMinor)throw Error('Сумма не совпадает с заказом.');}
  if(current.name==='set_vpn_limit')payload.limit=Number(d.get('limit'));
  if(current.name==='revoke_vpn_key')payload.requestId=current.extra.requestId;
  if(current.name==='grant_subscription'){payload.planCode=String(d.get('planCode'));if(d.has('lifetime'))payload.lifetime=true;else payload.days=Number(d.get('days'));}
  $('action-dialog').close();$('action-form').reset();
  const result=await request(current.path,'POST',payload);
  status(current.path.endsWith('-jobs')?'Заявка принята. Результат появится в журнале операций.':'Изменение принято сервером.');const owner=keyOwner;
  if(current.name==='node_rotate_token'){
   try{await load();}catch{status('Токен сменён, список не обновился.');}
   if(actor?.role==='superadmin'&&tab==='nodes'&&result.nodeToken){$('node-secret').value=result.nodeToken;$('node-token-reveal').hidden=false;status('Токен сменён. Сохраните новый токен для агента.');}
   return;
  }
  await load();
  if(owner&&tab==='accounts'){try{await showKeys(owner);}catch{status('Изменение принято. Список ключей не обновился.');}}
 });
});
function showOverview(data){
 const grid=add($('content'),'div',undefined,'metrics');
 for(const [key,name] of Object.entries({accounts:'Аккаунты',blocked:'Заблокированы',sessions:'Сессии API',servers:'Узлы в каталоге',online:'Локально доступны',requests:'VPN-заявки',confirmed:'Подтверждённые ключи'})){
  const card=add(grid,'div',undefined,'metric');add(card,'span',name,'muted');add(card,'strong',data[key]??'—');
 }
 add($('content'),'p','Подтверждённый ключ не означает активный VPN-туннель.','muted');
}
function trafficSize(value){
 const n=BigInt(value);const scale=1073741824n;const tenth=n*10n/scale;
 return (tenth/10n).toString()+','+(tenth%10n).toString()+' ГиБ ('+n.toLocaleString('ru-RU')+' байт)';
}
function trafficState(data){
 return ({fresh:'Оба источника доступны',partial:'Доступен один источник',stale:'Данные устарели',unavailable:'Сборщик недоступен'})[data.state]||'Неизвестно';
}
function accountTraffic(card,user){
 const section=add(card,'section',undefined,'entry');section.hidden=true;
 const trigger=button(card,'TRAFFIC PRO',()=>run(async()=>{
  if(!section.hidden){section.hidden=true;return;}
  section.hidden=false;await render('30d');
 }));
 card.insertBefore(trigger,section);
 const render=async(range)=>{
  const data=await request('/v1/admin/accounts/'+user.id+'/traffic?range='+range);
  if(!actor||tab!=='accounts'||!section.isConnected)return;
  section.replaceChildren();
  add(section,'h3','Наблюдаемый трафик · UTC');
  const controls=add(section,'div',undefined,'actions');
  for(const [key,label] of [['today','Сегодня'],['7d','7 дней'],['30d','30 дней'],['90d','90 дней']]){
   const b=button(controls,label,()=>run(()=>render(key)));b.setAttribute('aria-pressed',String(range===key));
  }
  add(section,'p',trafficState(data.collector)+' · '+date(data.collector.sampledAt),'muted');
  if(!data.totals.intervals)add(section,'p','Нет подтверждённых интервалов. Это не означает нулевой трафик.','muted');
  else{
   add(section,'p','Получено сервером: '+trafficSize(data.totals.rx));
   add(section,'p','Отправлено сервером: '+trafficSize(data.totals.tx));
   add(section,'p','Всего: '+trafficSize((BigInt(data.totals.rx)+BigInt(data.totals.tx)).toString()));
   for(const row of data.rows)add(section,'p',row.day+' · '+row.protocol+' · RX '+trafficSize(row.rx)+' · TX '+trafficSize(row.tx),'muted');
  }
  add(section,'p','Только подтверждённые интервалы; сбросы и пропуски не восстанавливаются. Не для тарификации.','muted');
 };
}
function showTrafficCollector(data){
 const section=add($('content'),'section',undefined,'entry');
 add(section,'h2','TRAFFIC PRO');
 add(section,'p',trafficState(data));
 if(data.sampledAt){
  add(section,'p','Последний сбор: '+date(data.sampledAt));
  add(section,'p','Сопоставлено peer: '+data.matched+' · без привязки: '+data.unmatched);
 }
 add(section,'p','Персональная статистика — в карточке пользователя. Ручные профили без подтверждённой заявки не учитываются.','muted');
}
function accountCard(user){
 const card=add($('content'),'article',undefined,'entry');
 add(card,'h3',user.username+' · '+role(user.role));add(card,'p',user.disabled?'Заблокирован':'Активен',user.disabled?'muted':'good');
 add(card,'p','VPN-ключи: '+user.vpnKeys+' / '+user.vpnKeyLimit+' · '+(user.mfaEnabled?'2FA включена':'2FA выключена'),'muted');
 add(card,'p','Подписка: '+(user.planCode==='none'?'нет':user.planCode==='standard'?'STANDART':String(user.planCode).toUpperCase())+(user.subscriptionLifetime?' · Бессрочно':user.planCode==='none'?'':' · до '+date(user.subscriptionExpiresAt)),'muted');
 add(card,'p','Устройства: '+user.deviceCount+' / '+user.deviceLimit,'muted');
 add(card,'p','Регистрация: '+date(user.createdAt),'muted');
 if(actor?.role==='superadmin'&&actor.mfaEnabled)accountTraffic(card,user);
 if(!manageable(user))return;
 const buttons=add(card,'div',undefined,'actions'),path='/v1/admin/accounts/'+user.id+'/action';
 button(buttons,'VPN-ключи',()=>run(()=>showKeys(user)));
 const act=(name,warning,extra)=>button(buttons,labels[name],()=>openAction(path,name,user.username,warning,extra),name==='block'?'danger':undefined);
 act(user.disabled?'unblock':'block',user.disabled?'Старые ключи не восстановятся.':'Сессии и заявки будут отозваны. Удаление peer зависит от агента.');
 act('revoke_sessions','Сессии входа будут завершены.');
 if(actor.role==='superadmin'){
  if(['pro','premium'].includes(user.planCode))act('set_vpn_limit','Лимит старой схемы VPN-ключей.',{current:user.vpnKeyLimit,used:user.vpnKeys});
  if(!user.disabled)act('grant_subscription','Выдача вручную, не оплата. Дни добавляются к оставшемуся сроку активного тарифа; ключ и устройства сохраняются. Понижение активного тарифа запрещено.',{plan:user.planCode});
  if(user.planCode!=='none')act('cancel_subscription','Доступ будет прекращён. Действующие peer отзываются через агент. Общий ключ и список устройств сохраняются.');
  if(user.role==='user'&&(user.mfaEnabled||actor.adminMfaRequired===false)&&!user.disabled)act('grant_admin','Сессии пользователя будут отозваны.');
  if(user.role==='admin')act('remove_admin','Сессии администратора будут отозваны.');
 }
}
async function showKeys(user){
 if(!manageable(user))return;
 const data=await request('/v1/admin/accounts/'+user.id+'/vpn');
 keyOwner=user;$('keys-panel').hidden=false;$('keys-heading').textContent='VPN-ключи: '+user.username+' · '+data.keys.length+' / '+data.limit;
 const content=$('keys-content');content.replaceChildren();
 if(!data.keys.length)add(content,'p','Нет зарегистрированных ключей.');
 for(const key of data.keys){
  const card=add(content,'article',undefined,'entry');
  add(card,'h3',key.deviceName+' · '+key.serverName);
  add(card,'p',key.protocol+' · '+({pending:'Ожидает',reserved:'IP зарезервирован',provisioned:'Установлен',revoked:'Отозван'}[key.status]||key.status),'muted');
  button(card,'Отозвать ключ',()=>openAction('/v1/admin/accounts/'+user.id+'/action','revoke_vpn_key',key.deviceName,'Сессии аккаунта сохранятся. Фактический отзыв зависит от агента.',{requestId:key.id}),'danger');
 }
}
$('close-keys').addEventListener('click',()=>{keyOwner=null;$('keys-panel').hidden=true;$('keys-content').replaceChildren();});
function nodeCard(node){
 const card=add($('content'),'article',undefined,'entry');
 add(card,'h3',node.name+' · '+node.countryCode+' / '+node.city);
 add(card,'p',node.protocol+' · '+(!node.enabled?'Скрыт':({online:'Интерфейс доступен',offline:'Недоступен',maintenance:'Обслуживание',unknown:'Неизвестно'}[node.health]||node.health)),node.enabled&&node.health==='online'?'good':'muted');
 add(card,'p','Заявки: '+node.requests+' · Ёмкость IP: '+(node.capacity??'—')+' · Установленные peer: '+(node.localPeerCount??'—'));
 add(card,'p','Неподтверждённые отзывы: '+node.pendingRevocations+' · Агент: '+date(node.lastSeenAt),'muted');
 add(card,'p','Приём заявок: '+(node.acceptingRequests?'открыт':'закрыт')+' · Provisioning: '+(node.provisionEnabled?'включён':'выключен'),'muted');
 if(actor.role!=='superadmin')return;
 const buttons=add(card,'div',undefined,'actions'),path='/v1/admin/nodes/'+node.id+'/action';
 const act=(name,warning)=>button(buttons,labels[name],()=>openAction(path,name,node.name,warning),name==='node_disable'?'danger':undefined);
 if(node.tokenRotatedAt)add(card,'p','Последняя смена токена: '+date(node.tokenRotatedAt),'muted');
 if(!node.acceptingRequests&&node.capacity!=null)act('node_rotate_token','Сначала остановите старый агент на узле. Старый токен сразу потеряет доступ к API, но действующие VPN-peer не удаляются этой операцией. Новый токен показывается один раз. После установки нового токена проверьте синхронизацию.');
 if(!node.enabled){act('node_enable','Приём заявок останется закрытым. Старые ключи не восстановятся.');return;}
 if(node.acceptingRequests)act('node_pause','Существующие ключи сохраняются.');
 else if(node.health!=='maintenance')act('node_resume','Открывается приём новых заявок.');
 if(node.health==='maintenance')act('node_end_maintenance','Приём заявок останется закрытым.');
 else act('node_maintenance','Новые заявки приостанавливаются. Существующие peer не удаляются.');
 act('node_disable','Все заявки узла будут удалены, ключи отозваны. Фактическое удаление зависит от агента.');
}
function auditCard(event){
 const card=add($('content'),'article',undefined,'entry');add(card,'h3',labels[event.action]||event.action);
 add(card,'p',event.reason);add(card,'p',date(event.createdAt)+' · Цель: '+event.targetId,'muted');
 if(event.details?.kind)add(card,'p','Подписка: '+event.details.kind+' · '+(event.details.planCode||'—')+(event.details.lifetime?' · Бессрочно':' · до '+date(event.details.expiresAt)),'muted');
 if(event.details?.limit!==undefined)add(card,'p','Лимит: '+event.details.limit,'muted');
 if(event.details?.requestId)add(card,'p','Заявка: '+event.details.requestId,'muted');
}
function hidePromo(){$('promo-secret').value='';$('promo-reveal').hidden=true;}
$('promo-hide').addEventListener('click',hidePromo);
const promoForm=$('promo-form');
promoForm.elements.kind.addEventListener('change',()=>{
 const kind=promoForm.elements.kind.value;
 if(kind==='gift')promoForm.elements.maxUses.value='1';
 if(kind==='trial'){promoForm.elements.planCode.value='standard';promoForm.elements.days.value='7';}
});
promoForm.addEventListener('submit',e=>{
 e.preventDefault();run(async()=>{
  if(actor?.role!=='superadmin'||tab!=='promotions')return;
  const d=new FormData(promoForm),payload={kind:String(d.get('kind')),planCode:String(d.get('planCode')),
   days:Number(d.get('days')),maxUses:Number(d.get('maxUses')),validDays:Number(d.get('validDays')),
   reason:String(d.get('reason')).trim(),currentPassword:String(d.get('password')),...(d.get('otp')?{otp:String(d.get('otp'))}:{})};
  promoForm.reset();hidePromo();
  const result=await request('/v1/admin/promotions','POST',payload);
  // Refresh list first; even if refresh fails, show the one-time issued secret.
  try{await load();}catch{status('Код создан, список не обновился.');}
  if(!actor||tab!=='promotions')return;
  $('promo-secret').value=result.code;$('promo-reveal').hidden=false;status('Код создан. Сохраните его.');
 });
});
function promoCard(item){
 const card=add($('content'),'article',undefined,'entry');
 add(card,'h3',({promo:'Промокод',gift:'Подарок',trial:'Пробный период'}[item.kind]||item.kind)+' · '+item.planCode.toUpperCase());
 add(card,'p',item.days+' дней подписки · Активации '+item.uses+' / '+item.maxUses);
 add(card,'p','Действует до '+date(item.expiresAt),'muted');
 add(card,'p',item.disabled?'Отключён':Date.parse(item.expiresAt)<=Date.now()?'Истёк':item.uses>=item.maxUses?'Исчерпан':'Доступен','muted');
 add(card,'p','ID: '+item.id,'muted');
 if(actor.role==='superadmin'&&!item.disabled)button(card,'Отключить код',()=>openAction('/v1/admin/promotions/'+item.id+'/disable','disable_promotion',item.id,'Будущие активации будут запрещены. Уже выданные подписки не отменяются.'),'danger');
}
function minorUnits(raw){
 const m=/^([0-9]{1,7})(?:[.,]([0-9]{1,2}))?$/.exec(raw.trim());
 if(!m)throw Error('Введите сумму в рублях с точностью до копеек.');
 const n=Number(m[1])*100+Number((m[2]||'').padEnd(2,'0'));
 if(n<1||n>100000000)throw Error('Недопустимая сумма.');
 return n;
}
function money(n){const k=BigInt(n);return (k/100n).toString()+','+(k%100n).toString().padStart(2,'0')+' ₽';}
const priceForm=$('price-form');
priceForm.addEventListener('submit',e=>{
 e.preventDefault();run(async()=>{
  if(actor?.role!=='superadmin'||tab!=='orders')return;
  const d=new FormData(priceForm),payload={planCode:String(d.get('planCode')),days:Number(d.get('days')),amountMinor:minorUnits(String(d.get('amount'))),currency:'RUB',enabled:d.get('enabled')==='true',reason:String(d.get('reason')).trim(),currentPassword:String(d.get('password')),...(d.get('otp')?{otp:String(d.get('otp'))}:{})};
  priceForm.reset();await request('/v1/admin/prices','POST',payload);status('Цена сохранена.');await load();
 });
});
async function loadFinance(data){
 const summary=$('finance-summary');summary.replaceChildren();
 add(summary,'p','Подтверждено заказов: '+data.stats.confirmed+' · Ожидают: '+data.stats.pending);
 add(summary,'p','Вручную подтверждённая сумма: '+money(data.stats.grossMinor)+' (не сверенная банковская выручка)','muted');
 const prices=$('price-list');prices.replaceChildren();add(prices,'h3','Установленные цены');
 for(const item of (await request('/v1/admin/prices')).prices)add(prices,'p',item.planCode.toUpperCase()+' · '+item.days+' дней · '+money(item.amountMinor)+(item.enabled?'':' · скрыта'),'muted');
}
function orderCard(item){
 const card=add($('content'),'article',undefined,'entry');
 add(card,'h3',item.planCode.toUpperCase()+' · '+item.days+' дней · '+money(item.amountMinor));
 add(card,'p',({pending:'Не оплачен',confirmed:'Подтверждён вручную',cancelled:'Отменён',expired:'Истёк'}[item.status]||item.status));
 add(card,'p','Аккаунт: '+(item.username||'Удалён')+' · '+date(item.createdAt),'muted');
 add(card,'p','Заказ: '+item.id,'muted');
 if(item.paymentReference)add(card,'p','Операция: '+item.paymentReference,'muted');
 if(item.status==='pending'&&item.accountId)button(card,'Подтвердить оплату',()=>openAction('/v1/admin/orders/'+item.id+'/confirm','confirm_order',item.id,'Проверьте фактическое поступление '+money(item.amountMinor)+' во внешней платёжной системе. Не используйте фиктивный ID. Подтверждение начислит срок подписки один раз.',{amountMinor:item.amountMinor}));
}
function hideNodeToken(){$('node-secret').value='';$('node-token-reveal').hidden=true;}
$('node-token-hide').addEventListener('click',hideNodeToken);
function showSecurity(data){
 const content=$('content');
 add(content,'p','События за последние '+data.windowMinutes+' минут в текущем процессе API. После перезапуска обнуляются. Отказы не доказывают атаку.','muted');
 const categories={login:'Вход',register:'Регистрация',recover:'Восстановление',refresh:'Сессия',activation:'Активация',device:'VPN-доступ',node:'Узлы',admin:'Администрирование',other:'Другие API'};
 const outcomes={unauthorized:'Не авторизован',forbidden:'Отказ доступа',limited:'Ограничение запросов',invalid:'Некорректный запрос',conflict:'Конфликт',unavailable:'Сервис недоступен'};
 if(!data.totals.length)add(content,'p','Нет зарегистрированных событий.','muted');
 for(const item of data.totals)add(content,'p',(categories[item.category]||item.category)+' · '+(outcomes[item.outcome]||item.outcome)+': '+item.count);
 const authFailures=data.totals.filter(x=>x.category==='login'&&['unauthorized','forbidden','limited'].includes(x.outcome)).reduce((n,x)=>n+x.count,0);
 add(content,'h2','SECURITY WATCH');
 add(content,'p','Отказы / ограничения входа за '+data.windowMinutes+' мин.: '+authFailures);
 if(authFailures>=10)add(content,'p','Повышенное число отказов входа. Проверьте события.','entry');
 add(content,'p','Порог 10 событий — ориентир, не доказательство атаки.','muted');
 add(content,'h2','Последние минутные события');
 for(const item of data.events){
  const card=add(content,'article',undefined,'entry');
  add(card,'p',(categories[item.category]||item.category)+' · '+(outcomes[item.outcome]||item.outcome)+' · '+item.count);
  add(card,'p',date(item.minute),'muted');
 }
 if(data.truncated)add(content,'p','Показаны только последние 120 групп событий.','muted');
}
let monitorRange='24h',monitorLive=true;
function historyChart(parent,history,title,series,percentAxis){
 const section=add(parent,'section',undefined,'entry monitor-chart');
 add(section,'h3',title);
 const points=history.points||[];
 const valid=points.flatMap(p=>series.map(s=>p[s.key])).filter(Number.isFinite);
 if(!valid.length){add(section,'p','Пока нет данных.','muted');return;}
 const top=percentAxis?100:Math.max(1,...valid);
 const end=history.sampledAt,begin=end-history.window;
 const W=640,H=164,L=48,R=12,T=12,B=30;
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
 svg.setAttribute('viewBox','0 0 '+W+' '+H);svg.setAttribute('role','img');svg.setAttribute('aria-label',title);
 section.append(svg);
 const shape=(tag,attrs,text)=>{const n=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,String(v));if(text!==undefined)n.textContent=text;svg.append(n);return n;};
 const x=t=>L+Math.max(0,Math.min(1,(t-begin)/(end-begin)))*(W-L-R);
 const y=v=>T+(1-v/top)*(H-T-B);
 for(const ratio of [0,.5,1]){
  const yy=y(top*ratio);
  shape('line',{x1:L,x2:W-R,y1:yy,y2:yy,class:'chart-grid'});
  shape('text',{x:L-5,y:yy+4,'text-anchor':'end',class:'chart-label'},percentAxis?Math.round(top*ratio)+'%':(top*ratio/1024).toFixed(1));
 }
 for(const s of series){
  let path='',previous=null;
  for(const p of points){
   const v=p[s.key];
   if(!Number.isFinite(v)){previous=null;continue;}
   const xx=x(p.t),yy=y(v);
   path+=(previous!==null&&p.t-previous<=history.step?' L':' M')+xx.toFixed(2)+' '+yy.toFixed(2);
   shape('circle',{cx:xx,cy:yy,r:2,class:s.cls});
   previous=p.t;
  }
  if(path)shape('path',{d:path,fill:'none','stroke-width':2,class:s.cls});
 }
 shape('text',{x:L,y:H-5,class:'chart-label'},new Date(begin*1000).toLocaleString('ru-RU',{day:'numeric',month:'numeric',hour:'2-digit',minute:'2-digit'}));
 shape('text',{x:W-R,y:H-5,'text-anchor':'end',class:'chart-label'},new Date(end*1000).toLocaleString('ru-RU',{day:'numeric',month:'numeric',hour:'2-digit',minute:'2-digit'}));
 add(section,'p',series.map(s=>{const values=points.map(p=>p[s.key]).filter(Number.isFinite);const last=values.at(-1);return s.label+': '+(Number.isFinite(last)?(percentAxis?last.toFixed(1)+'%':(last/1024).toFixed(1)+' КиБ/с'):'—');}).join(' · '),'muted');
}
function showMonitorHistory(history){
 const section=$('monitor-history');if(!section)return;
 section.replaceChildren();
 if(history.state!=='fresh')add(section,'p',history.state==='stale'?'История устарела.':'История пока недоступна.','muted');
 if(!history.points?.length)return;
 add(section,'p','Интервал графика: '+history.step/60+' мин. История накапливается с момента установки; пропуски не заполняются.','muted');
 historyChart(section,history,'CPU',[{key:'cpu',label:'CPU',cls:'chart-a'}],true);
 historyChart(section,history,'Оперативная память',[{key:'ram',label:'RAM',cls:'chart-a'}],true);
 historyChart(section,history,'Диск',[{key:'disk',label:'Диск',cls:'chart-a'}],true);
 historyChart(section,history,'Сеть, КиБ/с',[{key:'rx',label:'Входящий',cls:'chart-a'},{key:'tx',label:'Исходящий',cls:'chart-b'}],false);
}
let opsFilter='all';
const expandedProtocols=new Set();
function showOperations(content,ops){
 const section=add(content,'section',undefined,'entry');
 add(section,'h2','HEALTH CHECK / SERVER CONTROL');
 if(ops?.state!=='fresh'){add(section,'p','Актуальная диагностика недоступна.','muted');return;}
 const labels={ok:'Норма',warning:'Внимание',failed:'Ошибка',unknown:'Неизвестно'};
 const names={api_http:'Локальный HTTP API',ssl_file:'Срок сертификата на диске',backup_age:'Возраст архива',cpu:'CPU',ram:'RAM',disk:'Диск',WireGuard_stats:'WireGuard: чтение статистики',AmneziaWG_stats:'AmneziaWG: чтение статистики'};
 const label=k=>names[k]||k;
 const issue=ops.checks.filter(x=>x.state!=='ok').length;
 add(section,'p','Проверок: '+ops.checks.length+' · требуют внимания / неизвестны: '+issue);
 for(const check of ops.checks)add(section,'p',label(check.name)+' — '+labels[check.state]);
 add(section,'p','Локальная диагностика и статус systemd. Не проверяет сквозной VPN-трафик, внешнюю доступность TLS или доступ с чужого устройства.','muted');
 add(section,'h2','SYSTEM LOGS / ALERT PRO');
 const filter=add(section,'select');filter.setAttribute('aria-label','Фильтр событий');
 for(const [key,name] of [['all','Все события'],['failed','Ошибки'],['warning','Предупреждения'],['unknown','Неизвестно'],['ok','Восстановление']]){
  const option=add(filter,'option',name);option.value=key;
 }
 filter.value=opsFilter;
 const events=add(section,'div');
 const render=()=>{events.replaceChildren();const rows=ops.events.filter(e=>opsFilter==='all'||e.state===opsFilter);
  if(!rows.length)add(events,'p','Нет событий выбранного типа.','muted');
  for(const e of rows)add(events,'p',date(e.at*1000)+' · '+label(e.check)+' · '+labels[e.state]);
 };
 filter.addEventListener('change',()=>{opsFilter=filter.value;render();});render();
 add(section,'p','До 200 переходов состояния за 30 дней; это не полный системный журнал и не внешняя доставка уведомлений.','muted');

}
function showUpdates(data,ops){
 const section=add($('content'),'section',undefined,'entry');
 add(section,'h2','UPDATE CENTER PRO');
 add(section,'p','Работающий образ: '+(data?.installed?.slice(0,12)||'Не маркирован'));
 if(ops?.state==='fresh')add(section,'p','Локальный checkout: '+(ops.revision?.checkout?.slice(0,12)||'—'),'muted');
 if(data?.checkedAt)add(section,'p','Последняя проверка GitHub: '+date(data.checkedAt*1000),'muted');
 if(data?.state!=='available'){
  add(section,'p',data?.state==='stale'?'Данные GitHub устарели.':'Данные GitHub недоступны.','muted');
  add(section,'p','Установка по этим данным не рекомендуется.','muted');return;
 }
 add(section,'p','GitHub main: '+data.head.slice(0,12));
 const relations={identical:'Работающий образ соответствует main',ahead:'В main есть новые коммиты',behind:'Работающий образ опережает main',diverged:'Истории версий разошлись',unknown:'Сравнение версий не подтверждено'};
 add(section,'p',relations[data.relation]||relations.unknown);
 add(section,'h3','Проверки GitHub Actions');
 const labels={success:'Успешно',failed:'Не пройдена',pending:'В процессе',missing:'Нет результата'};
 for(const check of data.checks){
  const row=add(section,'p',check.name+' — '+labels[check.state]);
  if(check.id){const link=add(row,'a',' · Открыть');link.href='https://github.com/mcdimasik31/AbyssCore/actions/runs/'+check.id;link.target='_blank';link.rel='noopener noreferrer';}
 }
 if(data.ready)add(section,'p','Все пять проверок нового SHA прошли. Можно проводить ручную проверку и готовить развёртывание.','good');
 else if(data.relation==='ahead')add(section,'p','Новая версия пока не подтверждена всеми проверками.','muted');
 add(section,'h3','Последний опубликованный релиз');
 add(section,'p',data.latestRelease?data.latestRelease.tag+' · '+date(data.latestRelease.publishedAt):'Стабильный релиз не найден или недоступен.');
 add(section,'p','Релиз GitHub и SHA main — разные источники; совпадение не предполагается.','muted');
 if(data.commits.length){
  add(section,'h3','Изменения (первые 20 коммитов сравнения)');
  for(const commit of data.commits){const row=add(section,'p',commit.sha.slice(0,8)+' · '+commit.title);row.className='muted';}
 }
 const link=add(section,'a','Открыть GitHub');link.href='https://github.com/mcdimasik31/AbyssCore';link.target='_blank';link.rel='noopener noreferrer';
 add(section,'p','Только чтение метаданных. Установка, скачивание исполняемых файлов и автоматическое обновление не выполняются.','muted');
}
function showBackupJobs(data){
 const section=add($('content'),'section',undefined,'entry');
 add(section,'h2','BACKUP PRO — ручное копирование');
 const busyJob=data.active||data.jobs.some(j=>['pending','running'].includes(j.status));
 const cooldown=data.jobs.some(j=>Date.now()-new Date(j.created_at).getTime()<3600000);
 const b=button(section,'Создать резервную копию',()=>openAction('/v1/admin/infrastructure/backup-jobs','create_backup','PostgreSQL','Будет создан локальный архив. Не чаще одного раза в час. Укажите причину и подтвердите пароль и новый код 2FA.'));
 b.disabled=!data.enabled||!actor?.mfaEnabled||busyJob||cooldown;
 if(!data.enabled)add(section,'p','Исполнитель не подключён или его состояние неизвестно.','muted');
 if(cooldown||busyJob)add(section,'p','Операция выполняется либо действует часовой лимит.','muted');
 const labels={pending:'В очереди',running:'Выполняется',succeeded:'Архив создан',failed:'Ошибка или операция не подтверждена',expired:'Заявка истекла'};
 for(const job of data.jobs){
  const row=add(section,'article',undefined,'entry');
  add(row,'p',labels[job.status]||'Неизвестно');
  add(row,'p',date(job.created_at)+' · '+job.reason,'muted');
 }
 add(section,'p','Создание архива не означает проверенное восстановление. Журнал последних 20 заявок.','muted');
}
function showControlJobs(data){
 const section=add($('content'),'section',undefined,'entry');
 add(section,'h2','SERVER CONTROL PRO');
 const actions=[
  ['refresh_metrics','Обновить показатели VPS','Запуск фиксированного сборщика метрик. Не чаще одного раза в 2 минуты.'],
  ['restart_metrics_timer','Перезапустить таймер мониторинга','Перезапуск только таймера мониторинга. VPN, Caddy и база данных не затрагиваются. Не чаще одного раза в 10 минут.'],
  ['verify_backup','Проверить последнюю резервную копию','Изолированное восстановление последнего архива. Возможна нагрузка на RAM и диск. Не чаще одного раза в 6 часов.']
 ];
 const labels=Object.fromEntries(actions.map(([key,label])=>[key,label]));
 for(const [key,label,warning] of actions){
  const b=button(section,label,()=>openAction('/v1/admin/infrastructure/control-jobs',key,'VPS',warning+' Подтвердите пароль и новый код 2FA.'));
  b.disabled=!data.enabled||data.active||data.jobs.some(j=>j.action===key&&Date.now()-new Date(j.created_at).getTime()<(data.cooldowns[key]||0)*1000);
 }
 if(!data.enabled)add(section,'p','Исполнитель недоступен. Проверьте службу через Termius.','muted');
 if(data.active)add(section,'p','Одна из серверных операций уже выполняется или ожидает запуска.','muted');
 add(section,'h3','Журнал управления');
 const statuses={pending:'В очереди',running:'Выполняется',succeeded:'Выполнено',failed:'Ошибка или результат неизвестен',expired:'Заявка истекла'};
 for(const job of data.jobs){
  const row=add(section,'article',undefined,'entry');
  add(row,'p',(labels[job.action]||'Операция')+' — '+(statuses[job.status]||'Неизвестно'));
  add(row,'p',date(job.created_at)+' · '+job.reason,'muted');
  add(row,'p','Начало: '+date(job.started_at)+' · Завершение: '+date(job.finished_at),'muted');
 }
 if(!data.jobs.length)add(section,'p','Операций пока нет.','muted');
 add(section,'p','Успешное выполнение команды не подтверждает сквозной VPN-трафик. Рабочая БД не восстанавливается.','muted');
}
const alertCategories={infrastructure:'Инфраструктура',security:'Безопасность',ssl:'SSL',backup:'Резервные копии',operations:'Операции'};
let alertCategory='all',alertFilter='all';
function setAlertCount(n){
 if(!actor||actor.role!=='superadmin'||!actor.mfaEnabled)return;
 const count=$('alerts-count');count.textContent=n>99?'99+':String(n);count.hidden=!n;
 $('alerts-tab').setAttribute('aria-label','Уведомления, непрочитанных: '+n);
}
async function refreshAlertCount(){
 if(actor?.role!=='superadmin'||!actor.mfaEnabled)return;
 try{const data=await request('/v1/admin/alerts/count');setAlertCount(data.unread);}catch{if(actor){$('alerts-count').hidden=true;$('alerts-tab').setAttribute('aria-label','Уведомления: счётчик недоступен');}}
}
function alertText(e){
 const state={ok:'Восстановлено',warning:'Предупреждение',failed:'Ошибка',unknown:'Состояние неизвестно',succeeded:'Выполнено',expired:'Заявка истекла'};
 const action={create_backup:'Создание архива',refresh_metrics:'Обновление метрик',restart_metrics_timer:'Перезапуск таймера мониторинга',verify_backup:'Проверка восстановления'};
 if(e.kind==='login_failures')return 'Повышенное число отказов входа (10 и более за 60 минут). Это не доказательство атаки.';
 if(e.kind==='backup_created')return 'Создан архив PostgreSQL, контрольная сумма проверена. Восстановление — отдельная проверка.';
 if(e.kind==='monitor')return e.state==='ok'?'Сбор показателей снова доступен':'Снимки мониторинга недоступны или устарели';
 if(e.kind==='job_result')return (action[e.subject]||'Операция')+' — '+(state[e.state]||'Неизвестно');
 const names={api_http:'Локальный API',ssl_file:'Срок сертификата',backup_age:'Возраст резервной копии',cpu:'CPU',ram:'RAM',disk:'Диск'};
 return (names[e.subject]||e.subject)+' — '+(state[e.state]||'Неизвестно');
}
async function showAlertInbox(){
 const category=alertCategory,filter=alertFilter;
 const params=new URLSearchParams({category,filter});
 const data=await request('/v1/admin/alerts?'+params);
 if(!actor||tab!=='alerts')return;
 setAlertCount(data.unread);
 const content=$('content');content.replaceChildren();
 add(content,'h2','ALERT PRO 2.0');
 add(content,'p','Непрочитанных во включённых категориях: '+data.unread);
 const controls=add(content,'div',undefined,'actions');
 for(const [key,label] of [['all','Все'],['unread','Непрочитанные']]){
  const b=button(controls,label,()=>run(async()=>{alertFilter=key;await showAlertInbox();}));
  b.setAttribute('aria-pressed',String(filter===key));
 }
 const categories=add(content,'div',undefined,'actions');
 for(const [key,label] of Object.entries({all:'Все категории',...alertCategories})){
  const b=button(categories,label,()=>run(async()=>{alertCategory=key;await showAlertInbox();}));b.setAttribute('aria-pressed',String(category===key));
 }
 const mark=button(content,'Прочитать все включённые категории',()=>run(async()=>{
  if(!data.latest)return;
  await request('/v1/admin/alerts/read','POST',{through:data.latest});await showAlertInbox();
 }));
 mark.disabled=!data.latest||!data.unread;
 const prefs=add(content,'details',undefined,'entry');add(prefs,'summary','Настройка категорий');
 const fields=[];
 for(const [key,label] of Object.entries(alertCategories)){
  const row=add(prefs,'label',undefined,'alert-pref');
  const input=add(row,'input');input.type='checkbox';input.checked=!data.muted.includes(key);fields.push([key,input]);add(row,'span',label);
 }
 button(prefs,'Сохранить настройки',()=>run(async()=>{
  const muted=fields.filter(([,input])=>!input.checked).map(([key])=>key);
  await request('/v1/admin/alerts/preferences','PUT',{muted});alertCategory='all';await showAlertInbox();
 }));
 add(prefs,'p','Выключенные категории скрываются из списка и счётчика; события сохраняются.','muted');
 const list=add(content,'div');
 const render=page=>{
  for(const e of page.events){
   const row=add(list,'article',undefined,'entry alert-entry');row.dataset.severity=e.severity;
   add(row,'p',(alertCategories[e.category]||e.category)+' · '+({info:'Информация',warning:'Внимание',critical:'Критично',recovery:'Восстановление'}[e.severity]||'Событие'),'muted');
   add(row,'h3',alertText(e));add(row,'p',date(e.event_at),'muted');
   if(!e.read)button(row,'Отметить прочитанным',()=>run(async()=>{
    await request('/v1/admin/alerts/read','POST',{id:e.id});await showAlertInbox();
   }));else add(row,'p','Прочитано','muted');
  }
  if(page.next){
   const more=button(list,'Загрузить ещё',()=>run(async()=>{
    const next=await request('/v1/admin/alerts?'+new URLSearchParams({category,filter,before:page.next}));
    if(!actor||tab!=='alerts'||!list.isConnected)return;
    more.remove();setAlertCount(next.unread);render(next);
   }));
  }
 };
 if(!data.events.length)add(list,'p','Нет уведомлений по выбранному фильтру.','muted');
 render(data);
 add(content,'p','До 2000 событий за 30 дней. Проверка новых событий выполняется сервером; это не внешний push.','muted');
}
function showInfrastructure(data){
 const content=$('content');
 const mib=n=>Number.isFinite(n)?(n/1048576).toFixed(1)+' МиБ':'—';
 add(content,'p','Время работы процесса: '+Math.floor(data.uptimeSeconds/60)+' мин.');
 add(content,'p','Память RSS: '+mib(data.memory.rssBytes)+' · JavaScript heap: '+mib(data.memory.heapUsedBytes));
 add(content,'p','PostgreSQL: '+(data.database.ready?'Готова':'Недоступна'));
 add(content,'p','Соединений: '+(data.database.poolTotal??'—')+' · Свободно: '+(data.database.poolIdle??'—')+' · В очереди: '+(data.database.poolWaiting??'—'));
 add(content,'p','Доверенный прокси: '+(data.proxy.configured?'Настроен (связь не проверена)':'Не настроен'));
 if(data.nodes){
  add(content,'p','Включено узлов: '+data.nodes.enabled+' · Онлайн: '+data.nodes.online+' · Нет свежей связи: '+data.nodes.stale);
 }else add(content,'p','Состояние узлов недоступно.');
 add(content,'p','Снимок текущего процесса. Онлайн означает свежий heartbeat, а не проверку VPN-трафика.','muted');
 const host=data.host;
 add(content,'h2','SERVER PRO 3.0 — VPS');
 const controls=add(content,'div',undefined,'actions');
 for(const [key,label] of [['24h','24 часа'],['7d','7 дней'],['30d','30 дней']]){
  const b=button(controls,label,()=>run(async()=>{monitorRange=key;await load();}));
  b.setAttribute('aria-pressed',String(monitorRange===key));
 }
 const live=button(controls,monitorLive?'Автообновление: вкл.':'Автообновление: выкл.',()=>{monitorLive=!monitorLive;live.textContent=monitorLive?'Автообновление: вкл.':'Автообновление: выкл.';live.setAttribute('aria-pressed',String(monitorLive));});
 live.setAttribute('aria-pressed',String(monitorLive));
 add(content,'div').id='monitor-history';
 if(host?.state!=='fresh'){add(content,'p',host?.state==='stale'?'Данные VPS устарели. Проверьте службу сбора метрик.':'Сбор метрик VPS не подключён.','muted');return;}
 const pct=(n,total)=>Number.isFinite(n)&&Number.isFinite(total)&&total>0?(100*n/total).toFixed(1)+'%':'—';
 const gib=n=>Number.isFinite(n)?(n/1073741824).toFixed(2)+' ГиБ':'—';
 const dt=n=>Number.isFinite(n)?date(n*1000):'—';
 add(content,'p','Обновлено: '+dt(host.sampledAt),'muted');
 const usage=(title,used,total)=>add(content,'p',title+': '+pct(used,total)+' · '+gib(used)+' / '+gib(total));
 add(content,'p','CPU: '+(host.cpuPercent===null?'—':host.cpuPercent.toFixed(1)+'%'));
 const m=host.memory,d=host.disk;
 usage('RAM',m.totalBytes===null||m.availableBytes===null?null:m.totalBytes-m.availableBytes,m.totalBytes);
 usage('Диск /',d.usedBytes,d.totalBytes);
 add(content,'p','Время работы VPS: '+(host.uptimeSeconds===null?'—':Math.floor(host.uptimeSeconds/86400)+' дн. '+Math.floor(host.uptimeSeconds%86400/3600)+' ч.'));
 if(host.network){
  const n=host.network;
  const speed=v=>Number.isFinite(v)?(v/1024).toFixed(1)+' КиБ/с':'—';
  add(content,'p','Сеть '+n.interface+': ↓ '+speed(n.rxBytesPerSecond)+' · ↑ '+speed(n.txBytesPerSecond));
  add(content,'p','Счётчики интерфейса: ↓ '+gib(n.rxBytes)+' · ↑ '+gib(n.txBytes),'muted');
 }
 add(content,'p','SSL действует до: '+dt(host.certificateExpiresAt));
 if(Number.isFinite(host.certificateExpiresAt))add(content,'p','До истечения SSL: '+Math.max(0,Math.floor((host.certificateExpiresAt-Date.now()/1000)/3600))+' ч.');
 add(content,'h3','VPN MONITOR');
 for(const v of host.vpn||[]){
  if(v.state!=='available'){add(content,'p',v.name+' — статистика недоступна.','muted');continue;}
  add(content,'p',v.name+': настроено '+v.peers+' · свежий handshake (3 мин): '+v.recent);
  add(content,'p','Последний handshake: '+dt(v.lastHandshakeAt)+' · RX '+gib(v.rxBytes)+' · TX '+gib(v.txBytes),'muted');
 }
 add(content,'p','Handshake не доказывает текущую активность. Счётчики относятся к текущим peer и могут сбрасываться.','muted');
 add(content,'h3','VPN CLIENTS PRO');
 for(const v of host.vpn||[]){
  if(v.state!=='available')continue;
  const details=add(content,'details',undefined,'entry');
  details.open=expandedProtocols.has(v.name);
  details.addEventListener('toggle',()=>{if(details.open)expandedProtocols.add(v.name);else expandedProtocols.delete(v.name);});
  add(details,'summary',v.name+' — '+(v.clients?.length||0)+' из '+v.peers+' клиентов');
  for(const p of v.clients||[]){
   const row=add(details,'article',undefined,'entry');
   add(row,'p','ID '+p.id);
   add(row,'p','Последний handshake: '+dt(p.lastHandshakeAt));
   add(row,'p','RX '+mib(p.rxBytes)+' · TX '+mib(p.txBytes),'muted');
  }
  if(!v.clients?.length)add(details,'p','Нет доступных записей.','muted');
 }
 add(content,'p','До 50 клиентов на протокол. ID обезличен; счётчики не накопительный учёт и не привязаны к аккаунтам.','muted');
 add(content,'h3','BACKUP CONTROL');
 const b=host.backups;
 if(b?.state==='available'){
  add(content,'p','Локальных архивов: '+b.count+' · '+gib(b.totalBytes));
  for(const row of b.recent)add(content,'p',dt(row.createdAt)+' · '+mib(row.bytes)+' · '+(row.restoreVerifiedAt?'Восстановление проверено '+dt(row.restoreVerifiedAt):'Нет отметки о проверке восстановления'),'muted');
  add(content,'p','Каталог архивов. Наличие файла не означает успешное восстановление.','muted');
 }else add(content,'p','Каталог архивов недоступен.','muted');
 add(content,'p','Последняя проверенная по структуре резервная копия: '+dt(host.lastBackupAt));
 add(content,'h3','Контейнеры');
 const statusNames={running:'Запущен',exited:'Остановлен',unavailable:'Не обнаружен',unknown:'Неизвестно',restarting:'Перезапуск'};
 for(const c of host.containers)add(content,'p',c.name+' · '+(statusNames[c.status]||c.status)+' · '+(c.health==='none'?'нет healthcheck':c.health)+' · рестартов: '+(c.restarts??'—'));
 const alerts={certificate_unknown:'Не удалось определить срок действия SSL',cpu_high:'Высокая нагрузка CPU',memory_low:'Мало доступной RAM',disk_high:'Диск заполнен на 85% или больше',certificate_expiring:'SSL истекает менее чем через сутки',backup_missing_or_old:'Нет свежей резервной копии',core_container_unavailable:'Основной контейнер недоступен'};
 add(content,'h3','Предупреждения');
 for(const a of host.alerts)add(content,'p',alerts[a]||a);
 if(!host.alerts.length)add(content,'p','Нет предупреждений по проверенным показателям.');
 add(content,'p','Статус контейнера не подтверждает доступность VPN-трафика. Скорость — выборка за одну секунду, не тарифный учёт.','muted');
 showOperations(content,data.operations);
}
async function load(more=false){
 if(!actor)return;
 $('heading').textContent=labels[tab];$('search-form').hidden=tab!=='accounts';
 $('promo-tools').hidden=tab!=='promotions'||actor.role!=='superadmin';
 $('alerts-tab').hidden=actor.role!=='superadmin'||!actor.mfaEnabled;
 $('infrastructure-tab').hidden=actor.role!=='superadmin';$('security-tab').hidden=actor.role!=='superadmin';if(!more)hideNodeToken();
 $('finance-tab').hidden=actor.role!=='superadmin';$('finance-tools').hidden=tab!=='orders'||actor.role!=='superadmin';
 if(!more){priceForm.reset();$('finance-summary').replaceChildren();$('price-list').replaceChildren();}
 if(!more){hidePromo();promoForm.reset();}
 for(const b of document.querySelectorAll('nav button'))b.setAttribute('aria-current',b.dataset.tab===tab?'page':'false');
 if(!more){cursor=null;$('content').replaceChildren();$('keys-panel').hidden=true;$('keys-content').replaceChildren();keyOwner=null;}
 $('more').hidden=true;
 if(tab==='alerts'){await showAlertInbox();return;}
 if(tab==='overview'){showOverview(await request('/v1/admin/overview'));return;}
 if(tab==='infrastructure'){const infra=await request('/v1/admin/infrastructure');if(!actor||tab!=='infrastructure')return;showInfrastructure(infra);showUpdates(infra.updates,infra.operations);if(actor&&tab==='infrastructure')showMonitorHistory(await request('/v1/admin/infrastructure/history?range='+monitorRange));if(actor?.mfaEnabled&&tab==='infrastructure'){showBackupJobs(await request('/v1/admin/infrastructure/backup-jobs'));if(actor?.mfaEnabled)showControlJobs(await request('/v1/admin/infrastructure/control-jobs'));}if(actor?.mfaEnabled&&tab==='infrastructure')showTrafficCollector(await request('/v1/admin/infrastructure/traffic'));return;}
 if(tab==='security'){showSecurity(await request('/v1/admin/security'));return;}
 if(tab==='audit'){for(const event of (await request('/v1/admin/audit')).events)auditCard(event);return;}
 const params=new URLSearchParams();
 if(tab==='accounts')params.set('q',$('search-form').elements.q.value.trim());
 if(more&&cursor)params.set('after',cursor);
 const data=await request('/v1/admin/'+tab+'?'+params.toString());
 if(tab==='orders'&&!more)await loadFinance(data);
 const items=tab==='accounts'?data.accounts:tab==='promotions'?data.promotions:tab==='orders'?data.orders:data.nodes;
 if(!items.length&&!more)add($('content'),'p','Нет записей.','muted');
 for(const row of items)(tab==='accounts'?accountCard:tab==='promotions'?promoCard:tab==='orders'?orderCard:nodeCard)(row);
 cursor=data.next;$('more').hidden=!cursor;
}
document.querySelectorAll('nav button').forEach(b=>b.addEventListener('click',()=>run(async()=>{tab=b.dataset.tab;await load();})));
$('reload').addEventListener('click',()=>run(()=>load()));
$('more').addEventListener('click',()=>run(()=>load(true)));
$('search-form').addEventListener('submit',e=>{e.preventDefault();run(()=>load());});

setInterval(()=>{if(actor?.role==='superadmin'&&token&&tab==='infrastructure'&&monitorLive&&!document.hidden&&!busy&&!$('action-dialog').open)run(()=>load());},30000);

setInterval(()=>{if(actor?.role==='superadmin'&&actor.mfaEnabled&&token&&!document.hidden&&!busy&&!$('action-dialog').open)run(()=>refreshAlertCount());},30000);

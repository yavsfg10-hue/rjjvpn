'use strict';
const bytes = n => { const units=['Б','КиБ','МиБ','ГиБ','ТиБ']; let i=0; while(n>=1024&&i<units.length-1){n/=1024;i++} return `${n.toFixed(i?1:0)} ${units[i]}`; };
const cell = (row, value, cls='') => { const td=document.createElement('td'); td.textContent=value; td.className=cls; row.append(td); };
let latest=null;
let lastActivitySent=0, activityInFlight=false;
async function noteActivity(event){
  if(!event.isTrusted || activityInFlight || Date.now()-lastActivitySent<20000) return;
  activityInFlight=true;lastActivitySent=Date.now();
  try{
    const csrfResponse=await fetch('/api/csrf',{cache:'no-store'});
    if(csrfResponse.redirected){location.assign('/login');return}
    if(!csrfResponse.ok) return;
    const {csrf}=await csrfResponse.json();
    const response=await fetch('/api/activity',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf})});
    if(response.redirected || response.status===401)location.assign('/login');
  }catch(error){lastActivitySent=0}finally{activityInFlight=false}
}
for(const eventName of ['pointerdown','keydown','scroll','touchstart']) document.addEventListener(eventName,noteActivity,{passive:true});

const logoutButton=document.createElement('button');logoutButton.type='button';logoutButton.textContent='Выйти';logoutButton.setAttribute('aria-label','Выйти из панели');
logoutButton.addEventListener('click',async()=>{
  logoutButton.disabled=true;
  try{
    const response=await fetch('/api/csrf',{cache:'no-store'});
    if(response.redirected){location.assign('/login');return}
    if(!response.ok)throw Error();
    const {csrf}=await response.json();
    const result=await fetch('/api/logout',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf})});
    if(!result.ok&&!result.redirected)throw Error();
    location.assign('/login');
  }catch(error){logoutButton.disabled=false;document.getElementById('error').textContent='Не удалось выйти. Проверьте соединение и повторите.'}
});
document.querySelector('header').append(logoutButton);
let deletionAvailable=false;
let switchingAvailable=false;
let pauseStateKnown=false;
const switchInFlight=new Set();
const switchStyles=document.createElement('style');switchStyles.textContent='.client-switch input{appearance:none;width:38px;height:22px;margin:0;border-radius:99px;background:#536174;position:relative;cursor:pointer;vertical-align:middle}.client-switch input:checked{background:#3a80ff}.client-switch input::after{content:"";position:absolute;top:3px;left:3px;width:16px;height:16px;border-radius:50%;background:white;transition:transform .15s}.client-switch input:checked::after{transform:translateX(16px)}.client-switch input:disabled{opacity:.5;cursor:not-allowed}.client-switch input:focus-visible{outline:2px solid white;outline-offset:2px}';document.head.append(switchStyles);
const onlineCounter=document.getElementById('active');
const onlineLabel=onlineCounter.parentElement.querySelector('.label');
onlineLabel.textContent='В сети ≈ (устройства)';
onlineLabel.title='Устройства с handshake за последние 3 минуты. Это приблизительная оценка, а не гарантия подключения.';
let staffData=null;
const staffSection=document.createElement('section');staffSection.className='panel';staffSection.id='staff';
const staffTitle=document.createElement('h2');staffTitle.textContent='Сотрудники';
const staffHint=document.createElement('p');staffHint.className='muted notice';staffHint.textContent='Добавьте сотрудника и привяжите к нему одно или несколько существующих устройств. Доступ к VPN при этом не меняется.';
const staffForm=document.createElement('form');staffForm.className='controls';
const staffName=document.createElement('input');staffName.name='name';staffName.required=true;staffName.maxLength=80;staffName.placeholder='Имя сотрудника';staffName.setAttribute('aria-label','Имя сотрудника');
const staffAdd=document.createElement('button');staffAdd.type='submit';staffAdd.textContent='Добавить сотрудника';staffForm.append(staffName,staffAdd);
const staffMessage=document.createElement('p');staffMessage.className='notice';staffMessage.setAttribute('role','status');
const staffList=document.createElement('div');staffList.className='notice';staffList.textContent='Загрузка…';
staffSection.append(staffTitle,staffHint,staffForm,staffMessage,staffList);document.getElementById('clients').before(staffSection);
const staffLink=document.createElement('a');staffLink.href='#staff';staffLink.textContent='Сотрудники';document.querySelector('nav').append(staffLink);
const staffTitleFor=id=>staffData?.staff.find(person=>person.id===id)?.name||'';
async function staffPost(action,values){
  const csrfResponse=await fetch('/api/csrf',{cache:'no-store'});if(!csrfResponse.ok)throw Error('Сессия истекла');
  const {csrf}=await csrfResponse.json(),body=new URLSearchParams(values);body.set('csrf',csrf);
  const response=await fetch('/api/staff/'+action,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});
  if(!response.ok)throw Error((await response.text())||'Операция не выполнена');return response.json();
}
async function refreshStaff(){
  try{
    const response=await fetch('/api/staff',{cache:'no-store'});if(!response.ok)throw Error();staffData=await response.json();staffList.replaceChildren();
    if(!staffData.staff.length)staffList.textContent='Сотрудников пока нет.';
    for(const person of staffData.staff){
      const row=document.createElement('div');row.className='controls';
      const label=document.createElement('strong');const count=Object.values(staffData.devices).filter(id=>id===person.id).length;label.textContent=`${person.name} · устройств: ${count}`;
      const rename=document.createElement('button');rename.type='button';rename.textContent='Переименовать';
      rename.addEventListener('click',async()=>{const name=prompt('Новое имя сотрудника',person.name);if(name===null||name.trim()===person.name)return;rename.disabled=true;try{await staffPost('rename',{id:person.id,name});staffMessage.textContent='Имя обновлено';await refreshStaff()}catch(error){staffMessage.textContent=error.message}finally{rename.disabled=false}});
      const remove=document.createElement('button');remove.type='button';remove.textContent='Удалить сотрудника';remove.disabled=count>0;
      if(count)remove.title='Сначала отвяжите все устройства';
      remove.addEventListener('click',async()=>{if(!confirm(`Удалить сотрудника «${person.name}»? VPN-устройства не удаляются.`))return;remove.disabled=true;try{await staffPost('delete',{id:person.id});staffMessage.textContent='Сотрудник удалён';await refreshStaff()}catch(error){staffMessage.textContent=error.message;remove.disabled=false}});
      row.append(label,rename,remove);staffList.append(row);
    }
    staffAdd.disabled=false;if(latest)renderUsers(latest);
  }catch(error){staffData=null;staffAdd.disabled=true;staffList.textContent='Не удалось загрузить сотрудников';if(latest)renderUsers(latest)}
}
staffAdd.disabled=true;
staffForm.addEventListener('submit',async event=>{event.preventDefault();staffAdd.disabled=true;staffMessage.textContent='';try{await staffPost('create',{name:staffName.value});staffForm.reset();staffMessage.textContent='Сотрудник добавлен';await refreshStaff()}catch(error){staffMessage.textContent=error.message;staffAdd.disabled=false}});
const stats=document.createElement('section'); stats.className='panel'; stats.id='statistics';
const statsTitle=document.createElement('h2'); statsTitle.textContent='Статистика с начала наблюдения';
const statsText=document.createElement('p'); statsText.className='muted notice'; statsText.textContent='Загрузка…';
const chart=document.createElementNS('http://www.w3.org/2000/svg','svg'); chart.setAttribute('viewBox','0 0 600 110'); chart.setAttribute('role','img'); chart.setAttribute('aria-label','Суммарная скорость трафика за последние 30 минут'); chart.style.cssText='width:100%;max-height:150px';
stats.append(statsTitle,statsText,chart); document.getElementById('server').before(stats);
const statsLink=document.createElement('a'); statsLink.href='#statistics'; statsLink.textContent='Статистика'; document.querySelector('nav').append(statsLink);
const vkSection=document.createElement('section');vkSection.className='panel';vkSection.id='vk-notifications';
const vkHeading=document.createElement('h2');vkHeading.textContent='Уведомления VK';
const vkHelp=document.createElement('p');vkHelp.className='muted notice';vkHelp.textContent='Доступна проверка получения метрик зарубежного VPS. Для обнаружения отказа российского сервера нужен внешний монитор.';
const vkForm=document.createElement('form');vkForm.className='controls';
const vkToken=document.createElement('input');vkToken.type='password';vkToken.autocomplete='new-password';vkToken.placeholder='Токен сообщества VK';vkToken.setAttribute('aria-label','Токен сообщества VK');vkToken.maxLength=4096;
const vkPeer=document.createElement('input');vkPeer.type='text';vkPeer.inputMode='numeric';vkPeer.placeholder='peer_id получателя';vkPeer.setAttribute('aria-label','peer_id получателя');vkPeer.maxLength=20;
const vkEnabledLabel=document.createElement('label');vkEnabledLabel.style.cssText='display:inline-flex;align-items:center;gap:8px';const vkEnabled=document.createElement('input');vkEnabled.type='checkbox';vkEnabled.setAttribute('aria-label','Включить уведомления VK');vkEnabledLabel.append(vkEnabled,document.createTextNode('Включены'));
const vkSave=document.createElement('button');vkSave.type='submit';vkSave.textContent='Сохранить';vkForm.append(vkToken,vkPeer,vkEnabledLabel,vkSave);
const vkActions=document.createElement('div');vkActions.className='controls';const vkConnect=document.createElement('button');vkConnect.type='button';vkConnect.textContent='Проверить подключение';const vkTest=document.createElement('button');vkTest.type='button';vkTest.textContent='Отправить тестовое сообщение';vkActions.append(vkConnect,vkTest);
const vkMessage=document.createElement('p');vkMessage.className='notice';vkMessage.setAttribute('role','status');const vkSummary=document.createElement('p');vkSummary.className='muted notice';vkSummary.textContent='Загрузка…';
const vkLogTitle=document.createElement('h3');vkLogTitle.textContent='Последние результаты';const vkLog=document.createElement('div');vkLog.className='muted notice';
vkSection.append(vkHeading,vkHelp,vkForm,vkActions,vkMessage,vkSummary,vkLogTitle,vkLog);document.getElementById('server').after(vkSection);
let vkDirty=false;vkForm.addEventListener('input',()=>{vkDirty=true});
async function vkPost(path,fields={}){
 const csrfResponse=await fetch('/api/csrf',{cache:'no-store'});if(csrfResponse.redirected||!csrfResponse.ok)throw Error('Сессия истекла');
 const {csrf}=await csrfResponse.json(),body=new URLSearchParams({...fields,csrf});
 const response=await fetch(path,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});
 if(response.redirected)throw Error('Сессия истекла');if(!response.ok)throw Error(await response.text());return response.json();
}
async function refreshVk(){
 try{const response=await fetch('/api/vk/status',{cache:'no-store'});if(response.redirected||!response.ok)throw Error();const data=await response.json();
  if(!vkDirty){vkPeer.value=data.peer_id||'';vkEnabled.checked=data.enabled;vkToken.placeholder=data.token_configured?'Токен сохранён; оставьте пустым, чтобы не менять':'Токен сообщества VK'}
  vkSummary.textContent=`${data.enabled?'Уведомления включены':'Уведомления выключены'} · Последняя успешная отправка: ${data.last_success||'нет'} · Ожидают обработки: ${data.pending}. Последняя ошибка: ${data.last_error?data.last_error.time+' — '+data.last_error.message:'нет'}`;
  vkLog.replaceChildren();if(!data.log.length){vkLog.textContent='Результатов пока нет.';return}
  const names={alarm:'Авария метрик FI',recovery:'Восстановление метрик FI',test:'Тестовое сообщение',connect:'Проверка подключения'};
  for(const item of data.log){const row=document.createElement('div');row.textContent=`${item.time} · ${names[item.kind]||'Операция'} · ${item.outcome==='ok'?'успешно':'ошибка'}${item.error?' — '+item.error:''}`;vkLog.append(row)}
 }catch(error){vkSummary.textContent='Не удалось получить состояние уведомлений.'}
}
vkForm.addEventListener('submit',async event=>{event.preventDefault();vkSave.disabled=true;vkMessage.textContent='';try{await vkPost('/api/vk/settings',{token:vkToken.value,peer_id:vkPeer.value,enabled:vkEnabled.checked?'1':'0'});vkToken.value='';vkDirty=false;vkMessage.textContent='Настройки сохранены.';await refreshVk()}catch(error){vkMessage.textContent=error.message||'Не удалось сохранить настройки.'}finally{vkSave.disabled=false}});
async function vkAction(path,button){button.disabled=true;try{await vkPost(path);vkMessage.textContent='Запрос поставлен в очередь; результат появится ниже.';await refreshVk()}catch(error){vkMessage.textContent=error.message||'Не удалось выполнить запрос.'}finally{button.disabled=false}}
vkConnect.addEventListener('click',()=>vkAction('/api/vk/connect',vkConnect));vkTest.addEventListener('click',()=>vkAction('/api/vk/test',vkTest));
refreshVk();setInterval(refreshVk,15000);
const auditSection=document.createElement('section');auditSection.className='panel';auditSection.id='audit';const auditTitle=document.createElement('h2');auditTitle.textContent='Журнал доступа';const auditItems=document.createElement('div');auditItems.className='notice muted';auditItems.textContent='Загрузка…';auditSection.append(auditTitle,auditItems);document.getElementById('server').after(auditSection);
const auditLink=document.createElement('a');auditLink.href='#audit';auditLink.textContent='Журнал';document.querySelector('nav').append(auditLink);
async function refreshAudit(){try{const response=await fetch('/api/audit',{cache:'no-store'});if(!response.ok)throw Error();const items=await response.json();auditItems.replaceChildren();const names={login:'Вход',password:'Проверка пароля',start:'Настройка 2FA',confirm:'Включение 2FA',disable:'Отключение 2FA'};for(const item of items){const line=document.createElement('p');line.textContent=`${new Date(item.at*1000).toLocaleString('ru-RU')} · ${names[item.action]||'Проверка доступа'} · ${item.source} · ${item.success?'успешно':'отклонено'}`;auditItems.append(line)}if(!items.length)auditItems.textContent='Событий пока нет'}catch{auditItems.textContent='Не удалось получить журнал'}}
const settings=document.createElement('section'); settings.className='panel'; settings.id='settings'; const settingsTitle=document.createElement('h2'); settingsTitle.textContent='Настройки доступа';
const passwordForm=document.createElement('form'); passwordForm.className='controls'; const passwordFields=[];
for(const [name,placeholder,autocomplete] of [['old','Текущий пароль','current-password'],['new','Новый пароль — от 12 символов','new-password'],['confirm','Повторите новый пароль','new-password']]){const input=document.createElement('input');input.type='password';input.name=name;input.placeholder=placeholder;input.autocomplete=autocomplete;input.required=true;input.setAttribute('aria-label',placeholder);passwordForm.append(input);passwordFields.push(input)}
const changeButton=document.createElement('button');changeButton.type='submit';changeButton.textContent='Изменить пароль';passwordForm.append(changeButton);const passwordMessage=document.createElement('p');passwordMessage.className='notice';passwordMessage.setAttribute('role','status');settings.append(settingsTitle,passwordForm,passwordMessage);document.getElementById('server').after(settings);
const settingsLink=document.createElement('a');settingsLink.href='#settings';settingsLink.textContent='Настройки';document.querySelector('nav').append(settingsLink);
async function setupCreateForm(){
  try{const statusResponse=await fetch('/api/manager/status',{cache:'no-store'});if(!statusResponse.ok)return;const managerStatus=await statusResponse.json();deletionAvailable=managerStatus.can_delete===true;switchingAvailable=managerStatus.can_switch===true;if(latest)renderUsers(latest);if(managerStatus.enabled!==true)return;
    const section=document.createElement('section');section.className='panel';const title=document.createElement('h2');title.textContent='Создать клиента';const form=document.createElement('form');form.className='controls';
    const name=input('name','Имя клиента (латиница)');name.maxLength=32;name.pattern='[A-Za-z][A-Za-z0-9_-]{0,31}';name.title='Начните с латинской буквы; используйте латинские буквы, цифры, _ и - (до 32 символов).';
    form.append(name);submit(form,'Создать');const hint=document.createElement('p');hint.className='muted notice';hint.textContent='Укажите техническое имя латиницей: первая буква, затем буквы, цифры, _ или -. Имя сотрудника можно назначить в таблице устройств.';const message=document.createElement('p');message.className='notice';message.setAttribute('role','status');section.append(title,hint,form,message);document.getElementById('clients').before(section);
    form.addEventListener('submit',async event=>{event.preventDefault();message.textContent='';const button=form.querySelector('button');button.disabled=true;try{const csrfResponse=await fetch('/api/csrf',{cache:'no-store'});if(!csrfResponse.ok)throw Error('Сессия истекла');const {csrf}=await csrfResponse.json();const body=new URLSearchParams(new FormData(form));const gb=body.get('limit_gb');body.delete('limit_gb');if(gb){const value=Math.round(Number(gb)*1024**3);if(!Number.isSafeInteger(value)||value<=0)throw Error('Неверный лимит');body.set('traffic_limit',String(value))}body.set('csrf',csrf);const response=await fetch('/api/users/create',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});if(!response.ok)throw Error(await response.text());const user=await response.json();message.textContent=`Клиент создан: ${user.address}`;form.reset();await refresh()}catch(error){message.textContent=error.message||'Не удалось создать клиента'}finally{button.disabled=false}});
  }catch{}
}
passwordForm.addEventListener('submit',async event=>{event.preventDefault();changeButton.disabled=true;passwordMessage.textContent='';try{const csrfResponse=await fetch('/api/csrf',{cache:'no-store'});if(!csrfResponse.ok)throw Error('Сессия истекла');const {csrf}=await csrfResponse.json();const body=new URLSearchParams(new FormData(passwordForm));body.set('csrf',csrf);const result=await fetch('/api/password',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});const message=await result.text();if(!result.ok)throw Error(message);passwordFields.forEach(field=>field.value='');location.href='/login'}catch(error){passwordMessage.textContent=error.message||'Не удалось изменить пароль'}finally{changeButton.disabled=false}});
const mfaTitle=document.createElement('h2');mfaTitle.textContent='Двухфакторная защита';const mfaState=document.createElement('p');mfaState.className='muted notice';const mfaFeedback=document.createElement('p');mfaFeedback.className='notice';mfaFeedback.setAttribute('role','status');
const setup=document.createElement('form'), confirmMfa=document.createElement('form'), disableMfa=document.createElement('form');for(const f of [setup,confirmMfa,disableMfa])f.className='controls';
function input(name,placeholder,type='text'){const item=document.createElement('input');item.name=name;item.placeholder=placeholder;item.setAttribute('aria-label',placeholder);item.type=type;item.required=true;if(name==='code'){item.inputMode='numeric';item.maxLength=6;item.autocomplete='one-time-code'}return item}
function submit(form,label){const button=document.createElement('button');button.type='submit';button.textContent=label;form.append(button)}
setup.append(input('password','Текущий пароль','password'));submit(setup,'Настроить 2FA');confirmMfa.append(input('code','Код из приложения'));submit(confirmMfa,'Включить 2FA');disableMfa.append(input('password','Текущий пароль','password'),input('code','Код из приложения'));submit(disableMfa,'Отключить 2FA');
const enrollment=document.createElement('div');enrollment.hidden=true;const mfaQr=document.createElement('img');mfaQr.alt='QR для приложения аутентификации';mfaQr.style.cssText='width:200px;max-width:100%;background:white;padding:12px';const mfaSecret=document.createElement('p');mfaSecret.className='notice';enrollment.append(mfaQr,mfaSecret,confirmMfa);settings.append(mfaTitle,mfaState,setup,enrollment,disableMfa,mfaFeedback);
async function mfaPost(path,form){const response=await fetch('/api/csrf',{cache:'no-store'});if(!response.ok)throw Error('Сессия истекла');const {csrf}=await response.json();const body=new URLSearchParams(new FormData(form));body.set('csrf',csrf);const result=await fetch(path,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});if(!result.ok)throw Error(await result.text());return result.json()}
async function mfaRefresh(){try{const response=await fetch('/api/mfa/status',{cache:'no-store'});if(!response.ok)throw Error();const status=await response.json();mfaState.textContent=status.enabled?'2FA включена':'2FA выключена';setup.hidden=status.enabled;disableMfa.hidden=!status.enabled;if(status.enabled)enrollment.hidden=true}catch{mfaState.textContent='Не удалось получить состояние 2FA'}}
setup.addEventListener('submit',async e=>{e.preventDefault();mfaFeedback.textContent='';try{const data=await mfaPost('/api/mfa/start',setup);setup.reset();mfaSecret.textContent='Ключ для ручного ввода: '+data.secret;mfaQr.src='/api/mfa/qr';enrollment.hidden=false;mfaFeedback.textContent='Добавьте ключ в приложение и введите его код. После включения дождитесь следующего кода для входа.'}catch(err){mfaFeedback.textContent=err.message}});
confirmMfa.addEventListener('submit',async e=>{e.preventDefault();mfaFeedback.textContent='';try{await mfaPost('/api/mfa/confirm',confirmMfa);location.href='/login'}catch(err){mfaFeedback.textContent=err.message}});
disableMfa.addEventListener('submit',async e=>{e.preventDefault();mfaFeedback.textContent='';try{await mfaPost('/api/mfa/disable',disableMfa);location.href='/login'}catch(err){mfaFeedback.textContent=err.message}});mfaRefresh();
const actionsHeader=document.createElement('th'); actionsHeader.textContent='Конфигурация'; document.querySelector('thead tr').append(actionsHeader);
const dialog=document.createElement('dialog'); dialog.style.cssText='border:1px solid #445675;border-radius:16px;background:#101a2a;color:white;max-width:min(90vw,400px);padding:20px';
const qrTitle=document.createElement('h2'); qrTitle.textContent='QR конфигурации'; const qrImage=document.createElement('img'); qrImage.alt='QR-код конфигурации'; qrImage.style.cssText='display:block;width:100%;background:white;padding:12px';
const qrSave=document.createElement('a'); qrSave.textContent='Скачать PNG'; qrSave.download='rjjvpn-qr.png'; qrSave.style.cssText='display:inline-block;color:#9cbbff;margin:15px 20px 0 0';
const close=document.createElement('button'); close.textContent='Закрыть'; close.addEventListener('click',()=>dialog.close()); dialog.addEventListener('close',()=>{qrImage.removeAttribute('src');qrSave.removeAttribute('href')}); dialog.append(qrTitle,qrImage,qrSave,close); document.body.append(dialog);
const usersPageSize=20;
let usersVisible=usersPageSize;
const usersPagination=document.createElement('div');usersPagination.className='controls';usersPagination.setAttribute('aria-label','Показать пользователей');
const usersCount=document.createElement('span');usersCount.className='muted notice';usersCount.setAttribute('aria-live','polite');
const usersMore=document.createElement('button');usersMore.type='button';usersMore.textContent='Показать ещё 20';usersMore.addEventListener('click',()=>{usersVisible+=usersPageSize;if(latest)renderUsers(latest)});
const usersCollapse=document.createElement('button');usersCollapse.type='button';usersCollapse.textContent='Свернуть';usersCollapse.addEventListener('click',()=>{usersVisible=usersPageSize;if(latest)renderUsers(latest)});
const pauseNotice=document.createElement('p');pauseNotice.className='notice';pauseNotice.setAttribute('role','status');usersPagination.append(usersCount,usersMore,usersCollapse);document.querySelector('#clients .tablewrap').after(usersPagination);usersPagination.after(pauseNotice);
function renderUsers(users){
    const query=document.getElementById('search').value.toLocaleLowerCase(), filter=document.getElementById('filter').value, sort=document.getElementById('sort').value;
    const shown=users.filter(u=>(u.name+' '+u.ip+' '+staffTitleFor(staffData?.devices[u.key])).toLocaleLowerCase().includes(query)&&(filter==='all'||(filter==='active')===u.active));
    shown.sort((a,b)=>sort==='traffic'?(b.from_client+b.to_client)-(a.from_client+a.to_client):sort==='handshake'?b.handshake-a.handshake:a.name.localeCompare(b.name,'ru'));
    const tbody=document.getElementById('users'); tbody.replaceChildren();
    for(const user of shown.slice(0,usersVisible)){const row=document.createElement('tr'); const identity=document.createElement('td');const clientName=document.createElement('span');clientName.textContent=user.name;identity.append(clientName);if(staffData){const select=document.createElement('select');select.setAttribute('aria-label','Сотрудник для '+user.name);select.style.cssText='display:block;max-width:180px;margin-top:6px';const none=document.createElement('option');none.value='';none.textContent='Без сотрудника';select.append(none);for(const person of staffData.staff){const option=document.createElement('option');option.value=person.id;option.textContent=person.name;select.append(option)}select.value=staffData.devices[user.key]||'';select.addEventListener('change',async()=>{select.disabled=true;try{await staffPost('assign',{key:user.key,id:select.value});staffMessage.textContent='Привязка устройства обновлена';await refreshStaff()}catch(error){staffMessage.textContent=error.message;select.value=staffData?.devices[user.key]||''}finally{select.disabled=false}});identity.append(select)}row.append(identity); cell(row,user.ip); cell(row,user.paused?'Приостановлен':user.active?'Недавно активен':'Неактивен',user.active&&!user.paused?'status':'idle'); cell(row,user.handshake?new Date(user.handshake*1000).toLocaleString('ru-RU'):'Никогда'); cell(row,bytes(user.from_client)); cell(row,bytes(user.to_client)); const action=document.createElement('td'); if(user.config_available){const query='?'+new URLSearchParams({key:user.key}), button=document.createElement('button'), download=document.createElement('a');button.textContent='QR';button.addEventListener('click',()=>{qrImage.src='/api/qr'+query;qrSave.href='/api/qr'+query;dialog.showModal()});download.textContent=' .conf';download.href='/api/config'+query;download.style.color='#9cbbff';action.append(button,download)}else action.textContent='Конфигурация недоступна. Проверьте наличие действующего профиля на сервере.';if(switchingAvailable&&user.config_available){const label=document.createElement('label');label.className='client-switch';label.style.cssText='display:inline-flex;align-items:center;gap:6px;margin-left:10px';const toggle=document.createElement('input');toggle.type='checkbox';toggle.checked=!user.paused;toggle.disabled=!pauseStateKnown||switchInFlight.has(user.key);toggle.setAttribute('aria-label','Доступ VPN: '+user.name);label.append(toggle,document.createTextNode('Доступ'));toggle.addEventListener('change',async()=>{const desired=toggle.checked?'resume':'pause';if(desired==='pause'&&!confirm(`Приостановить VPN для «${user.name}»? Если это ваше устройство, доступ к панели через него тоже прервётся.`)){toggle.checked=true;return}toggle.disabled=true;switchInFlight.add(user.key);try{const csrfResponse=await fetch('/api/csrf',{cache:'no-store'});if(!csrfResponse.ok||csrfResponse.redirected)throw Error('Сессия истекла');const {csrf}=await csrfResponse.json();const body=new URLSearchParams({key:user.key,action:desired,csrf});const response=await fetch('/api/users/switch',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});if(!response.ok||response.redirected)throw Error('Переключение не подтверждено. Проверьте состояние перед повтором.');const data=await response.json();if(data.ok!==true)throw Error('Переключение не подтверждено.');staffMessage.textContent=desired==='pause'?'Доступ приостановлен':'Доступ включён';await refresh()}catch(error){toggle.checked=!toggle.checked;staffMessage.textContent=error.message}finally{switchInFlight.delete(user.key);toggle.disabled=!pauseStateKnown}});action.append(label)}if(deletionAvailable&&user.removable&&!user.paused){const remove=document.createElement('button');remove.type='button';remove.textContent='Удалить';remove.style.marginLeft='8px';remove.addEventListener('click',async()=>{if(!confirm(`Удалить VPN-устройство «${user.name}» (${user.ip})? Оно потеряет доступ к VPN.`))return;remove.disabled=true;try{const csrfResponse=await fetch('/api/csrf',{cache:'no-store'});if(!csrfResponse.ok)throw Error('Сессия истекла');const {csrf}=await csrfResponse.json();const body=new URLSearchParams({key:user.key,csrf});const response=await fetch('/api/users/delete',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});if(!response.ok)throw Error(await response.text());const result=await response.json();if(result.ok!==true)throw Error('Удаление не подтверждено');staffMessage.textContent='Устройство удалено';await refresh();await refreshStaff()}catch(error){staffMessage.textContent=error.message||'Удаление не подтверждено';remove.disabled=false}});action.append(remove)}row.append(action);tbody.append(row)}
    if(!shown.length){const row=document.createElement('tr');cell(row,'Нет подходящих клиентов');tbody.append(row)}
    usersCount.textContent=`Показано ${Math.min(shown.length,usersVisible)} из ${shown.length}`;usersMore.hidden=shown.length<=usersVisible;usersCollapse.hidden=usersVisible<=usersPageSize;
}
for(const id of ['search','filter','sort']) document.getElementById(id).addEventListener('input',()=>{usersVisible=usersPageSize;if(latest)renderUsers(latest)});
const metricHistory={ru:{},fi:{}};
const serverPanel=document.getElementById('server');
const metricsStyle=document.createElement('style');
metricsStyle.textContent=`.metrics-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}.metric{background:#202329;border:1px solid #ffffff1a;border-radius:12px;padding:16px;min-width:0}.metric-label{color:#abb4c1;font-size:12px}.metric-value{font-size:28px;font-weight:700;margin:9px 0 3px}.metric-detail,.metric-summary{font-size:11px;color:#a4afbf;min-height:18px}.metric-summary{display:flex;justify-content:space-between;margin-top:8px}.metric svg{width:100%;height:48px;margin-top:6px;display:block}.metrics-title{margin:22px 0 12px}.metrics-note{font-size:12px;color:#9aabc3}@media(max-width:800px){.metrics-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}`;
document.head.append(metricsStyle);
const metricsRoot=document.createElement('div'); serverPanel.append(metricsRoot);
function renderMetrics(key,title,metrics,details){
  let section=document.getElementById('metrics-'+key);
  if(!section){section=document.createElement('section');section.id='metrics-'+key;metricsRoot.append(section)}
  const h=document.createElement('h3');h.className='metrics-title';h.textContent=title;
  const note=document.createElement('p');note.className='metrics-note';note.textContent=metrics?'Графики за время открытия страницы':'Нет актуальных данных: сервер или источник недоступен';
  const grid=document.createElement('div');grid.className='metrics-grid';
  const ratio=(used,total)=>Number.isFinite(used)&&Number.isFinite(total)&&total>0?100*used/total:(total===0?0:null);
  const rows=[['cpu','ЦП',metrics?.cpu_pct,null],['memory','Память',metrics?.memory_pct,details&&[details.memory_used,details.memory_total]],['swap','Подкачка',details?ratio(details.swap_used,details.swap_total):null,details&&[details.swap_used,details.swap_total]],['disk','Диск',metrics?.disk_pct,details&&[details.disk_used,details.disk_total]]];
  for(const [id,label,value,amount] of rows){
    const valid=Number.isFinite(value)&&value>=0&&value<=100, history=metricHistory[key][id]||(metricHistory[key][id]=[]);
    if(valid){history.push(value);if(history.length>60)history.shift()} else {history.length=0}
    const card=document.createElement('div');card.className='metric';const name=document.createElement('div');name.className='metric-label';name.textContent=label;
    const number=document.createElement('div');number.className='metric-value';number.textContent=valid?value.toFixed(1)+' %':'—';
    const detail=document.createElement('div');detail.className='metric-detail';detail.textContent=amount&&amount.every(Number.isFinite)?bytes(amount[0])+' / '+bytes(amount[1]):'Нет данных';
    const summary=document.createElement('div');summary.className='metric-summary';const average=document.createElement('span'),peak=document.createElement('span');average.textContent=history.length?'СРЕДНЕЕ '+(history.reduce((a,b)=>a+b,0)/history.length).toFixed(1)+'%':'';peak.textContent=history.length?'ПИК '+Math.max(...history).toFixed(1)+'%':'';summary.append(average,peak);
    const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox','0 0 100 50');svg.setAttribute('preserveAspectRatio','none');svg.setAttribute('aria-hidden','true');
    if(history.length>1){const line=document.createElementNS('http://www.w3.org/2000/svg','polyline');line.setAttribute('fill','none');line.setAttribute('stroke','#1687ff');line.setAttribute('stroke-width','1.2');line.setAttribute('vector-effect','non-scaling-stroke');line.setAttribute('points',history.map((v,i)=>`${i*100/(history.length-1)},${50-v/2}`).join(' '));svg.append(line)}
    card.append(name,number,detail,summary,svg);grid.append(card);
  }
  section.replaceChildren(h,note,grid);
}
async function refresh(){
  try {
    const response=await fetch('/api/status',{cache:'no-store'}); if(response.redirected){location.assign('/login');return} if(!response.ok) throw Error();
    const data=await response.json(), users=data.users; pauseStateKnown=data.pause_state==='ok';pauseNotice.textContent=pauseStateKnown?'':'Состояние приостановленных устройств недоступно; переключение временно отключено.'; latest=users; if(!document.getElementById('users').contains(document.activeElement))renderUsers(users);
    document.getElementById('count').textContent=users.length; document.getElementById('active').textContent=users.filter(u=>u.active).length;
    document.getElementById('total').textContent=bytes(users.reduce((n,u)=>n+u.from_client+u.to_client,0));
    const uplink=document.getElementById('uplink'), uplinkLabels={recent:'Недавний handshake',stale:'Давний handshake',no_handshake:'Нет handshake',unknown:'Неизвестно'};
    uplink.textContent=uplinkLabels[data.uplink_state]||'Неизвестно';
    uplink.title=data.uplink_state==='unknown'?'Не удалось достоверно получить состояние awg1.':data.uplink_handshake?`Последний handshake: ${new Date(data.uplink_handshake*1000).toLocaleString('ru-RU')}. Handshake не гарантирует доступность Финляндии.`:'Handshake не зарегистрирован. Это не подтверждает причину отсутствия связи.';
    const s=data.server, i=data.interfaces, fmt=n=>n==null?'—':n; document.getElementById('server-info').textContent=`awg0: ${i.awg0?'включён':'недоступен'} · awg1: ${i.awg1?'включён':'недоступен'} · CPU: ${fmt(s.cpu_pct)}% · RAM: ${fmt(s.memory_pct)}% · Диск: ${fmt(s.disk_pct)}% · Нагрузка за минуту: ${s.load_1m==null?'—':s.load_1m.toFixed(2)} · Время работы сервера: ${s.uptime_seconds==null?'—':Math.floor(s.uptime_seconds/3600)+' ч'}`;
    renderMetrics('ru','Россия',s,data.server_details); renderMetrics('fi','Финляндия',data.fi_server||null,data.fi_server_details||null);
    const p=data.periods, sum=x=>bytes(x.from_client+x.to_client), from=users.reduce((n,u)=>n+(u.from_rate||0),0), to=users.reduce((n,u)=>n+(u.to_rate||0),0);
    statsText.textContent=`Сегодня: ${sum(p.today)} · 7 дней: ${sum(p.seven_days)} · 30 дней: ${sum(p.thirty_days)} · За время сбора: ${sum(p.observed)}. Скорость от клиентов: ${bytes(from)}/с; к клиентам: ${bytes(to)}/с. ${data.first_sample?'Данные с '+new Date(data.first_sample*1000).toLocaleString('ru-RU'):'Ожидание первого образца.'}`;
    chart.replaceChildren(); const history=data.speed_history, max=Math.max(1,...history.map(x=>x.from_rate+x.to_rate));
    if(history.length){const line=document.createElementNS('http://www.w3.org/2000/svg','polyline'); line.setAttribute('fill','none'); line.setAttribute('stroke','#68d8bd'); line.setAttribute('stroke-width','3'); line.setAttribute('points',history.map(x=>`${Math.max(0,600-(data.sampled_at-x.at)/1800*600)},${100-(x.from_rate+x.to_rate)/max*90}`).join(' ')); chart.append(line)}
    document.getElementById('error').textContent='';
  }catch(e){onlineCounter.textContent='—';document.getElementById('error').textContent='Не удалось обновить состояние. Повторяем попытку…'}
}
refresh(); refreshAudit(); refreshStaff(); setupCreateForm(); setInterval(refresh, 8000); setInterval(refreshAudit,30000);

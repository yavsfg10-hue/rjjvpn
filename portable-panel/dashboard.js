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
const auditSection=document.createElement('section');auditSection.className='panel';auditSection.id='audit';const auditTitle=document.createElement('h2');auditTitle.textContent='Журнал доступа';const auditItems=document.createElement('div');auditItems.className='notice muted';auditItems.textContent='Загрузка…';auditSection.append(auditTitle,auditItems);document.getElementById('server').after(auditSection);
const auditLink=document.createElement('a');auditLink.href='#audit';auditLink.textContent='Журнал';document.querySelector('nav').append(auditLink);
async function refreshAudit(){try{const response=await fetch('/api/audit',{cache:'no-store'});if(!response.ok)throw Error();const items=await response.json();auditItems.replaceChildren();const names={login:'Вход',password:'Проверка пароля',start:'Настройка 2FA',confirm:'Включение 2FA',disable:'Отключение 2FA'};for(const item of items){const line=document.createElement('p');line.textContent=`${new Date(item.at*1000).toLocaleString('ru-RU')} · ${names[item.action]||'Проверка доступа'} · ${item.source} · ${item.success?'успешно':'отклонено'}`;auditItems.append(line)}if(!items.length)auditItems.textContent='Событий пока нет'}catch{auditItems.textContent='Не удалось получить журнал'}}
const settings=document.createElement('section'); settings.className='panel'; settings.id='settings'; const settingsTitle=document.createElement('h2'); settingsTitle.textContent='Настройки доступа';
const passwordForm=document.createElement('form'); passwordForm.className='controls'; const passwordFields=[];
for(const [name,placeholder,autocomplete] of [['old','Текущий пароль','current-password'],['new','Новый пароль — от 12 символов','new-password'],['confirm','Повторите новый пароль','new-password']]){const input=document.createElement('input');input.type='password';input.name=name;input.placeholder=placeholder;input.autocomplete=autocomplete;input.required=true;input.setAttribute('aria-label',placeholder);passwordForm.append(input);passwordFields.push(input)}
const changeButton=document.createElement('button');changeButton.type='submit';changeButton.textContent='Изменить пароль';passwordForm.append(changeButton);const passwordMessage=document.createElement('p');passwordMessage.className='notice';passwordMessage.setAttribute('role','status');settings.append(settingsTitle,passwordForm,passwordMessage);document.getElementById('server').after(settings);
const settingsLink=document.createElement('a');settingsLink.href='#settings';settingsLink.textContent='Настройки';document.querySelector('nav').append(settingsLink);
async function setupCreateForm(){
  try{const statusResponse=await fetch('/api/manager/status',{cache:'no-store'});if(!statusResponse.ok)return;const managerStatus=await statusResponse.json();deletionAvailable=managerStatus.can_delete===true;if(latest)renderUsers(latest);if(managerStatus.enabled!==true)return;
    const section=document.createElement('section');section.className='panel';const title=document.createElement('h2');title.textContent='Создать клиента';const form=document.createElement('form');form.className='controls';
    const name=input('name','Имя клиента (латиница)');name.maxLength=32;name.pattern='[A-Za-z][A-Za-z0-9_-]{0,31}';name.title='Начните с латинской буквы; используйте латинские буквы, цифры, _ и - (до 32 символов).';
    form.append(name);submit(form,'Создать');const hint=document.createElement('p');hint.className='muted notice';hint.textContent='Укажите техническое имя латиницей: первая буква, затем буквы, цифры, _ или -. Имя сотрудника можно назначить в таблице устройств.';const message=document.createElement('p');message.className='notice';message.setAttribute('role','status');section.append(title,hint,form,message);ui('#createBox').append(section);ui('#add').hidden=current>1;
    form.addEventListener('submit',async event=>{event.preventDefault();pendingQR=null;message.textContent='';const button=form.querySelector('button');button.disabled=true;try{const csrfResponse=await fetch('/api/csrf',{cache:'no-store'});if(!csrfResponse.ok)throw Error('Сессия истекла');const {csrf}=await csrfResponse.json();const body=new URLSearchParams(new FormData(form));body.set('csrf',csrf);const response=await fetch('/api/users/create',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});if(!response.ok)throw Error(await response.text());const user=await response.json();message.textContent=`Клиент создан: ${user.address}`;pendingQR={name:user.id||name.value,ip:String(user.address).split('/')[0],message};form.reset();await refresh()}catch(error){message.textContent=error.message||'Не удалось создать клиента'}finally{button.disabled=false}});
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
usersPagination.append(usersCount,usersMore,usersCollapse);document.querySelector('#clients .tablewrap').after(usersPagination);
const changing = new Set();
function addDeviceActions(container,user){
  const controls=el('div','controls');
  for(const [op,label] of [[user.paused?'resume':'pause', user.paused?'Возобновить':'Пауза'],['delete','Удалить']]){
    const button=action(label,async()=>{
      if(changing.has(user.key))return;
      if(op==='delete'&&!confirm('Удалить «'+user.name+'» ('+user.ip+')? Старый профиль перестанет работать.'))return;
      changing.add(user.key);
      for(const b of controls.children)b.disabled=true;
      try{
        const token=await fetch('/api/csrf',{cache:'no-store'});
        if(!token.ok||token.redirected)throw Error('Войдите в панель заново');
        const {csrf}=await token.json();
        const response=await fetch('/api/users/'+op,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({key:user.key,csrf})});
        if(response.redirected)throw Error('Войдите в панель заново');
        if(!response.ok)throw Error(await response.text());
        const result=await response.json();
        if(!result.ok)throw Error('Изменение не подтверждено');
        staffMessage.textContent=result.warning||user.name+' · '+({pause:'доступ приостановлен',resume:'доступ восстановлен',delete:'профиль удалён'})[op];
        if(op==='delete')await refreshStaff();
      }catch(error){staffMessage.textContent=error.message}
      finally{
        await refresh();
        changing.delete(user.key);
        if(latest)renderUsers(latest);
      }
    });
    button.disabled=changing.has(user.key);
    controls.append(button);
  }
  container.append(controls);
}
function renderUsers(users){
    const query=document.getElementById('search').value.toLocaleLowerCase(), filter=document.getElementById('filter').value, sort=document.getElementById('sort').value;
    const shown=users.filter(u=>(u.name+' '+u.ip+' '+staffTitleFor(staffData?.devices[u.key])).toLocaleLowerCase().includes(query)&&(filter==='all'||filter===(u.paused?'paused':u.active?'active':'inactive')));
    shown.sort((a,b)=>sort==='traffic'?(b.from_client+b.to_client)-(a.from_client+a.to_client):sort==='handshake'?b.handshake-a.handshake:a.name.localeCompare(b.name,'ru'));
    const tbody=document.getElementById('users'); tbody.replaceChildren();
    for(const user of shown.slice(0,usersVisible)){const row=document.createElement('tr'); const identity=document.createElement('td');const clientName=document.createElement('span');clientName.textContent=user.name;identity.append(clientName);if(staffData){const select=document.createElement('select');select.setAttribute('aria-label','Сотрудник для '+user.name);select.style.cssText='display:block;max-width:180px;margin-top:6px';const none=document.createElement('option');none.value='';none.textContent='Без сотрудника';select.append(none);for(const person of staffData.staff){const option=document.createElement('option');option.value=person.id;option.textContent=person.name;select.append(option)}select.value=staffData.devices[user.key]||'';select.addEventListener('change',async()=>{select.disabled=true;try{await staffPost('assign',{key:user.key,id:select.value});staffMessage.textContent='Привязка устройства обновлена';await refreshStaff()}catch(error){staffMessage.textContent=error.message;select.value=staffData?.devices[user.key]||''}finally{select.disabled=false}});if(user.paused)select.disabled=true;identity.append(select)}row.append(identity); cell(row,user.ip); cell(row,user.paused?'На паузе':user.active?'Недавно активен':'Неактивен',user.active?'status':'idle'); cell(row,user.handshake?new Date(user.handshake*1000).toLocaleString('ru-RU'):'Никогда'); cell(row,bytes(user.from_client)); cell(row,bytes(user.to_client)); const action=document.createElement('td'); if(user.config_available){const query='?'+new URLSearchParams({key:user.key}), button=document.createElement('button'), download=document.createElement('a');button.textContent='QR-код';button.addEventListener('click',()=>showQR(user));download.textContent=' .conf';download.href='/api/config'+query;download.style.color='#9cbbff';action.append(button,download)}else if(!user.paused) action.textContent='Профиль недоступен';
      if(deletionAvailable && user.removable) addDeviceActions(action,user);
      row.append(action);tbody.append(row)}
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
    const data=await response.json(), users=data.users; latest=users; if(!document.getElementById('users').contains(document.activeElement))renderUsers(users);
    document.getElementById('count').textContent=users.length; document.getElementById('active').textContent=users.filter(u=>u.active).length;
    document.getElementById('total').textContent=bytes(users.reduce((n,u)=>n+u.from_client+u.to_client,0));
    const uplink=document.getElementById('uplink'), uplinkLabels={recent:'Недавний handshake',stale:'Давний handshake',no_handshake:'Нет handshake',unknown:'Неизвестно'};
    uplink.textContent=uplinkLabels[data.uplink_state]||'Неизвестно';
    uplink.title=data.uplink_state==='unknown'?'Не удалось достоверно получить состояние awg1.':data.uplink_handshake?`Последний handshake: ${new Date(data.uplink_handshake*1000).toLocaleString('ru-RU')}. Handshake не гарантирует доступность выходного сервера.`:'Handshake не зарегистрирован. Это не подтверждает причину отсутствия связи.';
    const s=data.server, i=data.interfaces, fmt=n=>n==null?'—':n; document.getElementById('server-info').textContent=`awg0: ${i.awg0?'включён':'недоступен'} · awg1: ${i.awg1?'включён':'недоступен'} · CPU: ${fmt(s.cpu_pct)}% · RAM: ${fmt(s.memory_pct)}% · Диск: ${fmt(s.disk_pct)}% · Нагрузка за минуту: ${s.load_1m==null?'—':s.load_1m.toFixed(2)} · Время работы сервера: ${s.uptime_seconds==null?'—':Math.floor(s.uptime_seconds/3600)+' ч'}`;
    renderMetrics('ru','Входной сервер',s,data.server_details); renderMetrics('fi','Выходной сервер',data.fi_server||null,data.fi_server_details||null);
    const p=data.periods, sum=x=>bytes(x.from_client+x.to_client), from=users.reduce((n,u)=>n+(u.from_rate||0),0), to=users.reduce((n,u)=>n+(u.to_rate||0),0);
    statsText.textContent=`Сегодня: ${sum(p.today)} · 7 дней: ${sum(p.seven_days)} · 30 дней: ${sum(p.thirty_days)} · За время сбора: ${sum(p.observed)}. Скорость от клиентов: ${bytes(from)}/с; к клиентам: ${bytes(to)}/с. ${data.first_sample?'Данные с '+new Date(data.first_sample*1000).toLocaleString('ru-RU'):'Ожидание первого образца.'}`;
    chart.replaceChildren(); const history=data.speed_history, max=Math.max(1,...history.map(x=>x.from_rate+x.to_rate));
    if(history.length){const line=document.createElementNS('http://www.w3.org/2000/svg','polyline'); line.setAttribute('fill','none'); line.setAttribute('stroke','#68d8bd'); line.setAttribute('stroke-width','3'); line.setAttribute('points',history.map(x=>`${Math.max(0,600-(data.sampled_at-x.at)/1800*600)},${100-(x.from_rate+x.to_rate)/max*90}`).join(' ')); chart.append(line)}
    draw(data);document.getElementById('error').textContent='';
  }catch(e){onlineCounter.textContent='—';document.getElementById('error').textContent='Не удалось обновить состояние. Повторяем попытку…'}
}
const paths=['M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z','M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2 M13 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0 M17 4q6 3 0 7 M18 15q4 1 4 6','M3 3h18v7H3z M3 14h18v7H3z M6 6.5h1 M6 17.5h1','M3 12a9 9 0 1 0 3-6L3 9 M3 4v5h5 M12 7v5l3 2','M12 3v18 M3 12h18','M5 12h14 M13 6l6 6-6 6','M9 6l6 6-6 6','M12 3v17 M5 13l7 7 7-7','M12 21V4 M5 11l7-7 7 7','M3 18V6 M3 18h18 M6 13l4-4 4 3 6-7','M12 2l9 4v6q-1 6-9 10-8-4-9-10V6z M8 12l3 3 5-6','M18 6L6 18 M6 6l12 12'];
function icon(i,n=19){return '<svg width="'+n+'" height="'+n+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+paths[i]+'"/></svg>'}
const ui=s=>document.querySelector(s);
const pages=['Обзор','Пользователи','Серверы','Журнал','Ещё'];
const ids=['home','clients','server','audit','extra'];
let current=0, minutes=5, state=null, pendingQR=null;
function el(tag,css='',value=''){let e=document.createElement(tag);e.className=css;e.textContent=value;return e}
function action(text,fn,cls='plain'){let e=el('button',cls,text);e.type='button';e.onclick=fn;return e}
function go(i){
 current=i;
 for(const panel of document.querySelectorAll('main>section,main>#home'))panel.hidden=!(i===0?panel.id==='home':i===1?['clients','staff','downloads'].includes(panel.id):i===2?['statistics','server'].includes(panel.id):i===3?panel.id==='audit':['vk-wall','vk-notifications','settings'].includes(panel.id));
 ui('h1').textContent=pages[i];ui('#subtitle').textContent=['Вход → Выход','Устройства и сотрудники','Состояние узлов VPN','Входы и действия администраторов','Безопасность и уведомления'][i];
 ui('#add').hidden=i>1||!ui('#createBox section');
 document.querySelectorAll('nav button').forEach((b,j)=>b.classList.toggle('on',i===j));
 window.scrollTo(0,0)
}
function showQR(u){
 const q='?'+new URLSearchParams({key:u.key});
 qrTitle.textContent='QR-код · '+u.name;qrImage.hidden=false;qrSave.hidden=true;
 qrImage.onload=()=>{qrSave.hidden=false};
 qrImage.onerror=()=>{if(dialog.open&&qrImage.hasAttribute('src')){qrTitle.textContent='Не удалось загрузить QR-код';qrImage.hidden=true}};
 qrImage.src='/api/qr'+q;qrSave.href=qrImage.src;qrSave.download='rjjVPN-'+u.name+'.png';dialog.showModal()
}
function checkNew(users){
 if(!pendingQR)return;
 const u=users.find(x=>x.config_available&&x.ip.split('/')[0]===pendingQR.ip&&x.name===pendingQR.name);
 if(u){pendingQR.message.replaceChildren(document.createTextNode('Клиент создан · '+u.ip+' '),action('Открыть QR-код',()=>showQR(u),'primary'));pendingQR=null}
}
function displayGraph(){
 if(!state)return;
 const end=Math.floor(state.sampled_at/30)*30, start=end-minutes*60;
 const points=state.speed_history.filter(x=>x.at>=start&&x.at<=end);
 const max=Math.max(4,Math.ceil(Math.max(0,...points.flatMap(x=>[x.from_rate,x.to_rate]))*8e-6/4)*4);
 const box=ui('.chart');box.replaceChildren();
 let svg='<svg viewBox="0 0 600 200" preserveAspectRatio="none" role="img" aria-label="Скорость сети в мегабитах в секунду">';
 for(let j=0;j<5;j++){let label=el('span','axis',+(max*(4-j)/4).toFixed(1));label.style.top=j*25+'%';box.append(label);svg+='<path d="M0 '+50*j+'h600" stroke="#32333f" stroke-dasharray="4 5"/>'}
 if(!points.length){box.append(el('p','','Пока нет замеров'));return}
 for(let j=0;j<2;j++){
 let color=j?'#4ce0bc':'#b298ff',x=p=>(p.at-start)*600/(end-start);
 let d=points.map((p,i)=>(i?'L':'M')+x(p)+' '+(200-200*(j?p.to_rate:p.from_rate)*8e-6/max)).join(' ');
 svg+='<defs><linearGradient id="g'+j+'" x2="0" y2="1"><stop stop-color="'+color+'" stop-opacity=".3"/><stop offset="1" stop-color="'+color+'" stop-opacity="0"/></linearGradient></defs><path d="'+d+' V200 H'+x(points[0])+'Z" fill="url(#g'+j+')"/><path d="'+d+'" stroke="'+color+'" stroke-width="2.4" fill="none" vector-effect="non-scaling-stroke" stroke-linejoin="round"/>'
 }
 box.insertAdjacentHTML('beforeend',svg+'</svg>');
 const tip=el('div','tip');tip.hidden=true;box.append(tip);
 box.onpointermove=e=>{let px=e.clientX-box.getBoundingClientRect().left,t=start+px/box.clientWidth*(end-start),p=points.reduce((a,b)=>Math.abs(a.at-t)<Math.abs(b.at-t)?a:b);tip.hidden=false;tip.style.left=Math.max(0,Math.min(px,box.clientWidth-158))+'px';tip.textContent=new Date(p.at*1000).toLocaleTimeString('ru')+' ↓ '+rate(p.from_rate)+' ↑ '+rate(p.to_rate)};
 box.onpointerleave=()=>tip.hidden=true;
 ui('.time').replaceChildren(...[0,1,2,3,4,5].map(i=>el('span','',new Date((start+i*(end-start)/5)*1000).toLocaleTimeString('ru',{hour:'2-digit',minute:'2-digit'}))))
}
const rate=n=>(n*8e-6).toLocaleString('ru',{maximumFractionDigits:2});
function draw(d){
 state=d;checkNew(d.users);
 const speeds=['from_rate','to_rate'].map(k=>d.users.some(u=>u[k]!=null)?rate(d.users.reduce((a,u)=>a+(u[k]||0),0)):'—');
 const vals=[[d.users.filter(u=>u.active&&!u.paused).length,'из '+d.users.length],[speeds[0],'Мбит/с'],[speeds[1],'Мбит/с'],bytes(d.periods.today.from_client+d.periods.today.to_client).split(' ')];
 document.querySelectorAll('.value').forEach((e,i)=>e.replaceChildren(document.createTextNode(vals[i][0]+' '),el('small','',vals[i][1])));
 const recent=d.uplink_state==='recent'&&d.interfaces.awg1&&d.interfaces.awg0;
 ui('#routeState').textContent=recent?'Недавняя связь':'Проверить связь';ui('#routeState').className=recent?'pill':'pill paused';ui('.route').classList.toggle('offline',!recent);
 ui('#nodes').replaceChildren();
 [d.server,d.fi_server].forEach((s,i)=>{
 const b=action('',()=>go(2),'server'),line=el('div','row'),node=el('div','node');node.append(el('span','purple',i?'↗':'↘'),el('b','',i?'Выходной':'Входной'));line.append(node,el('span',s?'pill':'pill idle',s?'Есть данные':'Нет данных'));b.append(line);
 const bars=el('div','bars');['cpu_pct','memory_pct','disk_pct'].forEach((k,j)=>{const a=el('div'),r=el('div','row',['ЦП','ОЗУ','Диск'][j]),bar=el('div','bar'),fill=el('i'),n=s?.[k];r.append(el('b','',n==null?'—':Math.round(n)+'%'));fill.style.width=(n||0)+'%';fill.style.background=n>=90?'#ff957e':['#b198ff','#52d7ba','#749efa'][j];bar.append(fill);a.append(r,bar);bars.append(a)});b.append(bars);ui('#nodes').append(b)
 });
 ui('#leaders').replaceChildren();
 for(const u of [...d.users].sort((a,b)=>b.from_client+b.to_client-a.from_client-a.to_client).slice(0,4)){
 const b=action('',()=>{ui('#search').value=u.ip;ui('#filter').value='all';usersVisible=20;renderUsers(latest);go(1)},'entry'),who=el('span','node');who.append(el('span','avatar',u.name[0]),el('strong','',u.name));b.append(who,el('span','mut',u.ip),el('span',u.paused?'pill paused':u.active?'pill':'pill idle',u.paused?'На паузе':u.active?'Активен':'Неактивен'),el('span','','↓ '+bytes(u.from_client)),el('span','','↑ '+bytes(u.to_client)));b.insertAdjacentHTML('beforeend',icon(6,16));ui('#leaders').append(b)
 }
 displayGraph()
}
const navigation=ui('nav');navigation.replaceChildren();
pages.forEach((p,i)=>{const b=action(p,()=>go(i),'');b.insertAdjacentHTML('afterbegin',icon([0,1,2,3,10][i]));navigation.append(b)});
ui('#extraLogout').append(logoutButton);ui('#errorSlot').append(ui('#error'));ui('#messageSlot').append(staffMessage);
ui('#add').onclick=()=>ui('#createBox').showModal();ui('#closeCreate').onclick=()=>ui('#createBox').close();
ui('#allUsers').onclick=()=>{ui('#search').value='';ui('#filter').value='all';if(latest)renderUsers(latest);go(1)};
ui('#allServers').onclick=()=>go(2);
for(const b of document.querySelectorAll('.tabs button'))b.onclick=()=>{minutes=Number(b.dataset.min);document.querySelectorAll('.tabs button').forEach(t=>t.classList.toggle('on',t===b));displayGraph()};
go(0);


document.querySelectorAll('.ic').forEach(e=>e.innerHTML=icon(+e.dataset.i));
refresh(); refreshAudit(); refreshStaff(); setupCreateForm(); setInterval(refresh, 8000); setInterval(refreshAudit,30000);

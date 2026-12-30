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
const deviceMessage=document.createElement('p');
deviceMessage.className='notice';
deviceMessage.setAttribute('role','status');
const stats=document.createElement('section'); stats.className='panel'; stats.id='statistics';
const statsTitle=document.createElement('h2'); statsTitle.textContent='Статистика с начала наблюдения';
const statsText=document.createElement('p'); statsText.className='muted notice'; statsText.textContent='Загрузка…';
const chart=document.createElementNS('http://www.w3.org/2000/svg','svg'); chart.setAttribute('viewBox','0 0 600 110'); chart.setAttribute('role','img'); chart.setAttribute('aria-label','Суммарная скорость трафика за последние 30 минут'); chart.style.cssText='width:100%;max-height:150px';
stats.append(statsTitle,statsText,chart); document.getElementById('server').before(stats);
const statsLink=document.createElement('a'); statsLink.href='#statistics'; statsLink.textContent='Статистика'; document.querySelector('nav').append(statsLink);
const auditSection=el('section','panel');
auditSection.id='audit';
const auditSearch=el('input'), auditFilter=el('select');
auditSearch.type='search';
auditSearch.placeholder='Поиск по IP или действию';
auditSearch.setAttribute('aria-label',auditSearch.placeholder);
auditFilter.setAttribute('aria-label','Результат действия');
for(const [value,title] of [['all','Все события'],['ok','Успешные'],['fail','Отклонённые']]){
  auditFilter.add(new Option(title,value));
}
const auditControls=el('div','controls'), auditItems=el('div','audit-list');
const auditNotice=el('div','muted notice'), auditCount=el('span','muted');
auditNotice.setAttribute('role','status');
auditCount.setAttribute('aria-live','polite');
const auditBack=action('← Назад',()=>moveAudit(-1));
const auditNext=action('Далее →',()=>moveAudit(1));
const auditUpdate=action('Обновить',()=>refreshAudit());
const auditFooter=el('div','audit-footer');
auditFooter.append(auditBack,auditCount,auditNext);
auditControls.append(auditSearch,auditFilter,auditUpdate);
auditSection.append(el('h2','','Журнал доступа'),auditControls,auditNotice,auditItems,auditFooter);
document.getElementById('server').after(auditSection);
const auditStyles=el('style');
auditStyles.textContent=`
#audit .controls{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}
#audit input{flex:1 1 235px;min-width:0}
#audit select{flex:0 1 auto;min-width:0}
#audit .notice:empty{display:none}

.audit-event{display:grid;grid-template-columns:1fr 1fr 1fr auto;align-items:center;gap:12px;padding:12px 6px;border-bottom:1px solid #ffffff14;font-size:14px}
.audit-event span{overflow-wrap:anywhere;min-width:0}
.audit-event .pill{justify-self:end}
.audit-event time,.audit-footer{font-variant-numeric:tabular-nums;font-size:13px}
.audit-footer{display:flex;align-items:center;justify-content:space-between;margin-top:14px;gap:5px}
#audit button:disabled{opacity:.42;cursor:default}
@media(max-width:850px){
.audit-event{grid-template-columns:minmax(0,1fr) auto;gap:7px;padding:11px 1px}
.audit-event time{grid-row:2;grid-column:1;font-size:12px}
.audit-event .pill{grid-column:2;grid-row:1}
.audit-event .audit-ip{grid-row:2;grid-column:2;text-align:right;font-size:12px;max-width:34vw}
#audit .controls input{flex-basis:100%}
#audit .controls select{flex:1;width:0}
#audit button{padding:9px;font-size:12px}
.audit-footer{font-size:12px}
}`;
document.head.append(auditStyles);
const auditNames={login:'Вход',password:'Проверка пароля',start:'Настройка 2FA',confirm:'Включение 2FA',disable:'Отключение 2FA'};
const auditMobile=matchMedia('(max-width:850px)');
let auditSize=auditMobile.matches?5:10;
auditMobile.addEventListener('change',()=>{
  const first=auditPage*auditSize;
  auditSize=auditMobile.matches?5:10;
  auditPage=Math.floor(first/auditSize);
  renderAudit();
});
let auditRows=[],auditPage=0,auditBusy=false;
function renderAudit(){
  const query=auditSearch.value.trim().toLowerCase();
  const result=auditFilter.value;
  const rows=auditRows.filter(row=>(result==='all'||result===(row.success?'ok':'fail'))&&
    (row.source+' '+row.label).toLowerCase().includes(query));
  auditPage=Math.min(auditPage,Math.max(0,Math.ceil(rows.length/auditSize)-1));
  const start=auditPage*auditSize;
  auditItems.replaceChildren();
  for(const row of rows.slice(start,start+auditSize)){
    const line=el('div','audit-event');
    const date=new Date(row.at*1000);
    const stamp=el('time','muted',date.toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit',year:'2-digit'})+' · '+date.toLocaleTimeString('ru-RU'));
    line.append(el('span','',row.label),stamp,el('span','audit-ip muted',row.source),
      el('span',row.success?'pill':'pill paused',row.success?'Успешно':'Отклонено'));
    auditItems.append(line);
  }
  if(!rows.length)auditItems.append(el('p','muted',auditRows.length?'Нет совпадений':'Событий пока нет'));
  auditCount.textContent=rows.length?(start+1)+'–'+Math.min(start+auditSize,rows.length)+' из '+rows.length:'0 событий';
  auditBack.disabled=auditPage===0;
  auditNext.disabled=start+auditSize>=rows.length;
}
function moveAudit(step){
  auditPage=Math.max(0,auditPage+step);
  renderAudit();
}
for(const field of [auditSearch,auditFilter])field.oninput=()=>{auditPage=0;moveAudit(0)};
async function refreshAudit(){
  if(auditBusy)return;
  auditBusy=auditUpdate.disabled=true;
  if(!auditRows.length)auditNotice.textContent='Загрузка…';
  try{
    const response=await fetch('/api/audit',{cache:'no-store'});
    if(!response.ok||response.redirected)throw Error();
    const rows=await response.json();
    auditRows=rows.map(row=>({...row,label:auditNames[row.action]||'Проверка доступа'}));
    auditNotice.textContent='Событий: '+auditRows.length+' · Обновлено в '+new Date().toLocaleTimeString('ru-RU');
    renderAudit();
  }catch{
    auditNotice.textContent='Не удалось обновить журнал. Попробуйте ещё раз.';
  }finally{auditBusy=auditUpdate.disabled=false}
}
const settings=document.createElement('section'); settings.className='panel'; settings.id='settings'; const settingsTitle=document.createElement('h2'); settingsTitle.textContent='Настройки доступа';
const passwordForm=document.createElement('form'); passwordForm.className='controls'; const passwordFields=[];
for(const [name,placeholder,autocomplete] of [['old','Текущий пароль','current-password'],['new','Новый пароль — от 12 символов','new-password'],['confirm','Повторите новый пароль','new-password']]){const input=document.createElement('input');input.type='password';input.name=name;input.placeholder=placeholder;input.autocomplete=autocomplete;input.required=true;input.setAttribute('aria-label',placeholder);passwordForm.append(input);passwordFields.push(input)}
const changeButton=document.createElement('button');changeButton.type='submit';changeButton.textContent='Изменить пароль';passwordForm.append(changeButton);const passwordMessage=document.createElement('p');passwordMessage.className='notice';passwordMessage.setAttribute('role','status');settings.append(settingsTitle,passwordForm,passwordMessage);document.getElementById('server').after(settings);
const settingsLink=document.createElement('a');settingsLink.href='#settings';settingsLink.textContent='Настройки';document.querySelector('nav').append(settingsLink);
async function setupCreateForm(){
  try{const statusResponse=await fetch('/api/manager/status',{cache:'no-store'});if(!statusResponse.ok)return;const managerStatus=await statusResponse.json();deletionAvailable=managerStatus.can_delete===true;if(latest)renderUsers(latest);syncCard();if(managerStatus.enabled!==true)return;
    const section=document.createElement('section');section.className='panel';const title=document.createElement('h2');title.textContent='Создать клиента';const form=document.createElement('form');form.className='controls';
    const name=input('name','Имя клиента (латиница)');name.maxLength=32;name.pattern='[A-Za-z][A-Za-z0-9_-]{0,31}';name.title='Начните с латинской буквы; используйте латинские буквы, цифры, _ и - (до 32 символов).';
    form.append(name);submit(form,'Создать');const hint=document.createElement('p');hint.className='muted notice';hint.textContent='Укажите техническое имя латиницей: первая буква, затем буквы, цифры, _ или -.';const message=document.createElement('p');message.className='notice';message.setAttribute('role','status');section.append(title,hint,form,message);ui('#createBox').append(section);ui('#add').hidden=current>1;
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
const limitBox=el('dialog','limit-box');
const limitCss=el('style');
limitCss.textContent=`
.limit-box{width:min(420px,94vw);max-height:90dvh;padding:20px;border:1px solid #393951;background:#17171f;color:#f1f1fa;border-radius:20px}
.limit-box::backdrop{background:#05050bc9}
.limit-box label{display:grid;gap:7px;margin:15px 0;font-size:14px}
.limit-box input,.limit-box select{width:100%;min-width:0;box-sizing:border-box;color-scheme:dark}
.limit-box .check{display:flex;align-items:center}
.limit-box .check input{width:18px;height:18px}
.limit-box .muted,.usage-info{font-size:13px;line-height:1.55}
.limit-box h2{overflow-wrap:anywhere}
.usage-info{margin-top:7px;white-space:normal;min-width:135px}
.usage-info progress{display:block;width:100%;height:6px;accent-color:#aa92ff;margin:5px 0}
.limit-box .controls{display:flex;flex-wrap:wrap;gap:8px}
.limit-box .notice{color:#ffb08d}
`;
document.head.append(limitCss);
document.body.append(limitBox);
const localDate=ts=>new Date(ts*1000).toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'});
function limitSummary(user){
  const info=user.limits||{}, block=el('div','usage-info muted');
  if(info.cap){
    const progress=el('progress');
    progress.max=info.cap;
    progress.value=info.used;
    progress.setAttribute('aria-label','Расход трафика');
    block.append(el('div','',(info.used/1e9).toLocaleString('ru-RU',{maximumFractionDigits:3})+' / '+(info.cap/1e9)+' ГБ'+(info.monthly?' в месяц':'')),progress);
  }
  if(info.expiry)block.append(el('div','','До '+localDate(info.expiry)));
  if(info.reason)block.append(el('span','pill paused',info.reason==='expired'?'Срок истёк':'Лимит исчерпан'));
  if(info.failed)block.append(el('div','notice','Не удалось изменить доступ. Повторяем попытку.'));
  return block;
}
function editLimits(user,container=null){
  const info=user.limits||{}, form=el('form'), cap=el('input'), cycle=el('select'), expiry=el('input'), reset=el('input');
  const message=el('div','notice'), buttons=el('div','controls');
  message.setAttribute('role','status');
  cap.type='number';cap.min='0.001';cap.max='1000000';cap.step='0.001';cap.inputMode='decimal';
  cap.placeholder='Без ограничений';cap.value=info.cap?info.cap/1e9:'';
  cycle.add(new Option('Разовый','0'));cycle.add(new Option('Каждый месяц','1'));
  cycle.value=info.monthly?'1':'0';
  expiry.type='datetime-local';expiry.max='2099-12-31T23:59';
  if(info.expiry){
    const date=new Date(info.expiry*1000);
    expiry.value=new Date(date.getTime()-date.getTimezoneOffset()*60000).toISOString().slice(0,16);
  }
  reset.type='checkbox';
  function field(title,input){
    const label=el('label','',title);
    label.append(input);form.append(label);
  }
  field('Трафик, ГБ',cap);field('Период',cycle);
  const note=el('div','muted');
  form.append(note);
  function hint(){
    cycle.disabled=!cap.value;
    note.textContent='Приём и передача вместе. 1 ГБ = 1 000 МБ.'+(cycle.value==='1'&&cap.value?' Сброс 1-го числа в 00:00 UTC.':'');
  }
  cap.oninput=cycle.onchange=hint;hint();
  if(info.cap){
    const label=el('label','check');label.append(reset,'Начать отсчёт заново');form.append(label);
  }
  field('Доступ до · местное время',expiry);
  form.append(el('p','muted','Пустые поля снимают ограничения. При превышении доступ приостанавливается. После продления автоматическая пауза снимается.'));
  const save=el('button','primary','Сохранить');save.type='submit';
  buttons.append(save,action('Отмена',()=>{if(container){container.replaceChildren();selectPane(false)}else limitBox.close()}));
  form.append(message,buttons);
  form.onsubmit=async event=>{
    event.preventDefault();
    const amount=Math.round(Number(cap.value)*1e9);
    const end=expiry.value?Math.floor(new Date(expiry.value).getTime()/1000):0;
    if(end&&end!==info.expiry&&end<=Date.now()/1000){message.textContent='Выберите дату в будущем';return}
    if(amount&&!reset.checked&&amount<=info.used&&!confirm('Лимит уже исчерпан. Приостановить доступ?'))return;
    save.disabled=true;
    try{
      const token=await fetch('/api/csrf',{cache:'no-store'});
      if(!token.ok||token.redirected)throw Error('Войдите заново');
      const {csrf}=await token.json();
      const body=new URLSearchParams({csrf,key:user.key,cap:amount,monthly:cycle.value,expiry:end,reset:reset.checked?'1':'0'});
      const response=await fetch('/api/users/limits',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});
      if(response.redirected)throw Error('Войдите заново');
      if(!response.ok)throw Error(await response.text());
      if(!(await response.json()).ok)throw Error('Сохранение не подтверждено');
      if(container){
        if(selectedKey===user.key){container.replaceChildren();selectPane(false);cardFeedback.style.color='var(--green)';cardFeedback.textContent='Ограничения обновлены'}
      }else limitBox.close();
      deviceMessage.textContent=user.name+' · Ограничения обновлены';
      await refresh();if(latest)renderUsers(latest);
    }catch(error){message.textContent=error.message}
    finally{save.disabled=false}
  };
  if(container){container.replaceChildren(limitSummary(user),form);return}
  limitBox.replaceChildren(el('h2','','Ограничения · '+user.name),limitSummary(user),form);
  limitBox.showModal();
}
function limitButton(user){
  return action('Лимиты и срок',()=>editLimits(latest?.find(u=>u.key===user.key)||user));
}
const card=el('dialog','device-card limit-box');
card.setAttribute('aria-labelledby','cardTitle');
const cardTop=el('div','card-top'),cardTitle=el('h2'),cardIP=el('div','muted');
cardTitle.id='cardTitle';
const cardName=el('div'),cardAvatar=el('span','avatar'),cardClose=action('×',()=>card.close());
cardName.append(cardTitle,cardIP);cardClose.setAttribute('aria-label','Закрыть карточку');
cardTop.append(cardAvatar,cardName,cardClose);
const cardTabs=el('div','card-tabs'),overview=action('Обзор',()=>selectPane(false)),settingsTab=action('Лимиты и срок',()=>selectPane(true));
cardTabs.append(overview,settingsTab);
const cardView=el('div'),cardStats=el('div'),cardActions=el('div','card-actions'),cardEdit=el('div'),cardFeedback=el('div','notice');
cardFeedback.setAttribute('role','status');
cardView.append(cardStats,cardActions);
card.append(cardTop,cardTabs,cardView,cardEdit,cardFeedback);
document.body.append(card);
const cardStyle=el('style');
cardStyle.textContent=`
body:has(.device-card[open]){overflow:hidden}
dialog.device-card{width:min(500px,94vw);padding:20px;overscroll-behavior:contain;color:#f5f4fc;font-size:14px}
.device-card [hidden]{display:none!important}
.device-card button,.device-card a{justify-content:center;align-items:center;min-height:40px;padding:9px 13px;border-radius:12px;font-size:14px;font-weight:550;display:inline-flex}
.card-top{display:flex;align-items:center;gap:12px}
.card-top>div{flex:1;min-width:0}
.device-card .card-top h2{margin:0 0 3px;font-size:20px;overflow-wrap:anywhere}
.card-top .avatar{width:44px;height:44px;font-size:20px}
.device-card .card-top button{font-size:23px;background:#282933;width:40px}
.card-tabs{display:flex;background:#101116;padding:4px;border-radius:14px;margin:18px 0}
.card-tabs button{flex:1;color:var(--mut);background:none}
.card-tabs button[aria-pressed=true]{background:#352c50;color:#d4c3ff}
.card-line,.card-actions{display:flex;align-items:center;justify-content:space-between;gap:9px;flex-wrap:wrap}
.card-line{margin:12px 0;font-size:13px}
.card-traffic{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.card-traffic>div{padding:14px;background:#21212d;border:1px solid #ffffff0e;border-radius:15px}
.card-traffic strong{display:block;font-size:20px;margin:8px 0}
.card-traffic small{font-size:13px;color:#b9a2ff}
.card-traffic>div+div small{color:#69dbc4}
.card-policy{margin:14px 0;padding:12px 0;border-block:1px solid var(--line)}
.card-policy .usage-info{margin:0}
.card-actions button,.card-actions a{background:#292936;flex:1 1 43%;text-decoration:none;color:#eee}
.card-actions .qr{color:#cfbaff;background:#372d51}
.card-actions .danger{color:#ffaaa9;background:#382329}
.card-actions button:disabled{opacity:.5;cursor:default}
.device-card input{margin:0}
.device-card .notice:not(:empty){margin-top:12px}
.device-card .controls{justify-content:flex-end}
#users tr{cursor:pointer}
#users tr:hover,#users tr:focus-within{background:#a18bff0b}
#users td:first-child button{background:none;color:#d3c4ff;font-size:inherit;font-weight:600;gap:10px;padding:0;max-width:100%;overflow-wrap:anywhere}
#users td:first-child button::after{content:'›';font-size:20px;color:#a38bff}
#users td:last-child{min-width:0;display:table-cell}
@media(max-width:1250px){#users td:last-child{grid-column:auto;display:block}}
@media(max-width:450px){dialog.device-card{padding:15px}.card-traffic>div{padding:10px}.card-traffic strong{font-size:16px}.device-card button,.device-card a{font-size:13px;padding:8px}.card-traffic small{font-size:11px}}
`;
document.head.append(cardStyle);
let selectedKey=null,actionSignature='';
const pendingDevices=new Set();
function selectedUser(){return latest?.find(u=>u.key===selectedKey)}
function selectPane(edit){
  if(edit&&!selectedUser()?.can_limit)return;
  overview.setAttribute('aria-pressed',String(!edit));
  settingsTab.setAttribute('aria-pressed',String(edit));
  cardView.hidden=edit;cardEdit.hidden=!edit;
  card.scrollTop=0;
  if(edit&&!cardEdit.children.length)editLimits(selectedUser(),cardEdit);
}
function openDevice(user){
  selectedKey=user.key;actionSignature='';
  cardFeedback.textContent='';
  cardEdit.replaceChildren();
  selectPane(false);
  syncCard();
  if(selectedUser())card.showModal();
}
card.addEventListener('close',()=>{selectedKey=null;cardEdit.replaceChildren()});
function cardLine(title,value){
  const line=el('div','card-line');
  line.append(el('span','muted',title),typeof value==='string'?el('span','',value):value);
  return line;
}
function syncCard(){
  if(!selectedKey)return;
  const u=selectedUser();
  if(!u){card.close();return}
  cardTitle.textContent=u.name;cardIP.textContent='VPN IP · '+u.ip;
  cardAvatar.textContent=u.name[0].toUpperCase();
  settingsTab.hidden=!u.can_limit;cardTabs.hidden=!u.can_limit;
  if(!u.can_limit&&!cardEdit.hidden)selectPane(false);
  const traffic=el('div','card-traffic');
  for(const [label,total,speed] of [['↑ От клиента',u.from_client,u.from_rate],['↓ К клиенту',u.to_client,u.to_rate]]){
    const block=el('div');
    block.append(el('span','muted',label),el('strong','',bytes(total)),el('small','',speed==null?'—':rate(speed)+' Мбит/с'));
    traffic.append(block);
  }
  const status=el('span',u.paused?'pill paused':u.active?'pill':'pill idle',u.paused?'На паузе':u.active?'Недавно активен':'Неактивен');
  const policy=el('div','card-policy');
  if(u.limits)policy.append(limitSummary(u));
  if(!u.limits?.cap)policy.append(el('div','muted','Трафик без ограничений'));
  if(!u.limits?.expiry)policy.append(el('div','muted','Без ограничения по сроку'));
  if(u.manageable&&!u.can_limit)policy.append(el('div','usage-info muted','Чтобы изменить доступ, откройте панель с другого устройства.'));
  cardStats.replaceChildren(cardLine('Состояние',status),
    cardLine('Последняя связь',u.handshake?new Date(u.handshake*1000).toLocaleString('ru-RU'):u.paused?'Нет данных':'Никогда'),
    traffic,cardLine('Всего за время наблюдения',bytes(u.from_client+u.to_client)),policy);
  const canSwitch=deletionAvailable&&u.removable;
  const canDelete=deletionAvailable&&u.removable;
  const signature=JSON.stringify([u.key,u.paused,u.config_available,u.limits?.reason,canSwitch,canDelete,pendingDevices.has(u.key)]);
  if(signature===actionSignature)return;
  actionSignature=signature;
  cardActions.replaceChildren();
  if(u.config_available){
    const link=el('a','','Скачать .conf');
    link.href='/api/config?'+new URLSearchParams({key:u.key});
    cardActions.append(action('QR-код',()=>showQR(u),'qr'),link);
  }
  if(canSwitch){
    const toggle=action(u.paused?'Возобновить':'Пауза',()=>changeDevice(u,u.paused?'resume':'pause'));
    toggle.disabled=!!u.limits?.reason&&u.paused;
    cardActions.append(toggle);
  }
  if(canDelete)cardActions.append(action('Удалить',()=>changeDevice(u,'delete'),'danger'));
  if(!cardActions.children.length)cardActions.append(el('span','muted','Управление недоступно'));
  if(pendingDevices.has(u.key))cardActions.querySelectorAll('button').forEach(b=>b.disabled=true);
}
async function changeDevice(u,op){
  if(pendingDevices.has(u.key))return;
  if(op==='delete'&&!confirm('Удалить «'+u.name+'» ('+u.ip+')? Старый профиль перестанет работать.'))return;
  if(op==='pause'&&!confirm('Приостановить VPN для «'+u.name+'»?'))return;
  pendingDevices.add(u.key);cardFeedback.textContent='';syncCard();
  try{
    const token=await fetch('/api/csrf',{cache:'no-store'});
    if(!token.ok||token.redirected)throw Error('Войдите заново');
    const {csrf}=await token.json();
    const body=new URLSearchParams({key:u.key,csrf});
    const route=op;
    const response=await fetch('/api/users/'+route,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});
    if(response.redirected)throw Error('Войдите заново');
    if(!response.ok)throw Error(await response.text());
    const result=await response.json();
    if(result.ok!==true)throw Error('Изменение не подтверждено');
    deviceMessage.textContent=result.warning||u.name+' · '+({pause:'доступ приостановлен',resume:'доступ восстановлен',delete:'профиль удалён'})[op];
    if(selectedKey===u.key){
      if(op==='delete')card.close();
      else {cardFeedback.style.color='var(--green)';cardFeedback.textContent=deviceMessage.textContent}
    }
  }catch(error){
    deviceMessage.textContent=error.message;
    if(selectedKey===u.key){cardFeedback.style.color='';cardFeedback.textContent=error.message}
  }finally{
    await refresh();pendingDevices.delete(u.key);syncCard();
    if(latest)renderUsers(latest);
  }
}
function renderUsers(users){
    const query=document.getElementById('search').value.toLocaleLowerCase(), filter=document.getElementById('filter').value, sort=document.getElementById('sort').value;
    const shown=users.filter(u=>(u.name+' '+u.ip).toLocaleLowerCase().includes(query)&&(filter==='all'||filter===(u.paused?'paused':u.active?'active':'inactive')));
    shown.sort((a,b)=>sort==='traffic'?(b.from_client+b.to_client)-(a.from_client+a.to_client):sort==='handshake'?b.handshake-a.handshake:a.name.localeCompare(b.name,'ru'));
    const tbody=document.getElementById('users'); tbody.replaceChildren();
    for(const user of shown.slice(0,usersVisible)){
      const row=el('tr'),identity=el('td');
      const open=action(user.name,()=>openDevice(user));
      open.setAttribute('aria-haspopup','dialog');
      identity.append(open);row.append(identity);
      row.onclick=event=>{if(!event.target.closest('button')&&!window.getSelection()?.toString())openDevice(user)};
      cell(row,user.ip);
      cell(row,user.paused?'На паузе':user.active?'Недавно активен':'Неактивен',user.active&&!user.paused?'status':'idle');
      cell(row,user.handshake?new Date(user.handshake*1000).toLocaleString('ru-RU'):user.paused?'Нет данных':'Никогда');
      cell(row,bytes(user.from_client));cell(row,bytes(user.to_client));
      tbody.append(row);
    }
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
 if(i===3)refreshAudit();
 for(const panel of document.querySelectorAll('main>section,main>#home'))panel.hidden=!(i===0?panel.id==='home':i===1?['clients','downloads'].includes(panel.id):i===2?['statistics','server'].includes(panel.id):i===3?panel.id==='audit':panel.id==='settings');
 ui('h1').textContent=pages[i];ui('#subtitle').textContent=['Вход → Выход','Устройства и доступ','Состояние узлов VPN','Входы и действия администраторов','Пароль и двухфакторная защита'][i];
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
 if(u){pendingQR.message.replaceChildren(document.createTextNode('Клиент создан · '+u.ip+' '),action('Открыть QR-код',()=>showQR(u),'primary'));if(u.can_limit)pendingQR.message.append(limitButton(u));pendingQR=null}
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
 state=d;checkNew(d.users);syncCard();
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
 const b=action('',()=>openDevice(u),'entry'),who=el('span','node');who.append(el('span','avatar',u.name[0]),el('strong','',u.name));b.append(who,el('span','mut',u.ip),el('span',u.paused?'pill paused':u.active?'pill':'pill idle',u.paused?'На паузе':u.active?'Активен':'Неактивен'),el('span','','↓ '+bytes(u.from_client)),el('span','','↑ '+bytes(u.to_client)));b.insertAdjacentHTML('beforeend',icon(6,16));ui('#leaders').append(b)
 }
 displayGraph()
}
const navigation=ui('nav');navigation.replaceChildren();
pages.forEach((p,i)=>{const b=action(p,()=>go(i),'');b.insertAdjacentHTML('afterbegin',icon([0,1,2,3,10][i]));navigation.append(b)});
ui('#extraLogout').append(logoutButton);ui('#errorSlot').append(ui('#error'));ui('#messageSlot').append(deviceMessage);
ui('#add').onclick=()=>ui('#createBox').showModal();ui('#closeCreate').onclick=()=>ui('#createBox').close();
ui('#allUsers').onclick=()=>{ui('#search').value='';ui('#filter').value='all';if(latest)renderUsers(latest);go(1)};
ui('#allServers').onclick=()=>go(2);
for(const b of document.querySelectorAll('.tabs button'))b.onclick=()=>{minutes=Number(b.dataset.min);document.querySelectorAll('.tabs button').forEach(t=>t.classList.toggle('on',t===b));displayGraph()};
go(0);


document.querySelectorAll('.ic').forEach(e=>e.innerHTML=icon(+e.dataset.i));
refresh(); setupCreateForm(); setInterval(refresh, 8000); setInterval(()=>{if(current===3&&!document.hidden&&!auditPage)refreshAudit()},30000);

const fs=require('fs'),vm=require('vm'),assert=require('assert');
for(const path of process.argv.slice(2)){
 const source=fs.readFileSync(path,'utf8'), start=source.indexOf('const usersPageSize=20;'),end=source.indexOf('const metricHistory=',start);
 assert(start>=0&&end>start,path);
 class Element{constructor(){this.children=[];this.listeners={};this.value='';this.textContent='';this.style={};this.hidden=false} append(...xs){this.children.push(...xs)} replaceChildren(...xs){this.children=[...xs]} after(node){this.afterNode=node} setAttribute(){} addEventListener(event,fn){this.listeners[event]=fn} click(){this.listeners.click?.()} }
 const ids={search:new Element(),filter:new Element(),sort:new Element(),users:new Element()};ids.filter.value='all';ids.sort.value='name';const wrap=new Element();
 const document={getElementById:id=>ids[id],querySelector:()=>wrap,createElement:()=>new Element()};
 const ctx={document,latest:null,staffData:null,deletionAvailable:false,switchingAvailable:false,pauseStateKnown:true,switchInFlight:new Set(),staffTitleFor:()=>'',bytes:n=>String(n),cell:(row,value)=>{const td=new Element();td.textContent=value;row.append(td)},Date,URLSearchParams};
 vm.createContext(ctx);vm.runInContext(source.slice(start,end),ctx);
 ctx.latest=Array.from({length:45},(_,i)=>({name:'user'+String(i).padStart(2,'0'),ip:'10.0.0.'+i,key:String(i),active:true,from_client:0,to_client:0,handshake:0,config_available:false}));
 vm.runInContext('renderUsers(latest)',ctx);assert.equal(ids.users.children.length,20);const [count,more,collapse]=wrap.afterNode.children;assert.equal(count.textContent,'Показано 20 из 45');assert.equal(more.hidden,false);assert.equal(collapse.hidden,true);
 more.click();assert.equal(ids.users.children.length,40);more.click();assert.equal(ids.users.children.length,45);assert.equal(more.hidden,true);collapse.click();assert.equal(ids.users.children.length,20);
 ids.search.value='user44';ids.search.listeners.input();assert.equal(ids.users.children.length,1);assert.equal(count.textContent,'Показано 1 из 1');assert.equal(more.hidden,true);
 ids.search.value='none';ids.search.listeners.input();assert.equal(ids.users.children.length,1);assert.equal(count.textContent,'Показано 0 из 0');
 console.log('OK',path);
}

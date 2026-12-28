'use strict';
{
const W=Wache, $=s=>document.querySelector(s), OWNER='ntsv2014';
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const slug=n=>String(n||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/ß/g,'ss').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
// Repos, die der GitHub-Schlüssel einer Person für die App braucht
const APPS={einkauf:{t:'Einkaufsliste',url:'/einkaufsliste/',r:()=>['einkaufsliste-daten']},todo:{t:'To-do',url:'/todo/',r:n=>['todo-familie','todo-'+slug(n)]},
  tickets:{t:'Tickets',url:'/tickets/',r:()=>['tickets-daten']},musterdepot:{t:'Musterdepot',url:'/musterdepot-app/',r:()=>['musterdepot'],nurAdmin:true},
  schule:{t:'School Desk',url:'/klassenarbeiten/',r:()=>['klassenarbeiten-daten']},nk:{t:'Nebenkosten',url:'/nebenkosten/',r:()=>['nebenkosten-daten'],nurAdmin:true}};
const TOK=/^(github_pat_|gh[a-z]_)\w{20,}$/, rein=s=>s.replace(/[\s"'„“]/g,'');
const b64=u=>btoa(String.fromCharCode(...u)), unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const b64u=u=>b64(u).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''), unb64u=s=>unb64(s.replace(/-/g,'+').replace(/_/g,'/'));
const enc=new TextEncoder(), dec=new TextDecoder();
const datum=d=>{if(!d) return 'nie';const h=W.heute();if(d===h) return 'heute';const n=Math.round((new Date(h)-new Date(d))/864e5);return n===1?'gestern':d.split('-').reverse().join('.')};
let cfg=W.lies('einkauf.cfg'), z=null, liste=null, ich='', meinHash='', admin=false, tk=null, familie=null, tt=0;
function toast(t){const e=$('#toast');e.textContent=t;e.hidden=false;clearTimeout(tt);tt=setTimeout(()=>e.hidden=true,4000)}

/* ---------- Tresor: ein zufälliger Schlüssel (tk) verschlüsselt die GitHub-Schlüssel der Familie und den Familienschlüssel.
   Er selbst liegt in z.tresor, verschlüsselt mit einem Schlüssel, der aus dem GitHub-Schlüssel des Administrators entsteht. ---------- */
const AES=raw=>crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
const zu=async(k,b)=>{const iv=crypto.getRandomValues(new Uint8Array(12));return {iv:b64(iv),ct:b64(new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},k,b)))}};
const auf=async(k,x)=>new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(x.iv)},k,unb64(x.ct)));
const ausToken=async(art,t)=>AES(await crypto.subtle.digest('SHA-256',enc.encode(art+'|'+t)));
const tresorAuf=async(z,t)=>auf(await ausToken('schluessel-tresor',t),z.tresor);
const eintrag=n=>Object.entries(z.keys||{}).filter(([,k])=>k.n===n).sort((a,b)=>b[1].ts-a[1].ts)[0]; // [Hash, Eintrag]
const tokenVon=async n=>{const e=eintrag(n);return e?dec.decode(await auf(await AES(tk),e[1])):''};

/* Familienschlüssel der Tickets-App aus demselben Browser */
async function kv(mode,f){
  const d=await new Promise((ok,no)=>{const r=indexedDB.open('tickets',1);r.onupgradeneeded=()=>r.result.createObjectStore('kv');r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)});
  try{return await new Promise((ok,no)=>{const t=d.transaction('kv',mode),r=f(t.objectStore('kv'));t.oncomplete=()=>ok(r?.result);t.onerror=t.onabort=()=>no(t.error)})}finally{d.close()}
}
const familienKey=async()=>{try{const r=await kv('readonly',s=>s.get('roh'));return r?.length===32?r:null}catch{return null}};

// Kalender-Schlüssel aus School Desk (43 Zeichen)
const kalKey=()=>{const k=(localStorage.getItem('ka.kalkey')||'').trim();return /^[\w-]{43}$/.test(k)?k:''};

/* ---------- GitHub ---------- */
async function status(repo,t){try{return (await fetch(`https://api.github.com/repos/${OWNER}/${repo}`,{cache:'no-store',headers:W.kopf(t)})).status}catch{return 0}}
async function zugriff(n,t){ // {app:true|false}; wirft bei ungültigem Schlüssel
  const o={}; let tot=0;
  await Promise.all(Object.entries(APPS).filter(([,a])=>!a.nurAdmin||n===z?.admin).map(async([k,a])=>{const s=await Promise.all(a.r(n).map(r=>status(r,t)));if(s.includes(0)) tot=1;if(s.includes(401)) tot=2;o[k]=s.every(x=>x===200)}));
  if(tot===2) throw new Error('GitHub lehnt diesen Schlüssel ab. Er ist ungültig, abgelaufen oder widerrufen.'); if(tot) throw new Error('Keine Verbindung zu GitHub.');
  return o;
}
const pfad=(repo,f)=>`https://api.github.com/repos/${OWNER}/${repo}/contents/${f}`;
async function holeJson(repo,t){const r=await fetch(pfad(repo,'liste.json'),{cache:'no-store',headers:W.kopf(t)});if(!r.ok) throw Object.assign(new Error('GitHub antwortet mit '+r.status),{status:r.status});const j=await r.json();return {d:JSON.parse(dec.decode(unb64(j.content.replace(/\s/g,'')))),sha:j.sha}}
async function aendereJson(repo,t,msg,fn){
  for(let i=0;i<5;i++){
    const {d,sha}=await holeJson(repo,t); if(fn(d)===false) return;
    let s='';for(const b of enc.encode(JSON.stringify(d,null,1))) s+=String.fromCharCode(b);
    const r=await fetch(pfad(repo,'liste.json'),{method:'PUT',headers:W.kopf(t),body:JSON.stringify({message:msg,content:btoa(s),sha})});
    if(r.ok) return; if(r.status!==409&&r.status!==422) throw new Error('GitHub antwortet mit '+r.status);
    await new Promise(r=>setTimeout(r,400*(i+1)));
  }
  throw new Error('Speichern hat nicht geklappt, bitte noch einmal versuchen.');
}
async function aendere(msg,fn){z=await W.aendere(cfg.token,msg,fn);zeichne()}

/* ---------- Dialog ---------- */
const dlg=$('#dlg');
function dialog(html){dlg.innerHTML=html;if(!dlg.open) dlg.showModal();dlg.querySelectorAll('[data-zu]').forEach(b=>b.onclick=()=>dlg.close())}
dlg.addEventListener('close',()=>dlg.innerHTML='');
// führt f aus, sperrt solange den Knopf und zeigt Fehler im Dialog
async function mache(b,f){const e=dlg.querySelector('.err');if(e) e.textContent='';b.disabled=true;try{await f()}catch(x){const e=dlg.querySelector('.err');if(e) e.textContent=x.message;else toast(x.message)}b.disabled=false}
const frage=(titel,text,ja,f,rot=true)=>{dialog(`<h3>${esc(titel)}</h3><p>${text}</p><p class="err" role="alert"></p><div class="reihe"><button class="btn sec" data-zu>Abbrechen</button><button class="btn${rot?' rot':''}" id="ja">${esc(ja)}</button></div>`);$('#ja').onclick=e=>mache(e.target,async()=>{await f();dlg.close()})};

/* ---------- Übersicht ---------- */
const personen=()=>[...new Set([z.admin,...Object.values(liste.geraete||{}).map(g=>g.name),...Object.values(z.keys||{}).map(k=>k.n),...Object.values(z.geraete||{}).map(g=>g.p)].filter(Boolean))].sort((a,b)=>(b===z.admin)-(a===z.admin)||a.localeCompare(b,'de'));
const gName=g=>g.name||g.typ||'Gerät';
const benutzt=g=>Object.entries(g.apps||{}).sort((a,b)=>b[1].localeCompare(a[1])).map(([k,d])=>`${APPS[k]?.t||k} ${datum(d)}`).join(' · ')||'noch nicht benutzt';
const letzte=g=>Object.values(g.apps||{}).sort().pop()||'';
// Apps, die auf diesem Gerät angemeldet sind, zum Öffnen
const appListe=()=>{const l=Object.keys(APPS).filter(k=>W.lies(W.CFG[k])?.token&&(admin||!APPS[k].nurAdmin)&&!(k==='nk'&&W.mieter()));return l.length?`<h2>Apps auf diesem Gerät</h2><div class="apps">${l.map(k=>`<a class="btn sec" href="${APPS[k].url}">${APPS[k].t}</a>`).join('')}</div>`:''};
function zeichne(){
  if(!z) return;
  const al=appListe();
  $('#main').innerHTML=`${al&&`<section class="card oben">${al}</section>`}<div class="gitter">${personen().map(n=>{
    const ds=Object.entries(z.geraete||{}).filter(([,g])=>g.p===n).sort((a,b)=>letzte(b[1]).localeCompare(letzte(a[1]))), sp=z.sperre?.[n];
    return `<section class="card"><h2>${esc(n)}${sp?'<span class="marke rot">gesperrt</span>':n===z.admin?'<span class="marke">Administrator</span>':''}</h2>
      ${eintrag(n)?'':'<p class="note">Der GitHub-Schlüssel ist hier noch nicht hinterlegt. Zum Einrichten neuer Geräte wird er einmal gebraucht.</p>'}
      ${ds.map(([id,g])=>`<button class="g" data-g="${esc(id)}"><span><b>${esc(gName(g))}</b>${id===W.geraet()?' <span class="marke">dieses Gerät</span>':''}${g.gesperrt?' <span class="marke rot">gesperrt</span>':''}<small>${esc(benutzt(g))}</small></span><i>›</i></button>`).join('')||`<p class="note">${z.fuer==='alle'||n===z.admin?'Noch kein Gerät gesehen.':'Geräte erscheinen, sobald die Übersicht für die Familie eingeschaltet ist.'}</p>`}
      <div class="reihe"><button class="btn" data-ein="${esc(n)}"${sp?' disabled':''}>Gerät einrichten</button><button class="btn sec" data-p="${esc(n)}">Verwalten</button></div></section>`}).join('')}
    <section class="card"><h2>Übersicht</h2><p class="note">${z.fuer==='alle'?'Eingeschaltet für die ganze Familie. Jedes Gerät trägt einmal am Tag je App ein, dass sie benutzt wurde. Uhrzeiten und Inhalte werden nicht erfasst.':`Zurzeit werden nur Ihre eigenen Geräte erfasst. Für die ganze Familie wird je Gerät und App der letzte Tag der Benutzung gespeichert, keine Uhrzeiten oder Inhalte.`}</p>
      <button class="btn sec" id="fuer">${z.fuer==='alle'?'Nur noch meine Geräte':'Für die ganze Familie einschalten'}</button><button class="btn sec" id="neuP">Person hinzufügen</button></section></div>`;
  document.querySelectorAll('[data-g]').forEach(b=>b.onclick=()=>zeigGeraet(b.dataset.g));
  document.querySelectorAll('[data-ein]').forEach(b=>b.onclick=()=>einrichten(b.dataset.ein));
  document.querySelectorAll('[data-p]').forEach(b=>b.onclick=()=>zeigPerson(b.dataset.p));
  $('#fuer').onclick=e=>mache(e.target,()=>aendere('Übersicht umgestellt',z=>{z.fuer=z.fuer==='alle'?'admin':'alle'}));
  $('#neuP').onclick=()=>{dialog(`<h3>Person hinzufügen</h3><label for="nn">Name</label><input id="nn" autocomplete="off"><p class="err" role="alert"></p><div class="reihe"><button class="btn sec" data-zu>Abbrechen</button><button class="btn" id="ja">Weiter</button></div>`);
    $('#ja').onclick=()=>{const n=$('#nn').value.trim();if(n) schluesselDialog(personen().find(p=>p.toLowerCase()===n.toLowerCase())||n)}};
}
function zeigGeraet(id){
  const g=z.geraete[id], selbst=id===W.geraet();
  dialog(`<h3>${esc(gName(g))}</h3><p class="note">${esc(g.p)} · ${esc(g.typ||'')}<br>eingerichtet ${datum(g.seit)}<br>${esc(benutzt(g))}</p>
    <label for="gn">Name des Geräts</label><input id="gn" value="${esc(g.name||'')}" placeholder="z. B. Lenovo" autocomplete="off"><p class="err" role="alert"></p>
    <button class="btn" id="gs">Speichern</button>
    ${selbst?'<p class="note">Dieses Gerät benutzen Sie gerade, deshalb lässt es sich hier nicht sperren.</p>':`<button class="btn ${g.gesperrt?'sec':'rot'}" id="gb">${g.gesperrt?'Entsperren':'Gerät sperren'}</button>${g.gesperrt?'':'<button class="btn sec" id="gw">Aus der Liste entfernen</button>'}`}
    <button class="btn sec" data-zu>Schließen</button>`);
  $('#gs').onclick=e=>mache(e.target,async()=>{const n=$('#gn').value.trim();await aendere('Gerät benannt',z=>{if(!z.geraete?.[id]) return false;z.geraete[id].name=n});dlg.close()});
  if(selbst) return;
  $('#gb').onclick=e=>g.gesperrt?mache(e.target,async()=>{await aendere('Gerät entsperrt',z=>{delete z.geraete[id].gesperrt});dlg.close();toast('Entsperrt. Das Gerät jetzt neu einrichten.')})
    :frage('Gerät sperren?',`„${esc(gName(g))}“ wird beim nächsten Öffnen einer App abgemeldet und lässt sich nicht neu anmelden, bis Sie es entsperren.</p><p class="note">Bei Verlust oder Diebstahl zusätzlich unter „Verwalten“ den Schlüssel der Person widerrufen. Erst das sperrt sicher.`,'Sperren',()=>aendere('Gerät gesperrt',z=>{z.geraete[id].gesperrt=W.heute()}));
  if($('#gw')) $('#gw').onclick=e=>mache(e.target,async()=>{await aendere('Gerät entfernt',z=>{delete z.geraete[id]});dlg.close()});
}
async function zeigPerson(n){
  const e=eintrag(n), sp=z.sperre?.[n], selbst=n===z.admin;
  dialog(`<h3>${esc(n)}</h3>${e?`<p class="note">GitHub-Schlüssel hinterlegt ${datum(e[1].am)}</p><ul class="z" id="zl"><li>Prüfe Zugriff …</li></ul>`:'<p class="note">Kein GitHub-Schlüssel hinterlegt.</p>'}<p class="err" role="alert"></p>
    <button class="btn sec" id="ps">${e?'Schlüssel erneuern':'Schlüssel hinterlegen'}</button>
    ${selbst?'':`<button class="btn ${sp?'sec':'rot'}" id="pb">${sp?'Person entsperren':'Person sperren'}</button>${e?'<button class="btn rot" id="pw">Schlüssel endgültig widerrufen</button>':''}`}
    <button class="btn sec" data-zu>Schließen</button>`);
  $('#ps').onclick=()=>schluesselDialog(n);
  if(!selbst){
    $('#pb').onclick=ev=>sp?mache(ev.target,async()=>{await aendere('Person entsperrt',z=>{delete z.sperre[n]});dlg.close();toast('Entsperrt. Die Geräte jetzt neu einrichten.')})
      :frage(n+' sperren?','Alle Geräte werden beim nächsten Öffnen einer App abgemeldet. Das lässt sich wieder aufheben.','Sperren',()=>aendere('Person gesperrt',z=>{(z.sperre??={})[n]={am:W.heute(),h:[...new Set([...Object.entries(liste.geraete||{}).filter(([,g])=>g.name===n).map(([h])=>h),...Object.entries(z.keys||{}).filter(([,k])=>k.n===n).map(([h])=>h),...Object.values(z.geraete||{}).filter(g=>g.p===n).map(g=>g.h)])].filter(h=>h&&h!==meinHash)}}));
    if(e) $('#pw').onclick=()=>frage('Schlüssel widerrufen?',`GitHub macht den Schlüssel von ${esc(n)} sofort und für immer ungültig, auf allen Geräten. Danach braucht ${esc(n)} einen neuen.`,'Endgültig widerrufen',()=>widerrufe(n,e[0]));
  }
  if(e) try{
    const o=await zugriff(n,await tokenVon(n)); if($('#zl')) $('#zl').innerHTML=Object.entries(o).map(([k,v])=>`<li><span class="${v?'ja':'nein'}">${v?'✓':'✗'}</span>${APPS[k].t}${v?'':' · kein Zugriff'}</li>`).join('');
  }catch(x){if($('#zl')) $('#zl').innerHTML=`<li class="err">${esc(x.message)}</li>`}
}
async function widerrufe(n,h){
  const t=await tokenVon(n); let r=null;
  // GitHub nimmt das nur ohne Anmeldung an
  try{r=await fetch('https://api.github.com/credentials/revoke',{method:'POST',headers:{Accept:'application/vnd.github+json','Content-Type':'application/json'},body:JSON.stringify({credentials:[t]})})}catch{}
  // GitHub arbeitet den Auftrag im Hintergrund ab: erst als erledigt melden, wenn der Schlüssel wirklich abgelehnt wird
  let tot=false; if(r?.ok) for(let i=0;i<6&&!tot;i++){tot=await status('einkaufsliste-daten',t)===401;if(!tot) await new Promise(r=>setTimeout(r,2000))}
  if(!tot){const e=new Error(r?.ok?'GitHub hat den Auftrag angenommen, der Schlüssel gilt aber noch. Bitte in einer Minute unter „Verwalten“ nachsehen.':'Das ging von hier aus nicht. Bitte den Schlüssel bei GitHub löschen: Settings → Developer settings → Personal access tokens.');throw e}
  await aendere('Schlüssel widerrufen',z=>{delete z.keys[h]}); toast('Der Schlüssel ist widerrufen.');
}

/* ---------- GitHub-Schlüssel hinterlegen oder erneuern ---------- */
function schluesselDialog(n){
  const a=n===z.admin, repos=[...new Set(Object.values(APPS).filter(x=>!x.nurAdmin||a).flatMap(x=>x.r(n)))];
  const u='https://github.com/settings/personal-access-tokens/new?'+new URLSearchParams({name:'Familien-Apps '+n,description:'Einkaufsliste, To-do, Tickets, School Desk',target_name:OWNER,expires_in:'none',contents:'write',...(a?{actions:'write'}:{})});
  dialog(`<h3>GitHub-Schlüssel für ${esc(n)}</h3><p><b>1.</b> Bei GitHub anlegen. Name und Rechte sind ausgefüllt. Unter „Repository access“ bitte „Only select repositories“ und diese auswählen:</p>
    <ul class="z">${repos.map(r=>`<li>• ${esc(r)}</li>`).join('')}${a?'<li>• die Postfächer der Mieter (nk-postfach-…)</li>':''}</ul><a class="btn sec" href="${esc(u)}" target="_blank" rel="noopener">Bei GitHub öffnen</a>
    <p><b>2.</b> Den Schlüssel dort kopieren und hier einfügen. Einen vorhandenen Schlüssel aus dem Passwort-Manager können Sie genauso einfügen.</p>
    <input id="kt" type="password" autocomplete="new-password" placeholder="github_pat_…" aria-label="GitHub-Schlüssel"><p class="err" role="alert"></p>
    <div class="reihe"><button class="btn sec" data-zu>Abbrechen</button><button class="btn" id="ko">Speichern</button></div>`);
  $('#ko').onclick=e=>mache(e.target,async()=>{
    const t=rein($('#kt').value); if(!TOK.test(t)) throw new Error('Das ist kein GitHub-Schlüssel. Er beginnt mit „github_pat_“.');
    const h=await W.hash(t), fremd=z.keys?.[h]?.n||liste.geraete?.[h]?.name; if(fremd&&fremd!==n) throw new Error('Dieser Schlüssel gehört schon '+fremd+'.');
    const o=await zugriff(n,t); if(!o.einkauf) throw new Error('Der Schlüssel darf „einkaufsliste-daten“ nicht lesen. Bitte bei GitHub die Repositories ergänzen.');
    await speichereToken(n,t,h); dlg.close();
    const f=Object.entries(o).filter(([,v])=>!v).map(([k])=>APPS[k].t); toast(f.length?'Gespeichert. Ohne Zugriff auf: '+f.join(', '):'Schlüssel gespeichert');
  });
}
async function speichereToken(n,t,h){
  const a=n===z.admin, alt=a?meinHash:eintrag(n)?.[0]||Object.entries(liste.geraete||{}).find(([,g])=>g.name===n)?.[0];
  // Rolle und Anmeldung auf den neuen Schlüssel übertragen, sonst hielte die Einkaufsliste ihn für einen neuen Nutzer
  const um=(rolle)=>d=>{const g=d.geraete??={}, v=g[alt]; if(g[h]||!v) return false; g[h]={...v,name:n,...(rolle?{rolle:v.rolle}:{})}; if(!a) delete g[alt]};
  if(alt&&alt!==h){await aendereJson('einkaufsliste-daten',cfg.token,'Schlüssel erneuert: '+n,um(true));await aendereJson('todo-familie',cfg.token,'Schlüssel erneuert: '+n,um(false)).catch(x=>{if(x.status!==404&&x.status!==403) throw x})}
  const e={n,am:W.heute(),ts:Date.now(),...await zu(await AES(tk),enc.encode(t))}, wrap=a?await zu(await ausToken('schluessel-tresor',t),tk):null;
  await aendere('Schlüssel hinterlegt',z=>{z.keys??={};for(const k in z.keys) if(z.keys[k].n===n) delete z.keys[k];z.keys[h]=e;if(wrap) z.tresor=wrap});
  if(a&&h!==meinHash){
    for(const [k,s] of Object.entries(W.CFG)){const c=W.lies(s);if(c?.token&&!(k==='nk'&&W.mieter())) localStorage.setItem(s,JSON.stringify({...c,token:t}))}
    cfg=W.lies('einkauf.cfg'); meinHash=h;
  }
  liste=(await holeJson('einkaufsliste-daten',cfg.token)).d; zeichne();
}

/* ---------- Gerät einrichten: Link und QR-Code. Alles steht hinter dem #, geht also an keinen Server. ---------- */
async function einrichten(n){
  if(!eintrag(n)) return schluesselDialog(n);
  dialog(`<h3>Gerät für ${esc(n)} einrichten</h3><p class="note">Prüfe den Schlüssel …</p><p class="err" role="alert"></p><button class="btn sec" data-zu>Schließen</button>`);
  try{
    const t=await tokenVon(n), o=await zugriff(n,t), apps=Object.keys(o).filter(k=>o[k]);
    if(!apps.length) throw new Error('Dieser Schlüssel hat auf keine App Zugriff. Bitte unter „Verwalten“ erneuern.');
    const fs=apps.includes('tickets')?familie||(z.fs?await auf(await AES(tk),z.fs).catch(()=>null):null):null;
    const kk=apps.includes('schule')?kalKey()||(z.kk?dec.decode(await auf(await AES(tk),z.kk).catch(()=>new Uint8Array())):''):'';
    const link=location.origin+location.pathname+'#ein='+b64u(enc.encode(JSON.stringify({n,t,a:apps,...(fs?{f:b64u(fs)}:{}),...(kk?{k:kk}:{})})));
    const q=qrcode(0,'L'); q.addData(link); q.make();
    dialog(`<h3>Gerät für ${esc(n)} einrichten</h3><p>Mit der Kamera des neuen Geräts scannen oder den Link dort in Chrome öffnen.</p><div class="qr">${q.createSvgTag({cellSize:4,margin:0,scalable:true})}</div>
      <p class="note">Meldet an: ${apps.map(k=>APPS[k].t).join(', ')}.${apps.includes('tickets')&&!fs?' Der Familienschlüssel für Tickets fehlt auf diesem Gerät, er muss dort extra eingerichtet werden.':''}${apps.includes('schule')&&!kk?' Der Kalender-Schlüssel für School Desk fehlt auf diesem Gerät.':''} Der Code enthält die Schlüssel. Bitte nur direkt an ${esc(n)} geben und nicht fotografieren.</p><p class="err" role="alert"></p>
      <div class="reihe"><button class="btn sec" id="lk">Link kopieren</button>${navigator.share?'<button class="btn sec" id="lt">Teilen</button>':''}</div><button class="btn" data-zu>Fertig</button>`);
    $('#lk').onclick=e=>mache(e.target,async()=>{await navigator.clipboard.writeText(link);toast('Link kopiert')});
    if($('#lt')) $('#lt').onclick=()=>navigator.share({title:'Familien-Apps für '+n,url:link}).catch(()=>{});
  }catch(x){const e=dlg.querySelector('.err');if(e){e.textContent=x.message;dlg.querySelector('.note').remove()}}
}
const IOS=/iPhone|iPad|iPod/.test(navigator.userAgent)||navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1;
function lesLink(s){try{const v=JSON.parse(dec.decode(unb64u(/#ein=([\w-]+)/.exec(s)[1])));return v.n&&TOK.test(v.t)&&Array.isArray(v.a)?v:null}catch{return null}}
function annehmen(v){
  const bisher=W.lies('einkauf.cfg')?.name, apps=v.a.filter(k=>APPS[k]);
  if(IOS){ // Apps auf dem Home-Bildschirm haben dort je einen eigenen Speicher
    const inv=b64(enc.encode(JSON.stringify({n:v.n,o:OWNER,r:'einkaufsliste-daten',p:'liste.json',t:v.t})));
    $('#main').innerHTML=`<div class="eng card"><h3>Hallo ${esc(v.n)}!</h3><p>Auf dem iPhone und iPad wird jede App einzeln eingerichtet. Bitte antippen und der Anleitung folgen:</p>${apps.filter(k=>['einkauf','todo','schule'].includes(k)).map(k=>`<a class="btn" href="${APPS[k].url}#invite=${esc(encodeURIComponent(inv))}">${APPS[k].t}</a>`).join('')}</div>`; return;
  }
  $('#main').innerHTML=`<div class="eng card"><h3>Hallo ${esc(v.n)}!</h3><p>Dieses Gerät wird angemeldet für: ${apps.map(k=>APPS[k].t).join(', ')}.</p>
    ${bisher&&bisher!==v.n?`<p class="err">Bisher ist hier ${esc(bisher)} angemeldet. Das wird ersetzt.</p>`:''}<label for="gn">Name des Geräts</label><input id="gn" value="${esc(W.typ().split(' · ')[0])}" autocomplete="off"><p class="err" id="fe" role="alert"></p><button class="btn" id="los">Einrichten</button></div>`;
  $('#los').onclick=async e=>{
    e.target.disabled=true; $('#fe').textContent='';
    try{
      const id=W.geraet(), h=await W.hash(v.t), name=$('#gn').value.trim();
      await W.aendere(v.t,'Gerät eingerichtet',z=>{
        if(W.gesperrt(z,id,v.n,h)) throw new Error('Dieses Gerät ist gesperrt. Es muss zuerst entsperrt werden.');
        const g=(z.geraete??={})[id]??={seit:W.heute(),apps:{}}; Object.assign(g,{p:v.n,h,typ:W.typ(),name});
      });
      // erst jetzt etwas auf dem Gerät ändern
      const c=(repo,mehr)=>({owner:OWNER,repo,token:v.t,...mehr}), setz=(k,w)=>localStorage.setItem(W.CFG[k],JSON.stringify(w));
      if(v.a.includes('tickets')&&v.f) await kv('readwrite',s=>s.put(unb64u(v.f),'neuerRoh'));
      setz('einkauf',c('einkaufsliste-daten',{path:'liste.json',name:v.n}));
      if(v.a.includes('todo')) setz('todo',{name:v.n,token:v.t}); if(v.a.includes('tickets')) setz('tickets',c('tickets-daten')); if(v.a.includes('musterdepot')) setz('musterdepot',c('musterdepot',{from:'einkauf'}));
      if(v.a.includes('schule')){setz('schule',{name:v.n,token:v.t});if(/^[\w-]{43}$/.test(v.k||'')) localStorage.setItem('ka.kalkey',v.k)}
      if(v.a.includes('nk')&&!W.mieter()) setz('nk',{rolle:'vermieter',token:v.t});
      localStorage.setItem(W.OK,h);
      $('#main').innerHTML=`<div class="eng card"><h3>Fertig, ${esc(v.n)}!</h3><p>Dieses Gerät ist angemeldet. App öffnen und im Browser-Menü „Zum Startbildschirm hinzufügen“ oder „Installieren“ wählen:</p>${apps.map(k=>`<a class="btn sec" href="${APPS[k].url}">${APPS[k].t}</a>`).join('')}</div>`;
    }catch(x){$('#fe').textContent=x.status===401?'GitHub lehnt den Schlüssel in diesem Link ab. Bitte einen neuen Link geben lassen.':x.status===404?'Der Schlüssel in diesem Link hat keinen Zugriff.':x instanceof TypeError?'Keine Verbindung zu GitHub.':x.message;e.target.disabled=false}
  };
}

/* ---------- Start ---------- */
const karte=h=>$('#main').innerHTML=`<div class="eng card">${h}</div>`;
async function einschalten(){
  const roh=crypto.getRandomValues(new Uint8Array(32)), k=await AES(roh);
  const n={v:1,admin:ich,fuer:'admin',tresor:await zu(await ausToken('schluessel-tresor',cfg.token),roh),keys:{},geraete:{},sperre:{}};
  n.keys[meinHash]={n:ich,am:W.heute(),ts:Date.now(),...await zu(k,enc.encode(cfg.token))};
  // offene Einladungen der Einkaufsliste mitnehmen
  const ek=await ausToken('einkauf-einladung',cfg.token);
  for(const e of liste.einladungen||[]) try{const t=dec.decode(await auf(ek,e));n.keys[await W.hash(t)]={n:e.n,am:e.am||W.heute(),ts:Date.now(),...await zu(k,enc.encode(t))}}catch{}
  if(!await W.schreibe(cfg.token,n,null,'Schlüssel-Verwaltung eingeschaltet')) throw new Error('Es gibt schon eine Verwaltung. Bitte die Seite neu laden.');
  await laden();
}
async function laden(){
  cfg=W.lies('einkauf.cfg'); z=null; admin=false;
  if(!cfg?.token) return keinZugang();
  try{
    meinHash=await W.hash(cfg.token);
    const [a,l]=await Promise.all([W.lade(cfg.token).catch(e=>{if(e.status===404) return null;throw e}),holeJson('einkaufsliste-daten',cfg.token)]);
    liste=l.d; ich=liste.geraete?.[meinHash]?.name||cfg.name||''; admin=liste.geraete?.[meinHash]?.rolle==='admin';
    if(a&&W.gesperrt(a.z,W.geraet(),ich,meinHash)){await W.abmelden();return gesperrt()}
    if(!admin) return karte(`<h3>Hallo ${esc(ich)}!</h3><p>Dieses Gerät ist angemeldet.${a?.z.geraete?.[W.geraet()]?' Zuletzt benutzt: '+esc(benutzt(a.z.geraete[W.geraet()]))+'.':''}</p><p class="note">Verwalten lässt sich alles nur mit dem Administrator-Schlüssel.</p>${appListe()}`);
    // To-do und School Desk merken sich die Rolle; nach einem Schlüsselwechsel kann dort noch „mitglied“ stehen
    for(const k of ['todo','schule']){const c=W.lies(W.CFG[k]);if(c?.token===cfg.token&&c.rolle!=='admin') localStorage.setItem(W.CFG[k],JSON.stringify({...c,rolle:'admin'}))}
    if(!a){karte(`<h3>Schlüssel verwalten</h3><p>Hier sehen Sie, wer welche App auf welchem Gerät benutzt, richten neue Geräte per QR-Code ein und sperren Geräte.</p><p class="note">Die GitHub-Schlüssel werden verschlüsselt in „einkaufsliste-daten“ abgelegt und lassen sich nur mit Ihrem eigenen Schlüssel öffnen. Zunächst werden nur Ihre Geräte erfasst.</p><p class="err" id="fe" role="alert"></p><button class="btn" id="an">Einschalten</button>`);
      $('#an').onclick=async e=>{e.target.disabled=true;try{await einschalten()}catch(x){$('#fe').textContent=x.message;e.target.disabled=false}};return}
    try{tk=await tresorAuf(a.z,cfg.token)}catch{return neuerTresor(a.z)}
    z=a.z; familie=await familienKey();
    // Familien- und Kalender-Schlüssel mit in den Tresor, damit sie auch von anderen Admin-Geräten aus weitergegeben werden können
    for(const [n,b] of [['fs',familie],['kk',kalKey()&&enc.encode(kalKey())]]) if(b&&!z[n]){const f=await zu(await AES(tk),b);z=await W.aendere(cfg.token,'Schlüssel hinterlegt',x=>{if(x[n]) return false;x[n]=f})}
    // das Gerät, auf dem man verwaltet, gleich mit anzeigen
    const id=W.geraet(); if(!z.geraete?.[id]) z=await W.aendere(cfg.token,'Gerät eingetragen',x=>{if(x.geraete?.[id]) return false;(x.geraete??={})[id]={p:ich,h:meinHash,typ:W.typ(),seit:W.heute(),apps:{}}});
    if(!dlg.open) zeichne();
  }catch(e){karte(`<h3>Kein Zugriff</h3><p>${e.status===401?'GitHub lehnt den GitHub-Schlüssel auf diesem Gerät ab. Er ist ungültig, abgelaufen oder widerrufen.':e instanceof TypeError?'Keine Verbindung zu GitHub.':esc(e.message)}</p><button class="btn" id="nochmal">Noch einmal versuchen</button>`);$('#nochmal').onclick=laden;if(e.status===401) eingabe()}
}
function neuerTresor(alt){
  karte(`<h3>Tresor lässt sich nicht öffnen</h3><p>Er wurde mit einem anderen GitHub-Schlüssel angelegt. Geräte und Sperren bleiben erhalten, die hinterlegten Schlüssel der Familie müssten Sie neu eintragen.</p><p class="err" id="fe" role="alert"></p><button class="btn rot" id="nt">Tresor neu anlegen</button>`);
  $('#nt').onclick=async e=>{e.target.disabled=true;try{const roh=crypto.getRandomValues(new Uint8Array(32)), w=await zu(await ausToken('schluessel-tresor',cfg.token),roh), k={n:ich,am:W.heute(),ts:Date.now(),...await zu(await AES(roh),enc.encode(cfg.token))};
    await W.aendere(cfg.token,'Tresor neu angelegt',z=>{z.tresor=w;z.keys={[meinHash]:k};delete z.fs;delete z.kk});await laden()}catch(x){$('#fe').textContent=x.message;e.target.disabled=false}};
}
function eingabe(){
  $('#main').firstElementChild.insertAdjacentHTML('beforeend','<label for="li">Einrichtungs-Link</label><input id="li" autocomplete="off" placeholder="https://…#ein=…"><p class="err" id="le" role="alert"></p>');
  $('#li').oninput=()=>{const v=lesLink($('#li').value);if(v) annehmen(v);else $('#le').textContent=$('#li').value?'Das ist kein gültiger Einrichtungs-Link.':''};
}
const keinZugang=()=>{karte('<h3>Dieses Gerät ist noch nicht angemeldet</h3><p>Den QR-Code oder Link von einem Administrator-Gerät öffnen oder den Link hier einfügen.</p>');eingabe()};
const gesperrt=()=>{karte('<h3>Dieses Gerät ist gesperrt</h3><p>Die Familien-Apps sind hier abgemeldet. Nach dem Entsperren lässt sich das Gerät mit einem neuen Link wieder einrichten.</p>');eingabe()};
function los(){
  const h=location.hash; if(h) history.replaceState(null,'',location.pathname); // Schlüssel sofort aus der Adresse nehmen
  const v=lesLink(h); if(v) return annehmen(v); if(h==='#gesperrt'&&!W.lies('einkauf.cfg')) return gesperrt(); laden();
}
addEventListener('hashchange',()=>{if(location.hash) los()});
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&z&&!dlg.open) laden()});
if('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(()=>{});
los();
}

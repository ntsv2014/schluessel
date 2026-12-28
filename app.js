'use strict';
{
const W=Wache, $=s=>document.querySelector(s), OWNER='ntsv2014';
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const slug=n=>String(n||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/ß/g,'ss').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
// Repos, die der GitHub-Schlüssel einer Person für die App braucht
const APPS={einkauf:{t:'Einkaufsliste',url:'/einkaufsliste/',r:()=>['einkaufsliste-daten']},todo:{t:'To-do',url:'/todo/',r:n=>['todo-familie','todo-'+slug(n)]},
  tickets:{t:'Tickets',url:'/tickets/',r:()=>['tickets-daten']},musterdepot:{t:'Musterdepot',url:'/musterdepot-app/',r:()=>['musterdepot'],nurAdmin:true},
  schule:{t:'School Desk',url:'/klassenarbeiten/',r:()=>['klassenarbeiten-daten']},nk:{t:'Nebenkosten',url:'/nebenkosten/',r:()=>['nebenkosten-daten'],nurAdmin:true}};
// Apps, die eine Person bekommt; ohne eigene Auswahl alle, die nicht nur für den Administrator sind
const frei=(n,q=z)=>{const l=q?.frei?.[n];return Object.keys(APPS).filter(k=>l?l.includes(k):n===q?.admin||!APPS[k].nurAdmin)};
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

/* Schlüssel, die Geräte der Familie übergeben haben (Wache.abgeben), in den Tresor übernehmen */
const RSA={name:'RSA-OAEP',hash:'SHA-256'};
async function uebernehme(){
  if(!z.pub||!z.pk){
    const p=await crypto.subtle.generateKey({...RSA,modulusLength:2048,publicExponent:new Uint8Array([1,0,1])},true,['encrypt','decrypt']), ex=async(f,k)=>new Uint8Array(await crypto.subtle.exportKey(f,k));
    const pub=b64(await ex('spki',p.publicKey)), pk=await zu(await AES(tk),await ex('pkcs8',p.privateKey));
    z=await W.aendere(cfg.token,'Übergabe von Schlüsseln vorbereitet',x=>{if(x.pub&&x.pk) return false;x.pub=pub;x.pk=pk;delete x.abgabe}); return;
  }
  const l=Object.entries(z.abgabe||{}); if(!l.length) return;
  const priv=await crypto.subtle.importKey('pkcs8',await auf(await AES(tk),z.pk),RSA,false,['decrypt']), neu={}, weg=[];
  for(const [h,a] of l){
    let t=''; try{t=dec.decode(await crypto.subtle.decrypt({name:'RSA-OAEP'},priv,unb64(a.ct)))}catch{}
    const s=TOK.test(t)&&await W.hash(t)===h&&(liste.geraete?.[h]?.name??a.n)===a.n?await status('einkaufsliste-daten',t):401;
    if(s===200) neu[h]={n:a.n,am:W.heute(),ts:Date.now(),...await zu(await AES(tk),enc.encode(t))}; else if(!s) continue; // ohne Netz beim nächsten Mal
    weg.push(h);
  }
  if(!weg.length) return;
  z=await W.aendere(cfg.token,'Übergebene Schlüssel übernommen',x=>{for(const h of weg){delete x.abgabe?.[h];const e=neu[h];if(e&&!Object.values(x.keys||{}).some(k=>k.n===e.n)) (x.keys??={})[h]=e}});
  const n=Object.values(neu).map(e=>e.n); if(n.length) toast(`Schlüssel von ${n.join(', ')} übernommen`);
}

/* Familienschlüssel der Tickets-App aus demselben Browser */
async function kv(mode,f){
  const d=await new Promise((ok,no)=>{const r=indexedDB.open('tickets',1);r.onupgradeneeded=()=>r.result.createObjectStore('kv');r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)});
  try{return await new Promise((ok,no)=>{const t=d.transaction('kv',mode),r=f(t.objectStore('kv'));t.oncomplete=()=>ok(r?.result);t.onerror=t.onabort=()=>no(t.error)})}finally{d.close()}
}
const familienKey=async()=>{for(const k of ['roh','neuerRoh']) try{const r=await kv('readonly',s=>s.get(k));if(r?.length===32) return r}catch{}return null};

// Kalender-Schlüssel aus School Desk (43 Zeichen)
const kalKey=()=>{const k=(localStorage.getItem('ka.kalkey')||'').trim();return /^[\w-]{43}$/.test(k)?k:''};

/* ---------- GitHub ---------- */
async function status(repo,t){try{return (await fetch(`https://api.github.com/repos/${OWNER}/${repo}`,{cache:'no-store',headers:W.kopf(t)})).status}catch{return 0}}
async function zugriff(n,t){ // {app:true|false} für die Apps der Person, immer mit Einkaufsliste (dort steht zugang.json); wirft bei ungültigem Schlüssel
  const o={}; let tot=0;
  await Promise.all(Object.entries(APPS).filter(([k])=>k==='einkauf'||frei(n).includes(k)).map(async([k,a])=>{const s=await Promise.all(a.r(n).map(r=>status(r,t)));if(s.includes(0)) tot=1;if(s.includes(401)) tot=2;o[k]=s.every(x=>x===200)}));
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
function dialog(html){dlg.innerHTML='<button class="x" data-zu aria-label="Schließen"><svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg></button>'+html;if(!dlg.open) dlg.showModal();dlg.querySelectorAll('[data-zu]').forEach(b=>b.onclick=()=>dlg.close())}
dlg.addEventListener('close',()=>dlg.innerHTML='');
// führt f aus, sperrt solange den Knopf und zeigt Fehler im Dialog
async function mache(b,f){const e=dlg.querySelector('.err');if(e) e.textContent='';b.disabled=true;try{await f()}catch(x){const e=dlg.querySelector('.err');if(e) e.textContent=x.message;else toast(x.message)}b.disabled=false}
const frage=(titel,text,ja,f,rot=true)=>{dialog(`<h3>${esc(titel)}</h3><p>${text}</p><p class="err" role="alert"></p><div class="reihe"><button class="btn sec" data-zu>Abbrechen</button><button class="btn${rot?' rot':''}" id="ja">${esc(ja)}</button></div>`);$('#ja').onclick=e=>mache(e.target,async()=>{await f();dlg.close()})};

/* ---------- Übersicht ---------- */
const personen=()=>[...new Set([z.admin,...Object.values(liste.geraete||{}).map(g=>g.name),...Object.values(z.keys||{}).map(k=>k.n),...Object.values(z.geraete||{}).map(g=>g.p)].filter(Boolean))].sort((a,b)=>(b===z.admin)-(a===z.admin)||a.localeCompare(b,'de'));
const art=g=>(g.typ||'Gerät').split(' · ')[0], gName=g=>g.name||art(g);
/* Geräte einer Person. Auf iPhone und iPad hat jede App auf dem Home-Bildschirm einen eigenen Speicher und damit eine eigene Kennung:
   dort zählen alle Einträge derselben Art als ein Gerät. */
function geraeteVon(n){
  const o={};
  for(const [id,g] of Object.entries(z.geraete||{})){
    if(g.p!==n) continue; const a=art(g), k=/^(iPhone|iPad)$/.test(a)?a:id, x=o[k]??={ids:[],p:n,typ:g.typ,seit:g.seit,apps:{}};
    x.ids.push(id); if(g.name&&(!x.name||x.name===a)) x.name=g.name; // ein selbst vergebener Name geht vor
    if(g.seit&&(!x.seit||g.seit<x.seit)) x.seit=g.seit; if(g.gesperrt) x.gesperrt=g.gesperrt;
    for(const [q,d] of Object.entries(g.apps||{})) if(!x.apps[q]||d>x.apps[q]) x.apps[q]=d;
  }
  return Object.values(o).sort((a,b)=>letzte(b).localeCompare(letzte(a)));
}
const benutzt=g=>Object.entries(g.apps||{}).sort((a,b)=>b[1].localeCompare(a[1])).map(([k,d])=>`${APPS[k]?.t||k} ${datum(d)}`).join(' · ')||'noch nicht benutzt';
const letzte=g=>Object.values(g.apps||{}).sort().pop()||'';
// Apps als Kacheln mit ihrem Symbol
const bild=k=>`<img src="${APPS[k].url}icon-192.png" alt="" width="60" height="60">`;
// Apps, die auf diesem Gerät angemeldet sind, zum Öffnen
const appListe=()=>{const l=Object.keys(APPS).filter(k=>W.lies(W.CFG[k])?.token&&!(k==='nk'&&W.mieter()));return l.length?`<h2>Apps auf diesem Gerät</h2><div class="apps">${l.map(k=>`<a class="app" href="${APPS[k].url}">${bild(k)}<span>${APPS[k].t}</span></a>`).join('')}</div>`:''};
const genutzt=(n,k)=>Object.values(z.geraete||{}).filter(g=>g.p===n&&g.apps?.[k]).map(g=>g.apps[k]).sort().pop();
const auswahl=n=>{const f=frei(n);return `<div class="apps wahl" role="group" aria-label="Apps für ${esc(n)}">${Object.keys(APPS).map(k=>{const d=genutzt(n,k),an=f.includes(k);return `<button class="app" role="checkbox" aria-checked="${an}" data-f="${k}">${bild(k)}<span>${APPS[k].t}</span><small>${d?datum(d):an?'nie genutzt':'–'}</small></button>`}).join('')}</div>`};
async function umschalten(n,k){
  const an=!frei(n).includes(k);
  await aendere(`Apps für ${n} geändert`,z=>{const l=frei(n,z).filter(x=>x!==k);(z.frei??={})[n]=an?[...l,k]:l});
  const e=an&&eintrag(n); if(!e) return;
  const t=await tokenVon(n), l=APPS[k].r(n), s=await Promise.all(l.map(r=>status(r,t))), fehlt=l.filter((r,i)=>s[i]===404||s[i]===403);
  if(fehlt.length) dialog(`<h3>${APPS[k].t} für ${esc(n)}</h3><p>Die App ist abgehakt. Der GitHub-Schlüssel von ${esc(n)} hat aber noch keinen Zugriff auf: ${fehlt.map(esc).join(', ')}.</p><p class="note">Bei GitHub den Schlüssel öffnen und unter „Repository access“ ergänzen. Der Schlüssel selbst bleibt gleich.</p><a class="btn" href="https://github.com/settings/personal-access-tokens" target="_blank" rel="noopener">Bei GitHub öffnen</a>`);
}
const STIFT='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 20l1-4.5L16.5 4a2.1 2.1 0 013 3L8 18.5 4 20zM14.5 6l3.5 3.5"/></svg>';
/* Ablauf eines GitHub-Schlüssels: keys[h].bis = Tag oder „nie“. GitHub nennt ihn nur in einer Kopfzeile, die der Browser nicht lesen darf, deshalb von Hand. */
const tagD=d=>d.split('-').reverse().join('.');
const gueltig=k=>k.bis==='nie'?'Schlüssel läuft nicht ab':!k.bis?'Schlüssel gültig bis … (noch eintragen)':k.bis<W.heute()?`<span class="err">Schlüssel abgelaufen am ${tagD(k.bis)}</span>`:'Schlüssel gültig bis '+tagD(k.bis);
const warnung=k=>{if(!/^\d/.test(k.bis||'')) return '';const n=Math.round((new Date(k.bis)-new Date(W.heute()))/864e5);return n>30?'':`<p class="err">Schlüssel ${n<0?'abgelaufen am':'läuft ab am'} ${tagD(k.bis)}</p>`};
// Dreieck wie in To-do und Musterdepot: 28 px, nur umrandet; zeigt nach rechts, weil sich ein Fenster öffnet
const DREI='<svg class="drei" viewBox="0 0 24 24" aria-hidden="true"><path d="M8 5l8 7-8 7z"/></svg>';
const RAD='<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3.2"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg>';
const vonSelbst=n=>z.fuer==='alle'&&n!==z.admin?` Er kommt von selbst, sobald ${esc(n)} auf dem eigenen Gerät eine der Apps öffnet, in der ${esc(n)} schon angemeldet ist.`:'';
function zeichne(){
  if(!z) return;
  const al=appListe();
  $('#main').innerHTML=`${al&&`<section class="card oben">${al}</section>`}<div class="gitter">${personen().map(n=>{
    const ds=geraeteVon(n), sp=z.sperre?.[n];
    return `<section class="card"><h2>${esc(n)}${sp?'<span class="marke rot">gesperrt</span>':n===z.admin?'<span class="marke">Administrator</span>':''}<button class="rad" data-p="${esc(n)}" aria-label="Einstellungen für ${esc(n)}">${RAD}</button></h2>
      ${eintrag(n)?warnung(eintrag(n)[1]):`<p class="note">Der Schlüssel fehlt hier noch.${vonSelbst(n)}</p>`}
      ${ds.map(g=>`<button class="g" data-g="${esc(g.ids[0])}"><span><b>${esc(gName(g))}</b>${g.ids.includes(W.geraet())?' <span class="marke">dieses Gerät</span>':''}${g.gesperrt?' <span class="marke rot">gesperrt</span>':''}<small>${letzte(g)?'zuletzt '+datum(letzte(g)):'noch nicht benutzt'}</small></span>${DREI}</button>`).join('')||`<p class="note">${z.fuer==='alle'||n===z.admin?'Noch kein Gerät gesehen.':'Geräte erscheinen, sobald die Übersicht für die Familie eingeschaltet ist.'}</p>`}</section>`}).join('')}
    <section class="card"><h2>Übersicht</h2><p class="note">${z.fuer==='alle'?'Eingeschaltet für die ganze Familie. Jedes Gerät trägt einmal am Tag je App ein, dass sie benutzt wurde. Uhrzeiten und Inhalte werden nicht erfasst.':`Zurzeit werden nur Ihre eigenen Geräte erfasst. Für die ganze Familie wird je Gerät und App der letzte Tag der Benutzung gespeichert, keine Uhrzeiten oder Inhalte.`}</p>
      <button class="btn sec" id="fuer">${z.fuer==='alle'?'Nur noch meine Geräte':'Für die ganze Familie einschalten'}</button><button class="btn sec" id="neuP">Person hinzufügen</button></section></div>`;
  document.querySelectorAll('[data-g]').forEach(b=>b.onclick=()=>zeigGeraet(b.dataset.g));
  document.querySelectorAll('[data-p]').forEach(b=>b.onclick=()=>zeigPerson(b.dataset.p));
  $('#fuer').onclick=e=>mache(e.target,()=>aendere('Übersicht umgestellt',z=>{z.fuer=z.fuer==='alle'?'admin':'alle'}));
  $('#neuP').onclick=()=>{dialog(`<h3>Person hinzufügen</h3><label for="nn">Name</label><input id="nn" autocomplete="off"><p class="err" role="alert"></p><div class="reihe"><button class="btn sec" data-zu>Abbrechen</button><button class="btn" id="ja">Weiter</button></div>`);
    $('#ja').onclick=()=>{const n=$('#nn').value.trim();if(n) schluesselDialog(personen().find(p=>p.toLowerCase()===n.toLowerCase())||n)}};
}
function zeigGeraet(id){
  const g=geraeteVon(z.geraete[id].p).find(g=>g.ids.includes(id)), ids=g.ids, selbst=ids.includes(W.geraet());
  const l=Object.keys(APPS).filter(k=>g.apps[k]||frei(g.p).includes(k)), alle=(z,f)=>ids.forEach(i=>z.geraete?.[i]&&f(z.geraete[i]));
  dialog(`<div class="name" id="gt"><h3>${esc(gName(g))}</h3><button class="stift" id="ge" aria-label="Namen ändern"><svg viewBox="0 0 24 24"><path d="M4 20l1-4.5L16.5 4a2.1 2.1 0 013 3L8 18.5 4 20zM14.5 6l3.5 3.5"/></svg></button></div><p class="note">${esc(g.p)} · ${esc(ids.length>1?art(g):g.typ||'')} · eingerichtet ${datum(g.seit)}</p>
    <div class="apps">${l.map(k=>`<div class="app${g.apps[k]?'':' aus'}">${bild(k)}<span>${APPS[k].t}</span><small>${g.apps[k]?datum(g.apps[k]):'nie genutzt'}</small></div>`).join('')}</div>
    <p class="err" role="alert"></p>
    ${selbst?'<p class="note">Dieses Gerät benutzen Sie gerade, deshalb lässt es sich hier nicht sperren.</p>':`<button class="btn ${g.gesperrt?'sec':'rot'}" id="gb">${g.gesperrt?'Entsperren':'Gerät sperren'}</button>${g.gesperrt?'':'<button class="btn rot" id="gw">Aus der Liste entfernen</button>'}`}`);
  $('#ge').onclick=()=>{
    $('#gt').innerHTML=`<input id="gn" value="${esc(g.name||'')}" placeholder="Name des Gerätes" aria-label="Name des Gerätes" autocomplete="off"><button class="btn" id="gs">Speichern</button>`;
    $('#gs').onclick=e=>mache(e.target,async()=>{const n=$('#gn').value.trim();await aendere('Gerät benannt',z=>alle(z,x=>x.name=n));zeigGeraet(id)});
    $('#gn').onkeydown=e=>{if(e.key==='Enter') $('#gs').click()}; $('#gn').focus(); $('#gn').select();
  };
  if(selbst) return;
  $('#gb').onclick=e=>g.gesperrt?mache(e.target,async()=>{await aendere('Gerät entsperrt',z=>alle(z,x=>delete x.gesperrt));dlg.close();toast('Entsperrt. Das Gerät jetzt neu einrichten.')})
    :frage('Gerät sperren?',`„${esc(gName(g))}“ wird beim nächsten Öffnen einer App abgemeldet und lässt sich nicht neu anmelden, bis Sie es entsperren.</p><p class="note">Bei Verlust oder Diebstahl zusätzlich über das Zahnrad der Person den Schlüssel der Person widerrufen. Erst das sperrt sicher.`,'Sperren',()=>aendere('Gerät gesperrt',z=>alle(z,x=>x.gesperrt=W.heute())));
  if($('#gw')) $('#gw').onclick=e=>mache(e.target,async()=>{await aendere('Gerät entfernt',z=>{for(const i of ids) delete z.geraete?.[i]});dlg.close()});
}
async function zeigPerson(n){
  const e=eintrag(n), sp=z.sperre?.[n], selbst=n===z.admin;
  const ablauf=e&&(selbst||/^\d/.test(e[1].bis||'')); // Die Schlüssel der Familie laufen nicht ab, dann keine Zeile
  dialog(`<h3>${esc(n)}</h3><div id="pa"></div><div class="texte"><p class="note">Diese Apps bekommt ${esc(n)}. Antippen setzt oder entfernt den Haken.</p>${e?`${ablauf?`<div id="kb"><div class="name gb"><p class="note">${gueltig(e[1])}</p><button class="stift" id="kg" aria-label="Ablaufdatum ändern">${STIFT}</button></div></div>`:''}<p class="note" id="zl">Prüfe Zugriff …</p>`:'<p class="note">Kein GitHub-Schlüssel hinterlegt.</p>'}</div><p class="err" role="alert"></p>
    <button class="btn" data-ein="${esc(n)}"${sp?' disabled':''}>Gerät hinzufügen</button>
    <button class="btn sec" id="ps">${e?'Schlüssel erneuern':'Schlüssel hinterlegen'}</button>
    ${selbst?'':`<button class="btn ${sp?'sec':'rot'}" id="pb">${sp?'Person entsperren':'Person sperren'}</button>${e?'<button class="btn rot" id="pw">Schlüssel endgültig widerrufen</button>':''}`}`);
  const male=()=>{if(!$('#pa')) return; $('#pa').innerHTML=auswahl(n); dlg.querySelectorAll('[data-f]').forEach(b=>b.onclick=()=>mache(b,async()=>{await umschalten(n,b.dataset.f);male();pruefe()}))};
  const pruefe=async()=>{if(e) try{
    const o=Object.entries(await zugriff(n,await tokenVon(n))).filter(([k])=>frei(n).includes(k)), nein=o.filter(([,v])=>!v);
    if($('#zl')) $('#zl').innerHTML=nein.length?`<span class="nein">Kein Zugriff auf ${nein.map(([k])=>APPS[k].t).join(', ')}</span>`:'<span class="ja">Zugriff auf alle abgehakten Apps</span>';
  }catch(x){if($('#zl')) $('#zl').innerHTML=`<span class="nein">${esc(x.message)}</span>`}};
  male(); pruefe();
  dlg.querySelector('[data-ein]').onclick=()=>einrichten(n);
  if(ablauf) $('#kg').onclick=()=>{
    $('#kb').innerHTML=`<label for="kd">GitHub-Schlüssel gültig bis</label><div class="name"><input id="kd" type="date" value="${/^\d/.test(e[1].bis||'')?esc(e[1].bis):''}"><button class="btn" id="ks">Speichern</button></div><button class="btn sec" id="kn">Läuft nicht ab</button><a class="btn sec" href="https://github.com/settings/personal-access-tokens" target="_blank" rel="noopener">Bei GitHub nachsehen</a>`;
    const sichere=(b,bis)=>mache(b,async()=>{await aendere('Ablauf eingetragen',z=>{if(!z.keys?.[e[0]]) return false;z.keys[e[0]].bis=bis});zeigPerson(n)});
    $('#ks').onclick=x=>{if($('#kd').value) sichere(x.target,$('#kd').value)}; $('#kn').onclick=x=>sichere(x.target,'nie');
  };
  $('#ps').onclick=()=>schluesselDialog(n);
  if(!selbst){
    $('#pb').onclick=ev=>sp?mache(ev.target,async()=>{await aendere('Person entsperrt',z=>{delete z.sperre[n]});dlg.close();toast('Entsperrt. Die Geräte jetzt neu einrichten.')})
      :frage(n+' sperren?','Alle Geräte werden beim nächsten Öffnen einer App abgemeldet. Das lässt sich wieder aufheben.','Sperren',()=>aendere('Person gesperrt',z=>{(z.sperre??={})[n]={am:W.heute(),h:[...new Set([...Object.entries(liste.geraete||{}).filter(([,g])=>g.name===n).map(([h])=>h),...Object.entries(z.keys||{}).filter(([,k])=>k.n===n).map(([h])=>h),...Object.values(z.geraete||{}).filter(g=>g.p===n).map(g=>g.h)])].filter(h=>h&&h!==meinHash)}}));
    if(e) $('#pw').onclick=()=>frage('Schlüssel widerrufen?',`GitHub macht den Schlüssel von ${esc(n)} sofort und für immer ungültig, auf allen Geräten. Danach braucht ${esc(n)} einen neuen.`,'Endgültig widerrufen',()=>widerrufe(n,e[0]));
  }
}
async function widerrufe(n,h){
  const t=await tokenVon(n); let r=null;
  // GitHub nimmt das nur ohne Anmeldung an
  try{r=await fetch('https://api.github.com/credentials/revoke',{method:'POST',headers:{Accept:'application/vnd.github+json','Content-Type':'application/json'},body:JSON.stringify({credentials:[t]})})}catch{}
  // GitHub arbeitet den Auftrag im Hintergrund ab: erst als erledigt melden, wenn der Schlüssel wirklich abgelehnt wird
  let tot=false; if(r?.ok) for(let i=0;i<6&&!tot;i++){tot=await status('einkaufsliste-daten',t)===401;if(!tot) await new Promise(r=>setTimeout(r,2000))}
  if(!tot){const e=new Error(r?.ok?'GitHub hat den Auftrag angenommen, der Schlüssel gilt aber noch. Bitte in einer Minute über das Zahnrad der Person nachsehen.':'Das ging von hier aus nicht. Bitte den Schlüssel bei GitHub löschen: Settings → Developer settings → Personal access tokens.');throw e}
  await aendere('Schlüssel widerrufen',z=>{delete z.keys[h]}); toast('Der Schlüssel ist widerrufen.');
}

/* ---------- GitHub-Schlüssel hinterlegen oder erneuern ---------- */
function schluesselDialog(n){
  const a=n===z.admin, l=frei(n), repos=[...new Set(['einkaufsliste-daten',...l.flatMap(k=>APPS[k].r(n))])];
  const u='https://github.com/settings/personal-access-tokens/new?'+new URLSearchParams({name:'Familien-Apps '+n,description:l.map(k=>APPS[k].t).join(', '),target_name:OWNER,expires_in:'none',contents:'write',...(a?{actions:'write'}:{})});
  dialog(`<h3>GitHub-Schlüssel für ${esc(n)}</h3>${eintrag(n)||!vonSelbst(n)?'':`<p>${vonSelbst(n)} Danach diese Seite neu laden.</p><p class="note">Nur wenn ${esc(n)} noch nirgends angemeldet ist, hier von Hand:</p>`}<p><b>1.</b> Bei GitHub anlegen. Name und Rechte sind ausgefüllt. Unter „Repository access“ bitte „Only select repositories“ und diese auswählen:</p>
    <ul class="z">${repos.map(r=>`<li>• ${esc(r)}</li>`).join('')}${l.includes('nk')?'<li>• die Postfächer der Mieter (nk-postfach-…)</li>':''}</ul><a class="btn sec" href="${esc(u)}" target="_blank" rel="noopener">Bei GitHub öffnen</a>
    <p><b>2.</b> Den Schlüssel dort kopieren und hier einfügen. Einen vorhandenen Schlüssel aus dem Passwort-Manager können Sie genauso einfügen.</p>
    <input id="kt" type="password" autocomplete="new-password" placeholder="github_pat_…" aria-label="GitHub-Schlüssel"><label for="kd">Gültig bis (leer lassen, wenn er nicht abläuft)</label><input id="kd" type="date"><p class="err" role="alert"></p>
    <div class="reihe"><button class="btn sec" data-zu>Abbrechen</button><button class="btn" id="ko">Speichern</button></div>`);
  $('#ko').onclick=e=>mache(e.target,async()=>{
    const t=rein($('#kt').value); if(!TOK.test(t)) throw new Error('Das ist kein GitHub-Schlüssel. Er beginnt mit „github_pat_“.');
    const h=await W.hash(t), fremd=z.keys?.[h]?.n||liste.geraete?.[h]?.name; if(fremd&&fremd!==n) throw new Error('Dieser Schlüssel gehört schon '+fremd+'.');
    const o=await zugriff(n,t); if(!o.einkauf) throw new Error('Der Schlüssel darf „einkaufsliste-daten“ nicht lesen. Bitte bei GitHub die Repositories ergänzen.');
    await speichereToken(n,t,h,$('#kd').value); dlg.close();
    const f=Object.entries(o).filter(([,v])=>!v).map(([k])=>APPS[k].t); toast(f.length?'Gespeichert. Ohne Zugriff auf: '+f.join(', '):'Schlüssel gespeichert');
  });
}
async function speichereToken(n,t,h,bis){
  const a=n===z.admin, alt=a?meinHash:eintrag(n)?.[0]||Object.entries(liste.geraete||{}).find(([,g])=>g.name===n)?.[0];
  // Rolle und Anmeldung auf den neuen Schlüssel übertragen, sonst hielte die Einkaufsliste ihn für einen neuen Nutzer
  const um=(rolle)=>d=>{const g=d.geraete??={}, v=g[alt]; if(g[h]||!v) return false; g[h]={...v,name:n,...(rolle?{rolle:v.rolle}:{})}; if(!a) delete g[alt]};
  if(alt&&alt!==h){await aendereJson('einkaufsliste-daten',cfg.token,'Schlüssel erneuert: '+n,um(true));await aendereJson('todo-familie',cfg.token,'Schlüssel erneuert: '+n,um(false)).catch(x=>{if(x.status!==404&&x.status!==403) throw x})}
  bis||=z.keys?.[h]?.bis;
  const e={n,am:W.heute(),ts:Date.now(),...(bis?{bis}:{}),...await zu(await AES(tk),enc.encode(t))}, wrap=a?await zu(await ausToken('schluessel-tresor',t),tk):null;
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
  dialog(`<h3>Gerät für ${esc(n)} hinzufügen</h3><p class="note">Prüfe den Schlüssel …</p><p class="err" role="alert"></p>`);
  try{
    const t=await tokenVon(n), o=await zugriff(n,t), apps=frei(n).filter(k=>o[k]);
    if(!frei(n).length) throw new Error('Für '+n+' ist noch keine App abgehakt.');
    if(!apps.length) throw new Error('Dieser Schlüssel hat auf keine App Zugriff. Bitte über das Zahnrad der Person erneuern.');
    const fs=apps.includes('tickets')?familie||(z.fs?await auf(await AES(tk),z.fs).catch(()=>null):null):null;
    const kk=apps.includes('schule')?kalKey()||(z.kk?dec.decode(await auf(await AES(tk),z.kk).catch(()=>new Uint8Array())):''):'';
    const link=location.origin+location.pathname+'#ein='+b64u(enc.encode(JSON.stringify({n,t,a:apps,...(fs?{f:b64u(fs)}:{}),...(kk?{k:kk}:{})})));
    const q=qrcode(0,'L'); q.addData(link); q.make();
    dialog(`<h3>Gerät für ${esc(n)} hinzufügen</h3><p>Mit der Kamera des neuen Geräts scannen oder den Link dort öffnen. Danach erscheinen dort die Apps als Symbole.</p><div class="qr">${q.createSvgTag({cellSize:4,margin:0,scalable:true})}</div>
      <p class="note">Meldet an: ${apps.map(k=>APPS[k].t).join(', ')}.${apps.includes('tickets')&&!fs?' Der Familienschlüssel für Tickets fehlt auf diesem Gerät, er muss dort extra eingerichtet werden.':''}${apps.includes('schule')&&!kk?' Der Kalender-Schlüssel für School Desk fehlt auf diesem Gerät.':''} Der Code enthält die Schlüssel. Bitte nur direkt an ${esc(n)} geben und nicht fotografieren.</p><p class="err" role="alert"></p>
      <div class="reihe"><button class="btn sec" id="lk">Link kopieren</button>${navigator.share?'<button class="btn sec" id="lt">Teilen</button>':''}</div>`);
    $('#lk').onclick=e=>mache(e.target,async()=>{await navigator.clipboard.writeText(link);toast('Link kopiert')});
    if($('#lt')) $('#lt').onclick=()=>navigator.share({title:'Family Apps für '+n,url:link}).catch(()=>{});
  }catch(x){const e=dlg.querySelector('.err');if(e){e.textContent=x.message;dlg.querySelector('.note').remove()}}
}
const IOS=/iPhone|iPad|iPod/.test(navigator.userAgent)||navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1;
function lesLink(s){try{const v=JSON.parse(dec.decode(unb64u(/#ein=([\w-]+)/.exec(s)[1])));return v.n&&TOK.test(v.t)&&Array.isArray(v.a)?v:null}catch{return null}}
// Zugänge der Apps in diesem Browser ablegen
function setze(v,apps){
  const c=(repo,mehr)=>({owner:OWNER,repo,token:v.t,...mehr}), setz=(k,w)=>apps.includes(k)&&localStorage.setItem(W.CFG[k],JSON.stringify(w));
  setz('todo',{name:v.n,token:v.t}); setz('tickets',c('tickets-daten')); setz('musterdepot',c('musterdepot',{from:'einkauf'})); setz('schule',{name:v.n,token:v.t});
  if(!W.mieter()) setz('nk',{rolle:'vermieter',token:v.t});
}
// Aus Nachrichten-Apps öffnet sich der Link oft in deren eigenem Fenster. Die Anmeldung gälte dann nur dort, deshalb vorher fragen.
// Chrome erkennt man sicher, Safari nicht (das Fenster einer App meldet sich genauso). &b=1: schon gefragt.
function browserFrage(v,h){
  const u=navigator.userAgent, android=/Android/.test(u), chrome=/Chrome\//.test(u)&&!/; wv\)|SamsungBrowser|EdgA|OPR|Firefox/.test(u)&&!document.referrer.startsWith('android-app:');
  if(/&b=1/.test(h)||navigator.standalone||!(IOS||android&&!chrome)) return annehmen(v);
  const B=IOS?'Safari':'Chrome', ziel=location.host+location.pathname+'#ein='+/#ein=([\w-]+)/.exec(h)[1], voll=location.protocol+'//'+ziel;
  const auf=IOS?'x-safari-'+voll+'&b=1':`intent://${ziel}&b=1#Intent;scheme=${location.protocol.slice(0,-1)};package=com.android.chrome;S.browser_fallback_url=${encodeURIComponent(voll+'&b=1')};end`;
  karte(`<h3>Hallo ${esc(v.n)}!</h3><p>Link in ${B} öffnen?</p><p class="note">Die Apps werden dort angemeldet und lassen sich von dort auf den ${IOS?'Home-Bildschirm':'Startbildschirm'} legen.</p><a class="btn" id="bj" href="${esc(auf)}">In ${B} öffnen</a><button class="btn sec" id="bn">${IOS?'Safari ist schon offen':'Hier weitermachen'}</button>
    <div id="bh" hidden><p class="note fuss">Hat sich ${B} nicht geöffnet? Dann den Link kopieren und in ${B} in die Adresszeile einfügen.</p><button class="btn sec" id="bk">Link kopieren</button></div>`);
  $('#bj').onclick=()=>setTimeout(()=>{if($('#bh')) $('#bh').hidden=false},1500);
  $('#bn').onclick=()=>annehmen(v);
  $('#bk').onclick=async()=>{try{await navigator.clipboard.writeText(voll+'&b=1');toast('Link kopiert')}catch{toast('Kopieren ging nicht')}};
}
function annehmen(v){
  const bisher=W.lies('einkauf.cfg')?.name, apps=v.a.filter(k=>APPS[k]);
  $('#main').innerHTML=`<div class="eng card"><h3>Hallo ${esc(v.n)}!</h3><p>Dieses Gerät wird angemeldet für: ${apps.map(k=>APPS[k].t).join(', ')}.</p>
    ${bisher&&bisher!==v.n?`<p class="err">Bisher ist hier ${esc(bisher)} angemeldet. Das wird ersetzt.</p>`:''}<input id="gn" placeholder="Name des Gerätes" aria-label="Name des Gerätes" autocomplete="off"><p class="err" id="fe" role="alert"></p><button class="btn" id="los">Einrichten</button></div>`;
  $('#los').onclick=async e=>{
    e.target.disabled=true; $('#fe').textContent='';
    try{
      const id=W.geraet(), h=await W.hash(v.t), name=$('#gn').value.trim();
      await W.aendere(v.t,'Gerät eingerichtet',z=>{
        if(W.gesperrt(z,id,v.n,h)) throw new Error('Dieses Gerät ist gesperrt. Es muss zuerst entsperrt werden.');
        const g=(z.geraete??={})[id]??={seit:W.heute(),apps:{}}; Object.assign(g,{p:v.n,h,typ:W.typ(),name});
      });
      // erst jetzt etwas auf dem Gerät ändern
      if(v.a.includes('tickets')&&v.f) await kv('readwrite',s=>s.put(unb64u(v.f),'neuerRoh'));
      localStorage.setItem(W.CFG.einkauf,JSON.stringify({owner:OWNER,repo:'einkaufsliste-daten',path:'liste.json',name:v.n,token:v.t}));
      setze(v,v.a); if(v.a.includes('schule')&&/^[\w-]{43}$/.test(v.k||'')) localStorage.setItem('ka.kalkey',v.k);
      localStorage.setItem(W.OK,h);
      await zeigApps(v.n,v.t,apps,`Fertig, ${v.n}!`);
    }catch(x){$('#fe').textContent=x.status===401?'GitHub lehnt den Schlüssel in diesem Link ab. Bitte einen neuen Link geben lassen.':x.status===404?'Der Schlüssel in diesem Link hat keinen Zugriff.':x instanceof TypeError?'Keine Verbindung zu GitHub.':x.message;e.target.disabled=false}
  };
}

/* ---------- Apps einer Person: antippen kopiert den Link und zeigt, wie daraus eine App auf dem Startbildschirm wird ---------- */
const UA=navigator.userAgent, MACSAFARI=!IOS&&/Macintosh/.test(UA)&&!/Chrome|Firefox|Edg/.test(UA);
// Hier hat jede installierte App einen eigenen Speicher, der Link muss die Anmeldung also mitbringen
const EIGEN=IOS||MACSAFARI, KANN=['einkauf','todo','schule','tickets'];
async function appLinks(n,t,apps){
  const o={}, h=EIGEN&&await W.hash(t), f=EIGEN&&apps.includes('tickets')?await familienKey():null, k=kalKey();
  for(const a of apps){
    o[a]=location.origin+APPS[a].url; if(!EIGEN||!KANN.includes(a)) continue;
    // z: gilt als weiteres Gerät (zugang.ok), sonst nähme die App einen schon benutzten Schlüssel nicht an
    o[a]+=a==='tickets'?'#ein='+b64u(enc.encode(JSON.stringify({n,t,a:[a],...(f?{f:b64u(f)}:{}),...(k?{k}:{})})))
      :'#invite='+b64(enc.encode(JSON.stringify({n,o:OWNER,r:'einkaufsliste-daten',p:'liste.json',t,z:h})))+(a==='schule'&&k?'&kk='+k:'');
  }
  return o;
}
function anleitung(k){
  const T=`„${APPS[k].t}“`, B=/Edg/.test(UA)?'Edge':/SamsungBrowser/.test(UA)?'Samsung Internet':/Firefox/.test(UA)?'Firefox':'Chrome';
  const drin=KANN.includes(k)?'<b>Einladungslink einfügen</b> antippen. Eine Nachfrage mit <b>Einsetzen</b> bestätigen.':'den GitHub-Schlüssel eingeben.';
  if(IOS) return [/iPad/.test(W.typ())?'iPad':'iPhone',['Safari öffnen und einen neuen Tab anlegen. Das Adressfeld gedrückt halten und <b>Einsetzen und öffnen</b> wählen.',
    '<b>Teilen</b> antippen (Quadrat mit Pfeil nach oben). Ist es nicht zu sehen, zuerst <b>•••</b> antippen.','<b>Zum Home-Bildschirm</b> wählen, dann <b>Hinzufügen</b>.',`${T} auf dem Home-Bildschirm öffnen und dort ${drin}`]];
  if(MACSAFARI) return ['Mac mit Safari',['Neuen Tab öffnen, den Link mit <b>⌘ V</b> in die Adresszeile einfügen und Enter drücken.','Im Menü <b>Ablage</b> den Punkt <b>Zum Dock hinzufügen</b> wählen.',`${T} aus dem Dock öffnen. Falls die App nach der Anmeldung fragt, dort ${drin}`]];
  if(/Android/.test(UA)){
    const l=[`${B} öffnen. Die Adresszeile gedrückt halten, <b>Einfügen</b> wählen und die Adresse öffnen.`];
    if(B==='Samsung Internet') l.push('Das Menü <b>☰</b> unten rechts öffnen und <b>Seite hinzufügen zu</b>, dann <b>Startbildschirm</b> wählen.');
    else l.push(`Das Menü <b>⋮</b> ${B==='Chrome'?'oben rechts ':''}öffnen und <b>Zum Startbildschirm hinzufügen</b> oder <b>App installieren</b> wählen.`,'Mit <b>Installieren</b> oder <b>Hinzufügen</b> bestätigen.');
    return ['Android mit '+B,[...l,`${T} vom Startbildschirm öffnen. Angemeldet ist sie schon.`]];
  }
  const strg=/Mac/.test(UA)?'⌘ V':'Strg + V', auf=`Neuen Tab in ${B} öffnen, den Link mit <b>${strg}</b> in die Adresszeile einfügen und Enter drücken.`;
  if(B==='Firefox') return ['Computer mit Firefox',[auf,'Die Seite mit dem Stern in der Adresszeile als Lesezeichen speichern. Als eigene App installieren lässt sie sich in Chrome oder Edge, dort muss das Gerät einmal eigens angemeldet werden.']];
  return ['Computer mit '+B,[auf,'Rechts in der Adresszeile das <b>Installieren</b>-Symbol anklicken. '+(B==='Edge'?'Fehlt es: Menü <b>⋯</b>, <b>Weitere Tools</b>, <b>Apps</b>, <b>Diese Website als App installieren</b>.':'Fehlt es: Menü <b>⋮</b>, <b>Streamen, speichern und teilen</b>, <b>Seite als App installieren</b>.'),`Mit <b>Installieren</b> bestätigen. ${T} startet danach wie ein Programm und ist schon angemeldet.`]];
}
async function zeigApps(n,t,apps,titel,fuss=''){
  const links=await appLinks(n,t,apps); // vorher berechnen: Safari erlaubt das Kopieren nur unmittelbar beim Antippen
  karte(`<h3>${esc(titel)}</h3>${apps.length?`<p>App antippen. Der Link wird kopiert, und eine Anleitung zeigt, wie die App auf den ${IOS?'Home-Bildschirm':/Android/.test(UA)?'Startbildschirm':'Computer'} kommt.</p><div class="apps">${apps.map(k=>`<button class="app" data-app="${k}">${bild(k)}<span>${APPS[k].t}</span></button>`).join('')}</div>`:'<p>Für dich ist noch keine App freigegeben.</p>'}${fuss}`);
  const kopiere=async l=>{try{await navigator.clipboard.writeText(l);return true}catch{return false}};
  document.querySelectorAll('[data-app]').forEach(b=>b.onclick=async()=>{
    const k=b.dataset.app, l=links[k], ok=await kopiere(l), [geraet,schritte]=anleitung(k), installiert=matchMedia('(display-mode:standalone)').matches||navigator.standalone;
    dialog(`<div class="kopf">${bild(k)}<div><h3>${APPS[k].t}</h3><p class="note">${geraet}</p></div></div><p class="${ok?'ok':'err'}" role="status">${ok?'✓ Der Link ist kopiert.':'Der Link ließ sich nicht kopieren. Bitte hier markieren und kopieren:'}</p>${ok?'':`<input readonly value="${esc(l)}" aria-label="Link">`}
      <ol>${schritte.map(x=>`<li>${x}</li>`).join('')}</ol>${EIGEN&&KANN.includes(k)?'<p class="note">Der Link enthält den persönlichen Schlüssel. Bitte nicht weitergeben.</p>':''}
      <div class="reihe"><button class="btn sec" id="nk">Noch einmal kopieren</button>${IOS&&installiert?'':`<a class="btn sec" href="${esc(APPS[k].url)}"${EIGEN?' target="_blank" rel="noopener"':''}>Nur öffnen</a>`}</div>`);
    dlg.scrollTop=0; $('#nk').onclick=async()=>toast(await kopiere(l)?'Link kopiert':'Kopieren ging nicht');
  });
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
    if(!admin){
      if(a) W.abgeben(cfg.token,a.z,ich,meinHash).catch(()=>{});
      const apps=frei(ich,a?.z), v={n:ich,t:cfg.token}; setze(v,apps.filter(k=>!W.lies(W.CFG[k])?.token)); // nachträglich abgehakte Apps gleich mit anmelden
      return zeigApps(ich,cfg.token,apps,`Hallo ${ich}!`,`<p class="note fuss">Dieses Gerät ist angemeldet.${a?.z.geraete?.[W.geraet()]?' Zuletzt benutzt: '+esc(benutzt(a.z.geraete[W.geraet()]))+'.':''} Welche Apps hier stehen, legt der Administrator fest.</p>`);
    }
    // To-do und School Desk merken sich die Rolle; nach einem Schlüsselwechsel kann dort noch „mitglied“ stehen
    for(const k of ['todo','schule']){const c=W.lies(W.CFG[k]);if(c?.token===cfg.token&&c.rolle!=='admin') localStorage.setItem(W.CFG[k],JSON.stringify({...c,rolle:'admin'}))}
    if(!a){karte(`<h3>Family Apps verwalten</h3><p>Hier sehen Sie, wer welche App auf welchem Gerät benutzt, richten neue Geräte per QR-Code ein und sperren Geräte.</p><p class="note">Die GitHub-Schlüssel werden verschlüsselt in „einkaufsliste-daten“ abgelegt und lassen sich nur mit Ihrem eigenen Schlüssel öffnen. Zunächst werden nur Ihre Geräte erfasst.</p><p class="err" id="fe" role="alert"></p><button class="btn" id="an">Einschalten</button>`);
      $('#an').onclick=async e=>{e.target.disabled=true;try{await einschalten()}catch(x){$('#fe').textContent=x.message;e.target.disabled=false}};return}
    try{tk=await tresorAuf(a.z,cfg.token)}catch{return neuerTresor(a.z)}
    z=a.z; familie=await familienKey();
    // Familien- und Kalender-Schlüssel mit in den Tresor, damit sie auch von anderen Admin-Geräten aus weitergegeben werden können
    for(const [n,b] of [['fs',familie],['kk',kalKey()&&enc.encode(kalKey())]]) if(b&&!z[n]){const f=await zu(await AES(tk),b);z=await W.aendere(cfg.token,'Schlüssel hinterlegt',x=>{if(x[n]) return false;x[n]=f})}
    // das Gerät, auf dem man verwaltet, gleich mit anzeigen
    const id=W.geraet(); if(!z.geraete?.[id]) z=await W.aendere(cfg.token,'Gerät eingetragen',x=>{if(x.geraete?.[id]) return false;(x.geraete??={})[id]={p:ich,h:meinHash,typ:W.typ(),seit:W.heute(),apps:{}}});
    await uebernehme().catch(()=>{}); // die Übersicht geht auch ohne
    if(!dlg.open) zeichne();
  }catch(e){karte(`<h3>Kein Zugriff</h3><p>${e.status===401?'GitHub lehnt den GitHub-Schlüssel auf diesem Gerät ab. Er ist ungültig, abgelaufen oder widerrufen.':e instanceof TypeError?'Keine Verbindung zu GitHub.':esc(e.message)}</p><button class="btn" id="nochmal">Noch einmal versuchen</button>`);$('#nochmal').onclick=laden;if(e.status===401) eingabe()}
}
function neuerTresor(alt){
  karte(`<h3>Tresor lässt sich nicht öffnen</h3><p>Er wurde mit einem anderen GitHub-Schlüssel angelegt. Geräte und Sperren bleiben erhalten, die hinterlegten Schlüssel der Familie müssten Sie neu eintragen.</p><p class="err" id="fe" role="alert"></p><button class="btn rot" id="nt">Tresor neu anlegen</button>`);
  $('#nt').onclick=async e=>{e.target.disabled=true;try{const roh=crypto.getRandomValues(new Uint8Array(32)), w=await zu(await ausToken('schluessel-tresor',cfg.token),roh), k={n:ich,am:W.heute(),ts:Date.now(),...await zu(await AES(roh),enc.encode(cfg.token))};
    await W.aendere(cfg.token,'Tresor neu angelegt',z=>{z.tresor=w;z.keys={[meinHash]:k};for(const k of ['fs','kk','pub','pk','abgabe']) delete z[k]});await laden()}catch(x){$('#fe').textContent=x.message;e.target.disabled=false}};
}
function eingabe(){
  $('#main').firstElementChild.insertAdjacentHTML('beforeend','<label for="li">Einrichtungs-Link</label><input id="li" autocomplete="off" placeholder="https://…#ein=…"><p class="err" id="le" role="alert"></p>');
  $('#li').oninput=()=>{const v=lesLink($('#li').value);if(v) annehmen(v);else $('#le').textContent=$('#li').value?'Das ist kein gültiger Einrichtungs-Link.':''};
}
const keinZugang=()=>{karte('<h3>Dieses Gerät ist noch nicht angemeldet</h3><p>Den QR-Code oder Link von einem Administrator-Gerät öffnen oder den Link hier einfügen.</p>');eingabe()};
const gesperrt=()=>{karte('<h3>Dieses Gerät ist gesperrt</h3><p>Die Familien-Apps sind hier abgemeldet. Nach dem Entsperren lässt sich das Gerät mit einem neuen Link wieder einrichten.</p>');eingabe()};
function los(){
  const h=location.hash; if(h) history.replaceState(null,'',location.pathname); // Schlüssel sofort aus der Adresse nehmen
  const v=lesLink(h); if(v) return browserFrage(v,h); if(h==='#gesperrt'&&!W.lies('einkauf.cfg')) return gesperrt(); laden();
}
addEventListener('hashchange',()=>{if(location.hash) los()});
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&z&&!dlg.open) laden()});
if('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(()=>{});
los();
}

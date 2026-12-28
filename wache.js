'use strict';
/* Gemeinsam für alle Familien-Apps, eingebunden mit <script src="/schluessel/wache.js" async>.
   Trägt höchstens einmal am Tag je Gerät und App ein, dass sie benutzt wurde, und meldet gesperrte Geräte ab.
   Steht alles in zugang.json (Repo einkaufsliste-daten). Fehlt die Datei oder das Netz, passiert nichts. */
window.Wache??=(()=>{
  const URL_='https://api.github.com/repos/ntsv2014/einkaufsliste-daten/contents/zugang.json', DEV='einkauf.device', OK='zugang.ok';
  const APP={einkaufsliste:'einkauf',todo:'todo',tickets:'tickets','musterdepot-app':'musterdepot',klassenarbeiten:'schule',nebenkosten:'nk'}[location.pathname.split('/')[1]];
  const CFG={einkauf:'einkauf.cfg',todo:'todo.cfg',tickets:'tickets.cfg',musterdepot:'musterdepot.cfg',schule:'ka.cfg',nk:'nk.cfg'};
  const lies=k=>{try{return JSON.parse(localStorage.getItem(k)||'null')}catch{return null}};
  const heute=()=>{const d=new Date();return d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0')};
  const hash=async t=>[...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(t)))].slice(0,12).map(x=>x.toString(16).padStart(2,'0')).join('');
  const geraet=()=>{let id=localStorage.getItem(DEV);if(!id){id=crypto.randomUUID();localStorage.setItem(DEV,id)}return id};
  function typ(){
    const u=navigator.userAgent, s=/iPhone/.test(u)?'iPhone':/iPad/.test(u)||navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1?'iPad':/Android/.test(u)?(/Mobile/.test(u)?'Android-Handy':'Android-Tablet'):/Windows/.test(u)?'Windows-PC':/Mac/.test(u)?'Mac':/Linux|CrOS/.test(u)?'Computer':'Gerät';
    const b=/Edg/.test(u)?'Edge':/Firefox|FxiOS/.test(u)?'Firefox':/SamsungBrowser/.test(u)?'Samsung Internet':/Chrome|CriOS/.test(u)?'Chrome':/Safari/.test(u)?'Safari':'';
    return s+(b?' · '+b:'');
  }
  // Mieter benutzen Nebenkosten mit eigenen Schlüsseln und gehören nicht zur Familie: nie erfassen, nie abmelden
  const mieter=()=>{const c=lies('nk.cfg');return !!c&&c.rolle!=='vermieter'};
  const kopf=t=>({Authorization:'Bearer '+t,Accept:'application/vnd.github+json'});
  async function lade(t){
    const r=await fetch(URL_,{cache:'no-store',headers:kopf(t)}); if(!r.ok) throw Object.assign(new Error('GitHub antwortet mit '+r.status),{status:r.status});
    const j=await r.json(); return {z:JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(j.content.replace(/\s/g,'')),c=>c.charCodeAt(0)))),sha:j.sha};
  }
  async function schreibe(t,z,sha,msg){ // false: jemand war schneller
    let s=''; for(const b of new TextEncoder().encode(JSON.stringify(z,null,1)+'\n')) s+=String.fromCharCode(b);
    const r=await fetch(URL_,{method:'PUT',headers:kopf(t),body:JSON.stringify({message:msg,content:btoa(s),...(sha?{sha}:{})})});
    if(r.status===409||r.status===422) return false; if(!r.ok) throw Object.assign(new Error('GitHub antwortet mit '+r.status),{status:r.status}); return true;
  }
  // fn ändert z und gibt false zurück, wenn nichts zu tun ist
  async function aendere(t,msg,fn){
    for(let i=0;i<5;i++){
      const {z,sha}=await lade(t); if(await fn(z)===false) return z;
      if(await schreibe(t,z,sha,msg)) return z;
      await new Promise(r=>setTimeout(r,300*(i+1)+Math.random()*400));
    }
    throw new Error('Speichern hat nicht geklappt, bitte noch einmal versuchen.');
  }
  const gesperrt=(z,id,name,h)=>!!(z.geraete?.[id]?.gesperrt||z.sperre?.[name]||Object.values(z.sperre||{}).some(s=>s.h?.includes(h)));
  /* Zugänge entfernen. Die verschlüsselten Tickets bleiben liegen, ohne Familienschlüssel sind sie unlesbar;
     noch nicht Abgeglichenes ist so nach einem Entsperren nicht verloren. */
  async function abmelden(){
    for(const k of ['einkauf.cfg','einkauf.einladungen','todo.cfg','tickets.cfg','musterdepot.cfg','musterdepot.cache','ka.cfg','ka.kalkey',OK]) localStorage.removeItem(k);
    if(!mieter()) localStorage.removeItem('nk.cfg');
    try{
      if(!(await indexedDB.databases?.()||[{name:'tickets'}]).some(d=>d.name==='tickets')) return;
      const d=await new Promise((ok,no)=>{const r=indexedDB.open('tickets',1);r.onupgradeneeded=()=>r.result.createObjectStore('kv');r.onsuccess=()=>ok(r.result);r.onerror=no});
      await new Promise((ok,no)=>{const t=d.transaction('kv','readwrite'),s=t.objectStore('kv');for(const k of ['roh','key','alt','neuerRoh']) s.delete(k);t.oncomplete=ok;t.onerror=t.onabort=no}); d.close();
    }catch{}
  }
  /* Schlüssel an den Administrator übergeben: mit dessen öffentlichem Schlüssel (z.pub) verschlüsselt, nur er kann ihn öffnen.
     Einmal je Person, solange noch keiner hinterlegt ist. */
  async function abgeben(t,z,name,h){
    const fehlt=z=>z.pub&&z.fuer==='alle'&&name&&name!==z.admin&&!Object.values(z.keys||{}).some(k=>k.n===name)&&!Object.values(z.abgabe||{}).some(k=>k.n===name);
    if(!fehlt(z)) return;
    const pub=z.pub, k=await crypto.subtle.importKey('spki',Uint8Array.from(atob(pub),c=>c.charCodeAt(0)),{name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt']);
    const ct=btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.encrypt({name:'RSA-OAEP'},k,new TextEncoder().encode(t)))));
    await aendere(t,'Schlüssel übergeben',z=>{if(!fehlt(z)||z.pub!==pub) return false;(z.abgabe??={})[h]={n:name,ct}});
  }
  let zuletzt=0;
  async function pruefe(){
    if(!APP||(APP==='nk'&&(mieter()||!lies('nk.cfg')))||Date.now()-zuletzt<6e5) return; zuletzt=Date.now();
    try{
      const c=APP==='nk'?lies('einkauf.cfg')||lies('nk.cfg'):lies(CFG[APP])||lies('einkauf.cfg'), t=c?.token, eigen=lies('einkauf.cfg')?.name||lies(CFG[APP])?.name||lies('todo.cfg')?.name||''; if(!t) return;
      const h=await hash(t), id=geraet(); let {z}=await lade(t);
      // auf dem iPhone und iPad kennt eine einzelne App den Namen nicht immer, der Schlüssel verrät ihn
      const name=eigen||z.keys?.[h]?.n||Object.values(z.geraete||{}).find(g=>g.h===h)?.p||'';
      if(gesperrt(z,id,name,h)){await abmelden();location.replace('/schluessel/#gesperrt');return}
      if(!name||(z.fuer!=='alle'&&name!==z.admin)) return;
      if(z.geraete?.[id]?.apps?.[APP]!==heute()||z.geraete[id].p!==name||z.geraete[id].h!==h)
        await aendere(t,'Gerät benutzt',z=>{const g=(z.geraete??={})[id]??={seit:heute(),apps:{}};if(g.gesperrt) return false;Object.assign(g,{p:name,h,typ:typ()});(g.apps??={})[APP]=heute()});
      await abgeben(t,z,name,h).catch(()=>{});
      localStorage.setItem(OK,h); // Einkaufsliste und To-do lassen damit weitere Geräte derselben Person zu
    }catch{}
  }
  if(APP){setTimeout(pruefe,1500);document.addEventListener('visibilitychange',()=>{if(!document.hidden) pruefe()})}
  return {lies,heute,hash,geraet,typ,lade,schreibe,aendere,gesperrt,abmelden,abgeben,kopf,mieter,CFG,OK};
})();

/* Refuse d'être affiché dans le cadre d'un autre site (protection contre le clickjacking). */
(function(){var ok=true;try{ok=window.top===window.self||window.top.location.origin===location.origin}catch(_){ok=false}
if(!ok){document.documentElement.style.display='none';throw new Error('cadre refusé');}})();
{
const I=JSON.parse(document.getElementById('items').textContent);
const L=['Faible','Modéré','Élevé','Critique'];
const M=['janv.','févr.','mars','avr.','mai','juin','juil.','août','sept.','oct.','nov.','déc.'];
const J=['dim.','lun.','mar.','mer.','jeu.','ven.','sam.'];
const e=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const $=id=>document.getElementById(id);
const dt=id=>{const [y,m,d]=id.slice(0,10).split('-').map(Number);return new Date(y,m-1,d)};
const monday=d=>{const x=new Date(d);x.setDate(x.getDate()-((x.getDay()+6)%7));return x};
let filter='all',sel=null,mode='b',C=[];
const store={get(k){try{return new Set(JSON.parse(localStorage.getItem('veille-'+k)||'[]'))}catch(_){return new Set()}},
 set(k,v){try{localStorage.setItem('veille-'+k,JSON.stringify([...v].slice(-500)))}catch(_){}}};
const READ=store.get('lu'),FAV=store.get('favoris');
const markRead=id=>{if(!READ.has(id)){READ.add(id);store.set('lu',READ)}};
const syncFav=()=>{const on=sel&&FAV.has(sel);$('fav').setAttribute('aria-pressed',!!on);$('fav').textContent=on?'★ Favori':'☆ Favori'};
const H=id=>id.replace(/[^A-Za-z0-9-]/g,'-');
const okUrl=u=>/^https?:\/\/[^\s"'<>`]+$/i.test(String(u||''));
const fmtDay=d=>`${J[d.getDay()]} ${d.getDate()} ${M[d.getMonth()]}`;
const KSRC={KEV:'Catalogue CISA KEV','CERT-FR':'Alerte CERT-FR',PRESSE:'Exploitation signalée par la presse',EDITEUR:'Avis éditeur',NVD:'Nouvelle CVE (NVD)',EPSS:'EPSS en forte hausse'};
const KLAB={KEV:'KEV',"CERT-FR":'CERT-FR',PRESSE:'Presse',EDITEUR:'Éditeur',NVD:'NVD',EPSS:'EPSS'};
const cInfo=c=>{
 const cv=c.cves&&c.cves.length?c.cves:null;
 const ref=cv?cv[0]+(cv.length>1?` +${cv.length-1}`:''):(c.ref||c.id.split(':').pop());
 const prod=(c.produit||((c.title.split(' — ')[0]||'').split(' · ').slice(-1)[0])).replace(/^(\S+)\s+\1\b/i,'$1');
 const sc=cv?Math.max(0,...cv.map(x=>((c.data||{})[x]||{}).cvss||0)):0;
 const t=(c.title.match(/CVSS ([\d,]+)/)||[])[1];
 return {ref,prod,cv:sc?String(sc.toFixed(1)).replace('.',','):t,d:new Date(c.date),niv:c.niveau||(c.kind==='KEV'||c.kind==='CERT-FR'?'rouge':'orange'),env:c.env||[]};
};
const SRC_CSS=`:root{color-scheme:light dark;--bg:light-dark(#e9eaec,#141517);--card:light-dark(#fff,#1d1f22);--ink:light-dark(#111214,#ececed);--mute:light-dark(#5b5f66,#a2a6ad);--rule:light-dark(#d3d5d9,#2d3034);--acc:#ff4f00}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 Geist,system-ui,sans-serif}
.w{max-width:820px;margin:0 auto;padding:28px max(4vw,16px) 48px}
h1{font-size:clamp(26px,4vw,36px);line-height:1.1;letter-spacing:-.01em;margin:0 0 10px;font-weight:600}
.meta{color:var(--mute);font-size:14px;margin-bottom:18px;display:flex;gap:12px;flex-wrap:wrap}
.card{background:var(--card);border:1px solid var(--rule);border-left:5px solid var(--acc);border-radius:10px;padding:18px 20px}
a{color:inherit;text-decoration-color:var(--acc);text-underline-offset:3px}
blockquote{margin:14px 0;padding:10px 14px;border-left:3px solid var(--rule);background:color-mix(in srgb,var(--bg) 60%,transparent);border-radius:0 8px 8px 0}
code{font:500 13px "Geist Mono",ui-monospace,monospace;overflow-wrap:anywhere}
small{color:var(--mute);font-size:14px}p{margin:0 0 12px}
.pill{display:inline-block;font:600 13px Geist,system-ui,sans-serif;padding:3px 10px;border-radius:999px;margin-bottom:10px;border:1px solid var(--rule)}
.ids{font:500 15px "Geist Mono",ui-monospace,monospace;color:var(--mute);margin:-4px 0 8px;overflow-wrap:anywhere}
h1{overflow-wrap:anywhere}\n.tlp{font:600 11px Geist,system-ui,sans-serif;letter-spacing:.04em;border:1px solid var(--rule);border-radius:3px;padding:0 5px}`;
const showCrit=c=>{
 const i=cInfo(c);
 const doc=`<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><base target="_blank"><link rel="stylesheet" href="/veille-cti/assets/fonts.css"><style>${SRC_CSS}</style></head><body><div class="w"><div class="pill ${i.niv}">${i.niv==='rouge'?'🔴 Exploitée':'🟠 Critique'}</div><h1>${e(i.prod)}</h1><div class="ids">${e(i.ref)}${i.cv?` · CVSS ${e(i.cv)}`:''} · ${e(KSRC[c.kind]||c.kind)}</div><div class="meta"><span class="tlp">TLP:CLEAR</span><span>Détectée le ${i.d.toLocaleString('fr-FR',{dateStyle:'long',timeStyle:'short'})}</span>${okUrl(c.link)?`<a href="${e(c.link)}">${/nvd\.nist\.gov/.test(c.link)?'Fiche NVD':'Source officielle'} →</a>`:''}</div><div class="card">${c.html}</div></div></body></html>`;
 const v=$('view');v.removeAttribute('src');v.setAttribute('sandbox','allow-popups allow-popups-to-escape-sandbox');v.srcdoc=doc;
 $('cur').textContent=i.ref;$('open').href=okUrl(c.link)?c.link:'#';
 document.title=i.ref+' — CVE critiques';
};

const render=()=>{
 const q=$('q').value.trim().toLowerCase();
 for(const b of $('filters').children)b.hidden=!!b.dataset.m&&b.dataset.m!==mode;
 $('csel').hidden=mode!=='c';
 let html='',grp='';
 if(mode==='b'){
  const rows=I.filter(it=>(filter==='all'||(filter==='hot'&&it.niveau>=2)||(filter==='p1'&&it.p1>0)||(filter==='fav'&&FAV.has(it.id))||(filter==='unread'&&!READ.has(it.id)))&&(!q||it.search.includes(q)));
  for(const it of rows){
   const d=dt(it.id),w=monday(d),wl=`Semaine du ${w.getDate()} ${M[w.getMonth()]} ${w.getFullYear()}`;
   if(wl!==grp){html+=`<div class="week">${wl}</div>`;grp=wl}
   const hit=q&&it.cves.find(c=>c.toLowerCase().includes(q));
   html+=`<button type="button" class="tab ${it.id===sel?'on':''} ${READ.has(it.id)?'':'unread'}" data-id="${e(it.id)}"><span class="day"><small>${J[d.getDay()]}</small><b>${d.getDate()}</b></span><span class="what"><b>${FAV.has(it.id)?'<span class="star">★</span> ':''}${e(it.edition)}${it.lecture?` <span class="mins">· ~${e(it.lecture)} min</span>`:''}</b><span>${hit?`<span class="hit">${e(hit)}</span> · `:''}${e(it.resume)}</span></span><span class="lvl l${it.niveau}">${L[it.niveau]}</span></button>`;
  }
  $('list').innerHTML=html||'<div class="empty">Aucun bulletin ne correspond.</div>';
 }else{
  const ty=$('ctype').value,ve=$('cvendor').value;
  const rows=C.filter(c=>{const i=cInfo(c);return (filter!=='fav'||FAV.has(c.id))&&(filter!=='unread'||!READ.has(c.id))&&(filter!=='rouge'||i.niv==='rouge')&&(filter!=='orange'||i.niv==='orange')&&(filter!=='env'||i.env.length)&&(!ty||c.kind===ty)&&(!ve||(c.editeur||'')===ve)&&(!q||(c.title+' '+c.html+' '+(c.produit||'')).toLowerCase().includes(q))});
  const day=86400000,now=Date.now();
  for(const c of rows){
   const i=cInfo(c),gl=fmtDay(i.d);
   if(gl!==grp){html+=`<div class="week">${gl}</div>`;grp=gl}
   const hh=i.d.toLocaleTimeString('fr-FR',{hour:'2-digit',minute:'2-digit'});
   html+=`<button type="button" class="tab ${i.niv} ${c.id===sel?'on':''} ${READ.has(c.id)?'':'unread'}" data-c="${e(c.id)}"><span class="day"><small>${hh}</small><b style="font-size:15px">${i.cv?e(i.cv):'—'}</b></span><span class="what"><span class="cveid">${now-i.d<day?'<i class="new" aria-label="moins de 24 h"></i>':''}${FAV.has(c.id)?'<span class="star">★</span> ':''}${e(i.ref)}</span><span>${e(i.prod)}${i.env.map(x=>`<span class="envt">${e(x)}</span>`).join('')}${c.maj&&now-new Date(c.maj)<day?' <span class="majt">· mis à jour</span>':''}</span></span><span class="kind ${e(c.kind)}">${e(KLAB[c.kind]||c.kind)}</span></button>`;
  }
  $('list').innerHTML=(html||`<div class="empty">${C.length?'Aucune alerte ne correspond.':'Chargement des alertes…'}</div>`)+(ARCH===null?'<button type="button" class="more" id="loadarch">Charger les alertes archivées</button>':ARCH.length?`<div class="empty">Archive chargée : ${ARCH.map(e).join(', ')}</div>`:'');
 }
};
const open=(id,push)=>{
 const it=I.find(x=>x.id===id)||I[0]; if(!it)return;
 sel=it.id;
 const url=`bulletins/${it.id}.html`;
 $('view').removeAttribute('srcdoc');$('view').removeAttribute('sandbox');
 if($('view').getAttribute('src')!==url)$('view').setAttribute('src',url);
 $('cur').textContent=it.date;$('open').href=url;
 document.title='Bulletin CTI — '+it.date;
 if(push&&location.hash!=='#'+it.id)history.replaceState(null,'','#'+it.id);
 syncFav();render();
};
const openC=(id,push)=>{
 const c=C.find(x=>x.id===id); if(!c)return;
 sel=c.id; showCrit(c);
 if(push)history.replaceState(null,'','#c-'+H(c.id));
 syncFav();render();
};
const setMode=m=>{mode=m;if((m==='c'&&(filter==='hot'||filter==='p1'))||(m==='b'&&['rouge','orange','env'].includes(filter))){filter='all';for(const x of $('filters').children)x.setAttribute('aria-pressed',x.dataset.f==='all')}for(const b of $('mode').children)b.setAttribute('aria-selected',b.dataset.m===m);$('q').placeholder=m==='b'?'Rechercher : CVE, produit, acteur…':'Rechercher : CVE, éditeur, produit…';render()};
$('mode').addEventListener('click',ev=>{const b=ev.target.closest('button');if(b)setMode(b.dataset.m)});
$('list').addEventListener('click',ev=>{const b=ev.target.closest('.tab');if(!b)return;markRead(b.dataset.c||b.dataset.id);if(b.dataset.c)openC(b.dataset.c,true);else open(b.dataset.id,true);$('app').classList.add('reading')});
$('back').addEventListener('click',()=>$('app').classList.remove('reading'));
$('fav').addEventListener('click',()=>{if(!sel)return;FAV.has(sel)?FAV.delete(sel):FAV.add(sel);store.set('favoris',FAV);syncFav();render()});
$('q').addEventListener('input',render);
$('filters').addEventListener('click',ev=>{const b=ev.target.closest('button');if(!b)return;filter=b.dataset.f;for(const x of $('filters').children)x.setAttribute('aria-pressed',x===b);render()});
const route=()=>{
 const h=location.hash.slice(1);
 if(h.startsWith('c-')){const c=C.find(x=>'c-'+H(x.id)===h);if(c){markRead(c.id);setMode('c');openC(c.id,false);$('app').classList.add('reading');return true}}
 else if(h&&I.some(x=>x.id===h)){markRead(h);setMode('b');open(h,false);$('app').classList.add('reading');return true}
 return false;
};
window.addEventListener('hashchange',route);
let ARCH=null;
const vendors=()=>{const n={};for(const c of C)if(c.editeur)n[c.editeur]=(n[c.editeur]||0)+1;
 const cur=$('cvendor').value;$('cvendor').innerHTML='<option value="">Tous les éditeurs</option>'+Object.entries(n).sort((a,b)=>b[1]-a[1]).map(([v,k])=>`<option value="${e(v)}">${e(v)} (${k})</option>`).join('');$('cvendor').value=cur};
$('ctype').addEventListener('change',render);$('cvendor').addEventListener('change',render);
$('list').addEventListener('click',ev=>{if(ev.target.id!=='loadarch')return;ev.stopPropagation();ev.target.disabled=true;ev.target.textContent='Chargement…';
 fetch('critique/archive/index.json',{cache:'no-store'}).then(r=>r.ok?r.json():[]).then(ms=>Promise.all(ms.map(m=>fetch(`critique/archive/${encodeURIComponent(m)}.json`).then(r=>r.ok?r.json():[]).catch(()=>[]))).then(ls=>{
  const ids=new Set(C.map(x=>x.id));for(const l of ls)for(const x of l)if(!ids.has(x.id))C.push(x);ARCH=ms;vendors();render()})).catch(()=>{ARCH=[];render()})},true);
fetch('critique/items.json',{cache:'no-store'}).then(r=>r.ok?r.json():[]).then(d=>{
 C=Array.isArray(d)?d:[];vendors();
 const recent=C.filter(c=>Date.now()-new Date(c.date)<86400000).length;
 if(recent){$('ncrit').textContent=recent;$('ncrit').hidden=false}
 if(location.hash.startsWith('#c-'))route();else render();
}).catch(()=>{C=[];render()});
if(!route())open((I[0]||{}).id,false);
}

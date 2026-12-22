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
const syncFav=()=>{const on=sel&&FAV.has(sel);$('fav').setAttribute('aria-pressed',!!on);$('fav').textContent=on?'★ Dans les favoris':'Ajouter aux favoris'};
const H=id=>id.replace(/[^A-Za-z0-9-]/g,'-');
const okUrl=u=>/^https?:\/\/[^\s"'<>`]+$/i.test(String(u||''));
const fmtDay=d=>`${J[d.getDay()]} ${d.getDate()} ${M[d.getMonth()]}`;
const KSRC={KEV:'Catalogue CISA KEV','CERT-FR':'Alerte CERT-FR',PRESSE:'Exploitation signalée par la presse',EDITEUR:'Avis éditeur',NVD:'Nouvelle CVE (NVD)',EPSS:'EPSS en forte hausse'};
const SHORT={confirmee:'Confirmée',signalee:'Signalée',scans:'Scans',poc:'PoC',aucune:'Aucune',inconnu:'—'};
const KLAB={KEV:'KEV',"CERT-FR":'CERT-FR',PRESSE:'Presse',EDITEUR:'Éditeur',NVD:'NVD',EPSS:'EPSS'};
const cInfo=c=>{
 const cv=c.cves&&c.cves.length?c.cves:null;
 const ref=cv?cv[0]+(cv.length>1?` +${cv.length-1}`:''):(c.ref||c.id.split(':').pop());
 const prod=(c.produit||((c.title.split(' — ')[0]||'').split(' · ').slice(-1)[0])).replace(/^(\S+)\s+\1\b/i,'$1');
 const sc=cv?Math.max(0,...cv.map(x=>((c.data||{})[x]||{}).cvss||0)):0;
 const t=(c.title.match(/CVSS ([\d,]+)/)||[])[1];
 return {ref,prod,cv:sc?String(sc.toFixed(1)).replace('.',','):t,d:new Date(c.date),niv:c.niveau||(c.kind==='KEV'||c.kind==='CERT-FR'?'rouge':'orange'),env:c.env||[]};
};
const SRC_CSS=`:root{color-scheme:light dark;--bg:light-dark(#eef0f2,#121212);--card:light-dark(#fff,#1a1a1a);--tint:light-dark(#f1f2f4,#1f1f1f);--ink:light-dark(#141414,#ededed);--soft:light-dark(#33363b,#cfcfcf);--mute:light-dark(#5e636b,#8f8f8f);--rule:light-dark(#dcdfe3,#242424);--acc:#ff5a1f;--acc-ink:light-dark(#c93d0b,#ff7a45);--acc-bg:light-dark(#fff0e8,#2a1810);--acc-bd:light-dark(#ffc9b0,#5a2a16);--warn:light-dark(#a86c00,#e8b23a)}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 Geist,system-ui,sans-serif;overflow-wrap:break-word}
.w{max-width:960px;margin:0 auto;padding:32px max(4vw,16px) 56px;display:flex;flex-direction:column;gap:22px}
a{color:inherit;text-decoration-color:var(--acc);text-underline-offset:3px}a:hover{color:var(--acc-ink)}
h1{font-size:clamp(28px,4.5vw,40px);line-height:1.1;letter-spacing:-.03em;margin:0;font-weight:700;overflow-wrap:anywhere}
h2{margin:0 0 10px;font-size:16px;font-weight:600}
.top{display:flex;flex-wrap:wrap;gap:8px;align-items:center;font-size:14px;color:var(--mute)}
.st{font-size:13px;font-weight:600;border-radius:999px;padding:2px 10px;border:1px solid var(--rule);color:var(--soft)}
.st.confirmee{color:var(--acc-ink);background:var(--acc-bg);border-color:var(--acc-bd)}.st.signalee,.st.scans{color:var(--warn)}
.tlp{font-size:12px;font-weight:600;color:var(--bg);background:var(--ink);border-radius:4px;padding:1px 6px}
.ids{font:500 15px "Geist Mono",ui-monospace,monospace;color:var(--mute);margin-top:-12px;overflow-wrap:anywhere}
.lead{margin:0;color:var(--soft);max-width:66ch;font-size:17px}
.facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}
.facts div{background:var(--card);border:1px solid var(--rule);border-radius:12px;padding:12px 14px}
.facts small{display:block;font-size:13px;color:var(--mute)}.facts b{font-size:17px;font-weight:600}.facts b.big{font-size:24px}
.box{background:var(--card);border:1px solid var(--rule);border-radius:14px;padding:16px 20px}
.lad{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:6px;margin-bottom:10px}
.lad div{display:flex;flex-direction:column;gap:6px;font-size:13px;color:var(--mute)}.lad i{height:6px;border-radius:3px;background:var(--rule)}
.lad .past i{background:var(--acc-bd)}.lad .cur i{background:var(--acc)}.lad .cur{color:var(--acc-ink);font-weight:600}
.note{font-size:15px;color:var(--soft);margin:0}
.chips{display:flex;flex-wrap:wrap;gap:8px}.chips span{font-size:15px;background:var(--tint);border:1px solid var(--rule);border-radius:8px;padding:5px 10px}
.desc{font-size:15px;color:var(--soft);margin:0}code{display:block;margin-top:10px;font:500 13px "Geist Mono",ui-monospace,monospace;color:var(--mute);overflow-wrap:anywhere}
.src{font-size:14px;color:var(--mute);display:flex;flex-wrap:wrap;gap:6px 14px}.src a{color:var(--ink)}
.legacy{background:var(--card);border:1px solid var(--rule);border-radius:14px;padding:18px 20px}
@media(max-width:640px){.facts{grid-template-columns:repeat(2,minmax(0,1fr))}.lad{gap:3px}.lad div{font-size:10px}}`;
const tidyV=v=>String(v).replace(/^(\S+)\s+\1\b/i,'$1').replace(/\s+(?:\S+\s+→\s+)?<\s+(.+?)\s+\(corrigé en \1\)$/,' : corrigé en $1');
const fr=x=>String(x).replace('.',',');
const LAD=['aucune','poc','scans','signalee','confirmee'],LADL=['Aucune','PoC public','Scans','Signalée','Confirmée'];
const showCrit=c=>{
 const i=cInfo(c),cv=c.cves||[],D0=cv.map(x=>(c.data||{})[x]).filter(Boolean);
 const st=Array.isArray(c.statut)?c.statut:null,co=Array.isArray(c.correctif)?c.correctif:null;
 const when=i.d.toLocaleString('fr-FR',{day:'numeric',month:'long',hour:'2-digit',minute:'2-digit'});
 let body;
 if(D0.length){
  const best=D0.reduce((a,b)=>(+b.cvss||0)>(+a.cvss||0)?b:a,D0[0]);
  const ep=D0.map(d=>d.epss).find(x=>x!=null&&x!=='None');
  const poc=D0.reduce((n,d)=>n+(+d.poc||0),0);
  const vers=[...new Set(D0.flatMap(d=>d.versions||[]))].slice(0,12);
  const refs=[...new Set(D0.flatMap(d=>d.refs||[]))].filter(okUrl).slice(0,4);
  const k=st?LAD.indexOf(st[0]):-1;
  body=`<div class="facts"><div><small>CVSS ${e(best.cvss_v||'')}</small><b class="big">${best.cvss?e(fr((+best.cvss).toFixed(1))):'N/A'}</b></div><div><small>EPSS</small><b>${ep?e(fr((+ep).toFixed(3))):'pas encore calculé'}</b></div><div><small>PoC public</small><b>${poc?poc+' dépôt'+(poc>1?'s':'')+' (non vérifiés)':'non référencé'}</b></div><div><small>Correctif</small><b>${e(co?co[0]:'N/A')}</b></div></div>
${st?`<div class="box"><h2>Statut d'exploitation</h2><div class="lad">${LAD.map((x,j)=>`<div class="${j===k?'cur':j<k?'past':''}"><i></i>${LADL[j]}</div>`).join('')}</div><p class="note">${e(st[1])}${st[2]?' : '+e(st[2]):''}.</p></div>`:''}
${c.contournement?`<div class="box"><h2>Contournement</h2><p class="note">${e(c.contournement)}</p></div>`:''}
${vers.length?`<div><h2>Versions touchées</h2><div class="chips">${vers.map(v=>`<span>${e(tidyV(v))}</span>`).join('')}</div></div>`:''}
${D0.some(d=>d.desc)?`<div class="box"><h2>Description${cv.length>1?' (première CVE)':''}, en anglais</h2><p class="desc">${e((D0.find(d=>d.desc)||{}).desc)}</p>${best.vector?`<code>${e(best.vector)}</code>`:''}</div>`:''}
<div class="src">Sources ${okUrl(c.source_url)?`<a href="${e(c.source_url)}">${e(c.source_titre||'Article')}</a>`:''}${refs.map(u=>`<a href="${e(u)}">${e(new URL(u).hostname.replace(/^www\./,''))}</a>`).join('')}${okUrl(c.link)?`<a href="${e(c.link)}">${/nvd\.nist\.gov/.test(c.link)?'Fiche NVD':'Source officielle'}</a>`:''}</div>`;
 }else body=`<div class="legacy">${c.html}</div>`;
 const doc=`<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><base target="_blank"><link rel="stylesheet" href="/veille-cti/assets/fonts.css"><style>${SRC_CSS}</style></head><body><div class="w"><div class="top">${st?`<span class="st ${e(st[0])}">Exploitation : ${e(st[1].toLowerCase())}</span>`:`<span class="st">${i.niv==='rouge'?'Exploitée':'Critique'}</span>`}<span class="tlp">TLP:CLEAR</span><span>détectée le ${e(when)}</span>${c.maj_note?`<span>· ${e(c.maj_note)}</span>`:''}</div><h1>${e(i.prod)}</h1><div class="ids">${e(cv.join(', ')||i.ref)}</div><p class="lead">${e(String(c.why||'').charAt(0).toUpperCase()+String(c.why||'').slice(1))}</p>${body}</div></body></html>`;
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
   html+=`<button type="button" class="tab ${it.id===sel?'on':''} ${READ.has(it.id)?'':'unread'}" data-id="${e(it.id)}"><span class="day"><small>${J[d.getDay()]}</small><b>${d.getDate()}</b></span><span class="what"><b>${FAV.has(it.id)?'<span class="star">★</span> ':''}${hit?`<span class="hit">${e(hit)}</span> · `:''}${e(it.resume||it.edition)}</b><span>${e(it.edition)}${it.lecture?` · lecture ${e(it.lecture)} min`:''}</span></span><span class="lvl l${it.niveau}">${L[it.niveau]}</span></button>`;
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
   html+=`<button type="button" class="tab ${i.niv} ${c.id===sel?'on':''} ${READ.has(c.id)?'':'unread'}" data-c="${e(c.id)}"><span class="day"><small>${hh}</small><b style="font-size:15px">${i.cv?e(i.cv):'—'}</b></span><span class="what"><span class="cveid">${now-i.d<day?'<i class="new" aria-label="moins de 24 h"></i>':''}${FAV.has(c.id)?'<span class="star">★</span> ':''}${e(i.ref)}</span><span>${e(i.prod)}${i.env.map(x=>`<span class="envt">${e(x)}</span>`).join('')}${c.maj&&now-new Date(c.maj)<day?' <span class="majt">· mis à jour</span>':''}</span></span>${(()=>{const st=Array.isArray(c.statut)?c.statut:[i.niv==='rouge'?'confirmee':'aucune',i.niv==='rouge'?'Exploitée':'Critique'];return `<span class="lvl s-${e(st[0])}" title="${e(KSRC[c.kind]||c.kind)}">${e(SHORT[st[0]]||st[1])}</span>`})()}</button>`;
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

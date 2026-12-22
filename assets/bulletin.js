/* Refuse d'être affiché dans le cadre d'un autre site (protection contre le clickjacking). */
(function(){var ok=true;try{ok=window.top===window.self||window.top.location.origin===location.origin}catch(_){ok=false}
if(!ok){document.documentElement.style.display='none';throw new Error('cadre refusé');}})();
{
const D=JSON.parse(document.getElementById('data').textContent);
const e=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const $=id=>document.getElementById(id);
const L=['Faible','Modéré','Élevé','Critique'];
const okUrl=u=>/^https?:\/\/[^\s"'<>`]+$/i.test(String(u||''));
const src=a=>(a||[]).map(s=>okUrl(s.u)?`<a href="${e(s.u)}" target="_blank" rel="noopener noreferrer">${e(s.t)}</a>`:e(s.t)).join(' · ');
const ttpUrl=id=>'https://attack.mitre.org/techniques/'+id.replace('.','/')+'/';

document.title='Bulletin CTI — '+D.date;
$('title').textContent='Niveau de menace '+L[D.niveau].toLowerCase();
$('meta').innerHTML=`<span class="tlp">TLP:CLEAR</span><span>${e(D.date)}</span><span>${e(D.periode)}</span>${D.calc&&D.calc.lecture?`<span>Lecture ~${e(D.calc.lecture)} min</span>`:''}${window.self===window.top?'<a href="/veille-cti/">Toutes les éditions</a>':''}`;
$('track').innerHTML=L.map((l,i)=>`<div class="seg ${i>D.niveau?'up':''} ${i===D.niveau?'cur':''}"></div>`).join('');
$('labels').innerHTML=L.map((l,i)=>`<span class="${i===D.niveau?'cur':''}">${l}</span>`).join('');
const J0=String(D.justification||'');
$('why').innerHTML=`${e(J0.charAt(0).toUpperCase()+J0.slice(1))}${D.calc&&D.calc.regle?`<span class="rule">Règle appliquée : ${e(D.calc.regle)}</span>`:''}`;

const V=D.vulns||[],R=(D.ransomware||{}).victimes||[],F=D.fuites||[],M=D.menaces||[];
const nFR=F.filter(f=>f.pays==='FR').length;
const T=[[V.filter(v=>v.prio===1).length,'vulnérabilités P1'],[V.filter(v=>v.kev).length,'au KEV cette période'],[R.length,'revendications ransomware France'],[nFR,`fuites en France${F.length>nFR?' (sur '+F.length+')':''}`]];
$('tally').innerHTML=T.map(t=>`<div><strong>${e(t[0])}</strong><span>${e(t[1])}</span></div>`).join('');
$('bluf').innerHTML=(D.bluf||[]).map(b=>`<li><span class="pp p${b.p}">P${b.p}</span><div><b>${e(b.sujet)}</b> <span class="t">— ${e(b.texte)}</span></div></li>`).join('');

const STATUT={confirmee:'Confirmée',signalee:'Signalée, non confirmée',scans:'Scans observés',poc:'PoC public',aucune:'Aucune connue'};
const short=x=>{x=String(x??'N/A');return x.length>26?x.replace(/\s*\(.*$/,''):x};
const facts=v=>{const st=v.statut&&STATUT[v.statut];const hot=v.statut==='confirmee'||(!st&&/^oui/i.test(v.exploit));
 return `<div class="facts"><div><small>CVSS ${e(v.cvssv||'')}</small><b>${e(v.cvss)}</b></div><div><small>EPSS${v.pct&&v.pct!=='N/A'?' · p'+e(v.pct):''}</small><b>${e(short(v.epss))}</b></div><div class="${hot?'hot':(v.statut==='signalee'||v.statut==='scans')?'warn':''}" title="${e(v.statut_source||'')}"><small>Exploitation${v.kev?' · KEV':''}</small><b>${e(st||v.exploit)}</b></div><div><small>Correctif</small><b>${e(v.correctif)}</b></div></div>`};
const vcard=v=>{
 const ids=v.cves.length?v.cves.map(c=>`<span class="cve">${e(c)}</span>`).join(', '):'<span class="cve">sans CVE</span>';
 const top=`<div class="in"><div class="head"><span class="pill p${v.prio}">P${v.prio}</span>${ids}</div><h3>${e(v.titre)}</h3>${facts(v)}</div>`;
 const meta=`<div class="src"><span>Produit : ${e(v.produit)}</span><span>Type : ${e(v.type)}</span><span>PoC : ${e(v.poc)}</span>${v.statut_source?`<span>Exploitation : ${e(v.statut_source)}</span>`:''}${v.sources?`<span>Sources : ${src(v.sources)}</span>`:''}</div>`;
 const cont=v.contournement?`<div class="wide"><h4>Contournement</h4>${e(v.contournement)}</div>`:'';
 if(v.quoi) return `<article class="card" data-cves="${e(v.cves.join(' '))}">${top}<div class="in"><div class="qcp"><div><h4>Quoi</h4><p>${e(v.quoi)}</p></div><div><h4>Comment</h4><p>${e(v.comment)}</p></div><div><h4>Pourquoi c'est important</h4><p>${e(v.pourquoi)}</p></div></div></div><div class="act"><div><h4>Détection</h4>${e(v.detection)}</div><div><h4>Remédiation</h4>${e(v.remediation)}</div>${cont}</div>${meta}</article>`;
 return `<article class="card" data-cves="${e(v.cves.join(' '))}">${top}${v.resume?`<div class="in resume">${e(v.resume)}</div>`:''}${cont?`<div class="act">${cont}</div>`:''}${meta}</article>`;
};
const conf=n=>['','faible','moyenne','élevée'][n]||'';
const mcard=m=>{
 const cols=[['Quoi',m.quoi],['Comment',m.comment],["Pourquoi c'est important",m.pourquoi]].filter(c=>c[1]&&c[1]!=='N/A');
 const attr=m.acteur&&m.acteur!=='N/A'?`<div class="attr"><span>Acteur : ${e(m.acteur)}</span>${m.confiance?`<span>Confiance ${conf(m.confiance)}</span>`:''}</div>`:'';
 const ss=(m.sources||[]).filter((x,i,a)=>a.findIndex(y=>(y.u||y.t)===(x.u||x.t))===i);
 return `<article class="card"><div class="in"><h3>${e(m.titre)}</h3>${attr}<div class="qcp">${cols.map(c=>`<div><h4>${c[0]}</h4><p>${e(c[1])}</p></div>`).join('')}</div>${m.ttps&&m.ttps.length?`<div class="ttps">${m.ttps.map(t=>`<a href="${ttpUrl(t[0])}" target="_blank" rel="noopener"><span>${e(t[0])}</span> ${e(t[1])}</a>`).join('')}</div>`:''}</div><div class="src">Sources : ${src(ss)}</div></article>`;
};
const mini=M.filter(m=>!(m.comment||m.pourquoi)&&!(m.ttps||[]).length);
const big=M.filter(m=>!mini.includes(m));

const S=[];
if((D.a_venir||[]).length) S.push(['avenir','À venir',`<div class="list">${D.a_venir.map(x=>`<div class="item"><div class="name"><b>${e(x.date)}</b> — ${e(x.produit)}</div><div class="sub sub2">${e(x.annonce)}${x.action?` <em>${e(x.action)}</em>`:''}</div><div class="sub">${x.source?src([x.source]):''}</div></div>`).join('')}</div>`]);
if((D.corrections||[]).length) S.push(['corrections','Corrections',`<div class="list">${D.corrections.map(x=>`<div class="item"><div class="name">${e(x.sujet)}</div><div class="sub sub2">${e(x.correction)}</div><div class="sub">${x.source?src([x.source]):''}</div></div>`).join('')}</div>`]);
const H=id=>id.replace(/[^A-Za-z0-9-]/g,'-');
if(D.semaine){const st=(D.calc||{}).semaine||{};const jj=['dim.','lun.','mar.','mer.','jeu.','ven.','sam.'];
 S.push(['semaine','La semaine écoulée',`${(st.jours||[]).length?`<div class="days">${st.jours.map(j=>{const d=new Date(j.id.slice(0,10)+'T12:00');return `<span><i class="l${j.niveau}" title="${L[j.niveau]}"></i>${jj[d.getDay()]} ${d.getDate()}</span>`}).join('')}</div>`:''}<div class="stats"><div><strong>${e(st.p1??'–')}</strong><span>failles P1</span></div><div><strong>${e(st.kev??'–')}</strong><span>CVE au KEV</span></div><div><strong>${e(st.victimes_fr??'–')}</strong><span>victimes ransomware FR</span></div><div><strong>${e((st.groupes||[])[0]?st.groupes[0][0]:'–')}</strong><span>groupe le plus actif</span></div></div><div class="list"><ul class="plain">${(D.semaine.points||[]).map(x=>`<li>${e(x)}</li>`).join('')}</ul></div>${D.semaine.tendance?`<p class="resume" style="margin:14px 0 0"><b>Tendance.</b> ${e(D.semaine.tendance)}</p>`:''}${(st.cves||[]).length?`<p class="note" style="margin:8px 0 0">CVE revenues plusieurs fois : ${st.cves.map(e).join(', ')}</p>`:''}`]);}
if((D.environnement||[]).length) S.push(['environnement','Postes de travail',`<div class="list">${D.environnement.map(x=>`<div class="item"><div><span class="sys">${e(x.systeme)}</span><div class="name" style="margin-top:6px">${e(x.titre)}</div></div><div class="sub sub2">${e(x.action||'')}</div><div class="sub">${x.source?src([x.source]):''}</div></div>`).join('')}</div>`]);
const p1=V.filter(v=>v.quoi),rest=V.filter(v=>!v.quoi);
S.push(['vulns','Vulnérabilités',`<p class="note">${e(D.alertes||'')}</p>${p1.map(vcard).join('')}${rest.map(vcard).join('')}`,V.length+' cette édition']);
if((D.suivi||[]).length) S.push(['suivi','Suivi',`<div class="list">${D.suivi.map(x=>`<div class="item"><div class="name">${e(x.sujet)}</div><div class="sub2">${e(x.nouveau)}</div><div class="sub">${x.source?src([x.source]):''}</div></div>`).join('')}</div>`]);
const jr=s=>{const m=String(s).match(/(\d{2})\/(\d{2})\/(\d{4})/);if(!m)return '';const d=new Date(+m[3],+m[2]-1,+m[1]),k=(location.pathname.match(/(\d{4})-(\d{2})-(\d{2})/)||[]),t=k[1]?new Date(+k[1],+k[2]-1,+k[3]):new Date();t.setHours(0,0,0,0);const n=Math.round((d-t)/864e5);return n<0?'dépassée':n===0?"aujourd'hui":n===1?'demain':'dans '+n+' jours'};
if((D.echeances||[]).length) S.push(['echeances','Échéances CISA KEV',`<div class="list">${D.echeances.map(x=>`<div class="item"><div class="name">${e(x.produit)}</div><div class="sub"><span class="cve">${e(x.cve)}</span></div><div class="when"><b>${e(jr(x.echeance))}</b><small>${e(x.echeance)}</small></div></div>`).join('')}</div>`,'7 prochains jours']);
S.push(['menaces','Menaces et campagnes',big.map(mcard).join('')+(mini.length?`<div class="list">${mini.map(m=>`<div class="item"><div class="name">${e(m.titre)}</div><div class="sub2">${e(m.quoi)}</div><div class="sub">${src(m.sources)}</div></div>`).join('')}</div>`:''),M.length+' cette édition']);
const rw=D.ransomware||{},gmax=Math.max(1,...(rw.groupes||[]).map(g=>g[1]));
S.push(['ransomware','Ransomware',`${R.length?`<div class="list" style="margin-bottom:12px">${R.map(r=>`<div class="item"><div><div class="name">${e(r.victime)}</div><div class="sub">${e(r.groupe)} · ${e(r.secteur)} · ${e(r.date)}</div></div><div class="sub2">${e(r.note)}</div><span class="tag ${r.verif?'':'unv'}">${e(r.statut)}</span></div>`).join('')}</div>`:''}<div class="card"><div class="rw"><div><div class="big">${R.length}</div><div class="note" style="margin:0">revendication${R.length>1?'s':''} visant la France</div><p class="resume" style="margin:8px 0 0">${e(rw.tendance||'')}</p></div>${(rw.groupes||[]).length?`<div><h4 style="margin:0 0 8px;font-size:12px;color:var(--mute)">Groupes les plus actifs (revendications mondiales)</h4><div class="bars">${rw.groupes.map(g=>`<div class="bar"><span>${e(g[0])}</span><u><i style="width:${g[1]/gmax*100}%"></i></u><span>${g[1]}</span></div>`).join('')}</div></div>`:''}</div></div>`]);
S.push(['fuites','Fuites de données',`<div class="list">${F.map(f=>`<div class="item"><div><div class="name">${e(f.victime)}</div><div class="sub">${e(f.pays)} · ${e(f.volume)}</div></div><div class="sub2">${e(f.donnees)}${f.source?` <span class="sub">· ${src([f.source])}</span>`:''}</div><span class="tag ${f.verif?'':'unv'}">${e(f.statut)}</span></div>`).join('')}</div>`,F.length+' cette édition']);
if((D.en_bref||[]).length) S.push(['enbref','En bref',`<div class="list"><ul class="plain">${D.en_bref.map(x=>`<li>${e(x.texte)}${x.source?` <span class="note">· ${src([x.source])}</span>`:''}</li>`).join('')}</ul></div>`]);
if((D.iocs||[]).length) S.push(['ioc','IOC notables',`<div class="list">${D.iocs.map(i=>`<div class="item" style="grid-template-columns:minmax(0,1fr)"><div><span class="ityp">${e(i.type)}</span><span class="ioc">${e(i.valeur)}</span></div><div class="sub">${e(i.contexte)} · ${e(i.source)}</div></div>`).join('')}</div>`]);
if((D.regl||[]).length) S.push(['regl','Réglementation et justice',`<div class="list"><ul class="plain">${D.regl.map(r=>`<li>${e(r)}</li>`).join('')}</ul></div>`]);
const C=(D.concepts&&D.concepts.length)?D.concepts:(D.lab&&D.lab.concept?[{terme:'Concept du jour',definition:D.lab.concept}]:[]);
if(C.length) S.push(['concepts','Concepts à approfondir',`<div class="concepts">${C.map(c=>`<article class="concept"><h3>${e(c.terme)}</h3><p class="def">${e(c.definition)}</p>${c.fonctionnement?`<p>${e(c.fonctionnement)}</p>`:''}${c.dans_actu?`<p class="actu">Dans l'actualité : <span>${e(c.dans_actu)}</span></p>`:''}</article>`).join('')}</div>`]);

fetch('/veille-cti/critique/items.json',{cache:'no-store'}).then(r=>r.ok?r.json():[]).then(items=>{
 const byCve={};for(const it of (Array.isArray(items)?items:[])){for(const c of (it.cves&&it.cves.length?it.cves:[(it.id||'').split(':').pop()])){if(!byCve[c]||it.niveau==='rouge')byCve[c]=it;}}
 for(const card of document.querySelectorAll('article[data-cves]')){const hit=card.dataset.cves.split(' ').map(c=>byCve[c]).find(Boolean);if(!hit)continue;
  const d=new Date(hit.date);const a=document.createElement('a');a.className='alertb';a.target='_top';a.href='/veille-cti/#c-'+H(hit.id);
  a.textContent='Alerte CVE reçue le '+d.toLocaleDateString('fr-FR',{day:'numeric',month:'short'})+' à '+d.toLocaleTimeString('fr-FR',{hour:'2-digit',minute:'2-digit'});
  card.querySelector('.head').append(a);}
}).catch(()=>{});
$('nav').innerHTML=S.map(s=>`<a href="#${s[0]}">${s[1]}</a>`).join('');
$('main').innerHTML=S.map(s=>`<section id="${s[0]}"><h2 class="sec">${s[1]}${s[3]?`<small>${e(s[3])}</small>`:''}</h2>${s[2]}</section>`).join('');
if('IntersectionObserver' in window){const links=[...$('nav').children];const io=new IntersectionObserver(es=>{for(const x of es)if(x.isIntersecting){links.forEach(l=>l.classList.toggle('on',l.getAttribute('href')==='#'+x.target.id));const on=$('nav').querySelector('.on');if(on)$('nav').scrollTo({left:on.offsetLeft-16,behavior:'auto'})}},{rootMargin:'-80px 0px -70% 0px'});document.querySelectorAll('#main section').forEach(x=>io.observe(x))}
$('foot').innerHTML=`<p><b>Sources consultées.</b> ${e(D.consultees)}.</p><p><b>Données indisponibles.</b> ${e(D.indispo||'aucune')}.</p><p>Bulletin généré automatiquement à partir de sources publiques : vérifier auprès des sources citées avant toute décision. Les revendications de groupes criminels restent « Non vérifiées » tant que la victime ne les a pas confirmées.</p>${D.remarque?`<p>${e(D.remarque)}</p>`:''}`;
}

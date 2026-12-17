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
$('title').textContent='Bulletin CTI — '+D.date;
$('meta').innerHTML=`<span class="tlp">TLP:CLEAR</span><span>${e(D.periode)}</span>${D.calc&&D.calc.lecture?`<span>Lecture ~${e(D.calc.lecture)} min</span>`:''}${window.self===window.top?'<a href="/veille-cti/">Toutes les éditions</a>':''}`;
$('track').innerHTML=L.map((l,i)=>`<div class="seg ${i<D.niveau?'on':''} ${i===D.niveau?'cur':''}"></div>`).join('')+`<div class="pointer" style="left:${(D.niveau+.5)*25}%"></div>`;
$('labels').innerHTML=L.map((l,i)=>`<span class="${i===D.niveau?'cur':''}">${l}</span>`).join('');
$('why').innerHTML=`Niveau de menace : <b>${L[D.niveau]}</b>. ${e(D.justification)}${D.calc&&D.calc.regle?`<span class="rule">Règle appliquée : ${e(D.calc.regle)}</span>`:''}`;

const V=D.vulns||[],R=(D.ransomware||{}).victimes||[],F=D.fuites||[],M=D.menaces||[];
const T=[[V.filter(v=>v.prio===1).length,'vulnérabilités P1'],[V.filter(v=>v.kev).length,'au KEV cette période'],[R.length,'revendications ransomware FR'],[F.filter(f=>f.pays==='FR').length+' / '+F.length,'fuites France / total']];
$('tally').innerHTML=T.map(t=>`<div><strong>${e(t[0])}</strong><span>${e(t[1])}</span></div>`).join('');
$('bluf').innerHTML=(D.bluf||[]).map(b=>`<li><i class="dot p${b.p}"></i><div><b>${e(b.sujet)} :</b> ${e(b.texte)}</div></li>`).join('');

const STATUT={confirmee:'Confirmée',signalee:'Signalée, non confirmée',scans:'Scans observés',poc:'PoC public',aucune:'Aucune connue'};
const chips=v=>`<div class="chips"><span class="chip">CVSS <b>${e(v.cvss)}</b> (${e(v.cvssv)})</span><span class="chip">EPSS <b>${e(v.epss)}</b>${v.pct?' · p'+e(v.pct):''}</span>${v.kev?'<span class="chip hot"><b>KEV</b></span>':''}${v.statut&&STATUT[v.statut]?`<span class="chip ${v.statut==='confirmee'?'hot':v.statut==='aucune'?'dash':''}" title="${e(v.statut_source||'')}">Exploitation : <b>${STATUT[v.statut]}</b>${v.statut_source?' · '+e(v.statut_source):''}</span>`:`<span class="chip ${/^oui/i.test(v.exploit)?'hot':'dash'}">Exploitation : ${e(v.exploit)}</span>`}<span class="chip">PoC : ${e(v.poc)}</span></div>`;
const vcard=v=>{
 const ids=v.cves.map(c=>`<span class="cve">${e(c)}</span>`).join(', ');
 const head=`<div class="head"><span class="pill p${v.prio}">P${v.prio}</span>${ids}</div><h3>${e(v.titre)}</h3>`;
 const facts=`<dl class="row"><div><dt>Produit / versions</dt><dd>${e(v.produit)}</dd></div><div><dt>Type</dt><dd>${e(v.type)}</dd></div><div><dt>Correctif</dt><dd>${e(v.correctif)}</dd></div>${v.contournement?`<div><dt>Contournement</dt><dd>${e(v.contournement)}</dd></div>`:''}</dl>`;
 if(v.quoi) return `<article class="card p${v.prio}" data-cves="${e(v.cves.join(' '))}">${head}${chips(v)}<div class="qcp"><div><h4>Quoi ?</h4><p>${e(v.quoi)}</p></div><div><h4>Comment ?</h4><p>${e(v.comment)}</p></div><div><h4>Pourquoi c'est important ?</h4><p>${e(v.pourquoi)}</p></div></div><div class="act"><div><h4>Détection</h4>${e(v.detection)}</div><div><h4>Remédiation</h4>${e(v.remediation)}</div></div><details><summary>Produit, type et correctif</summary>${facts}</details>${v.sources?`<div class="src">Sources : ${src(v.sources)}</div>`:''}</article>`;
 return `<article class="card p${v.prio}" data-cves="${e(v.cves.join(' '))}">${head}${chips(v)}${facts}${v.resume?`<p class="note" style="margin:6px 0 0">${e(v.resume)}</p>`:''}${v.sources?`<div class="src">Sources : ${src(v.sources)}</div>`:''}</article>`;
};
const conf=n=>n?`<span class="conf" aria-label="confiance ${['','faible','moyenne','élevée'][n]}">${[1,2,3].map(i=>`<i class="${i<=n?'on':''}"></i>`).join('')}</span> ${['','faible','moyenne','élevée'][n]}`:'';
const mcard=m=>{
 const full=m.comment||m.pourquoi;
 const body=full?`<div class="qcp"><div><h4>Quoi ?</h4><p>${e(m.quoi)}</p></div><div><h4>Comment ?</h4><p>${e(m.comment||'N/A')}</p></div><div><h4>Pourquoi c'est important ?</h4><p>${e(m.pourquoi||'N/A')}</p></div></div>`:`<p style="margin:0">${e(m.quoi)}</p>`;
 return `<article class="card">${'<h3>'+e(m.titre)+'</h3>'}${body}${m.acteur&&m.acteur!=='N/A'?`<p class="src" style="color:var(--ink)"><b>Attribution :</b> ${e(m.acteur)} · confiance ${conf(m.confiance)}</p>`:''}${m.ttps&&m.ttps.length?`<div class="ttps">${m.ttps.map(t=>`<a href="${ttpUrl(t[0])}" target="_blank" rel="noopener"><span>${e(t[0])}</span> ${e(t[1])}</a>`).join('')}</div>`:''}<div class="src">Sources : ${src(m.sources)}</div></article>`;
};
const mini=M.filter(m=>!(m.comment||m.pourquoi)&&!(m.ttps||[]).length);
const big=M.filter(m=>!mini.includes(m));

const S=[];
if((D.a_venir||[]).length) S.push(['avenir','📅 À venir',`<div class="list">${D.a_venir.map(x=>`<div class="item"><div class="name"><b>${e(x.date)}</b> — ${e(x.produit)}</div><div class="sub sub2">${e(x.annonce)}${x.action?` <em>${e(x.action)}</em>`:''}</div><div class="sub">${x.source?src([x.source]):''}</div></div>`).join('')}</div>`]);
if((D.corrections||[]).length) S.push(['corrections','✏️ Corrections',`<div class="list">${D.corrections.map(x=>`<div class="item"><div class="name">${e(x.sujet)}</div><div class="sub sub2">${e(x.correction)}</div><div class="sub">${x.source?src([x.source]):''}</div></div>`).join('')}</div>`]);
const H=id=>id.replace(/[^A-Za-z0-9-]/g,'-');
if(D.semaine){const st=(D.calc||{}).semaine||{};const jj=['dim.','lun.','mar.','mer.','jeu.','ven.','sam.'];
 S.push(['semaine','La semaine écoulée',`${(st.jours||[]).length?`<div class="days">${st.jours.map(j=>{const d=new Date(j.id.slice(0,10)+'T12:00');return `<span><i class="l${j.niveau}" title="${L[j.niveau]}"></i>${jj[d.getDay()]} ${d.getDate()}</span>`}).join('')}</div>`:''}<div class="stats"><div><strong>${e(st.p1??'–')}</strong><span>failles P1</span></div><div><strong>${e(st.kev??'–')}</strong><span>CVE au KEV</span></div><div><strong>${e(st.victimes_fr??'–')}</strong><span>victimes ransomware FR</span></div><div><strong>${e((st.groupes||[])[0]?st.groupes[0][0]:'–')}</strong><span>groupe le plus actif</span></div></div><div class="card"><ul class="plain">${(D.semaine.points||[]).map(x=>`<li>${e(x)}</li>`).join('')}</ul>${D.semaine.tendance?`<p class="note" style="margin:8px 0 0">${e(D.semaine.tendance)}</p>`:''}${(st.cves||[]).length?`<p class="note" style="margin:8px 0 0">CVE revenues plusieurs fois : ${st.cves.map(e).join(', ')}</p>`:''}</div>`]);}
if((D.environnement||[]).length) S.push(['environnement','Postes de travail',`<div class="list">${D.environnement.map(x=>`<div class="item"><div><span class="sys">${e(x.systeme)}</span><div class="name" style="margin-top:6px">${e(x.titre)}</div></div><div class="sub sub2">${e(x.action||'')}</div><div class="sub">${x.source?src([x.source]):''}</div></div>`).join('')}</div>`]);
const p1=V.filter(v=>v.quoi),rest=V.filter(v=>!v.quoi);
S.push(['vulns','Vulnérabilités',`<p class="note">${e(D.alertes||'')}</p>${p1.map(vcard).join('')}${rest.length?`<h3 style="margin-top:22px">Autres vulnérabilités (P2 / P3)</h3>${rest.map(vcard).join('')}`:''}`]);
if((D.suivi||[]).length||(D.echeances||[]).length) S.push(['suivi','Suivi',`${(D.suivi||[]).length?`<div class="list">${D.suivi.map(x=>`<div class="item"><div class="name">${e(x.sujet)}</div><div class="sub sub2">${e(x.nouveau)}</div><div class="sub">${x.source?src([x.source]):''}</div></div>`).join('')}</div>`:''}${(D.echeances||[]).length?`<h3 style="margin-top:18px">Échéances KEV des 7 prochains jours</h3><div class="list">${D.echeances.map(x=>`<div class="item"><div class="name">${e(x.echeance)}</div><div class="sub sub2"><span class="cve">${e(x.cve)}</span> · ${e(x.produit)}</div><div></div></div>`).join('')}</div>`:''}`]);
S.push(['menaces','Menaces & campagnes',big.map(mcard).join('')+(mini.length?`<div class="list">${mini.map(m=>`<div class="item"><div class="name">${e(m.titre)}</div><div class="sub sub2">${e(m.quoi)}</div><div class="sub">${src(m.sources)}</div></div>`).join('')}</div>`:'')]);
const rw=D.ransomware||{},gmax=Math.max(1,...(rw.groupes||[]).map(g=>g[1]));
S.push(['ransomware','Ransomware — France',`<div class="list">${R.map(r=>`<div class="item"><div><div class="name">${e(r.victime)}</div><div class="sub">${e(r.groupe)} · ${e(r.secteur)} · ${e(r.date)}</div></div><div class="sub sub2">${e(r.note)}</div><span class="tag ${r.verif?'':'unv'}">${e(r.statut)}</span></div>`).join('')||'<div class="item">Aucune revendication visant la France.</div>'}</div><p class="note" style="margin-top:16px">${e(rw.tendance||'')} Groupes les plus actifs :</p><div class="bars">${(rw.groupes||[]).map(g=>`<div class="bar"><span>${e(g[0])}</span><i style="width:${g[1]/gmax*100}%"></i><span>${g[1]}</span></div>`).join('')}</div>`]);
S.push(['fuites','Fuites de données',`<div class="list">${F.map(f=>`<div class="item"><div><div class="name">${e(f.victime)}</div><div class="sub">${e(f.pays)} · ${e(f.volume)}</div></div><div class="sub sub2">${e(f.donnees)}${f.source?' — '+src([f.source]):''}</div><span class="tag ${f.verif?'':'unv'}">${e(f.statut)}</span></div>`).join('')}</div>`]);
if((D.en_bref||[]).length) S.push(['enbref','En bref',`<div class="card"><ul class="plain">${D.en_bref.map(x=>`<li>${e(x.texte)}${x.source?` <span class="note">· ${src([x.source])}</span>`:''}</li>`).join('')}</ul></div>`]);
if((D.iocs||[]).length) S.push(['ioc','IOC notables',`<div class="scroll"><table style="width:100%;border-collapse:collapse;background:var(--card)"><thead><tr><th align="left">Type</th><th align="left">Valeur</th><th align="left">Contexte</th><th align="left">Source</th></tr></thead><tbody>${D.iocs.map(i=>`<tr><td>${e(i.type)}</td><td class="cve">${e(i.valeur)}</td><td>${e(i.contexte)}</td><td>${e(i.source)}</td></tr>`).join('')}</tbody></table></div>`]);
if((D.regl||[]).length) S.push(['regl','Réglementaire & institutionnel',`<div class="card"><ul class="plain">${D.regl.map(r=>`<li>${e(r)}</li>`).join('')}</ul></div>`]);
const C=(D.concepts&&D.concepts.length)?D.concepts:(D.lab&&D.lab.concept?[{terme:'Concept du jour',definition:D.lab.concept}]:[]);
if(C.length) S.push(['concepts','Concepts à approfondir',`<div class="concepts">${C.map(c=>`<article class="concept"><h3>${e(c.terme)}</h3><h4>C'est quoi ?</h4><p>${e(c.definition)}</p>${c.fonctionnement?`<h4>Comment ça marche ?</h4><p>${e(c.fonctionnement)}</p>`:''}${c.dans_actu?`<p class="actu">Dans l'actu du jour : ${e(c.dans_actu)}</p>`:''}</article>`).join('')}</div>`]);

fetch('/veille-cti/critique/items.json',{cache:'no-store'}).then(r=>r.ok?r.json():[]).then(items=>{
 const byCve={};for(const it of (Array.isArray(items)?items:[])){for(const c of (it.cves&&it.cves.length?it.cves:[(it.id||'').split(':').pop()])){if(!byCve[c]||it.niveau==='rouge')byCve[c]=it;}}
 for(const card of document.querySelectorAll('article[data-cves]')){const hit=card.dataset.cves.split(' ').map(c=>byCve[c]).find(Boolean);if(!hit)continue;
  const d=new Date(hit.date);const a=document.createElement('a');a.className='alertb';a.target='_top';a.href='/veille-cti/#c-'+H(hit.id);
  a.textContent='🚨 Alerte CVE critique reçue le '+d.toLocaleDateString('fr-FR',{day:'numeric',month:'short'})+' à '+d.toLocaleTimeString('fr-FR',{hour:'2-digit',minute:'2-digit'});
  card.querySelector('h3').after(a);}
}).catch(()=>{});
$('nav').innerHTML=S.map(s=>`<a href="#${s[0]}">${s[1]}</a>`).join('');
$('main').innerHTML=S.map(s=>`<section id="${s[0]}"><h2 class="sec">${s[1]}</h2>${s[2]}</section>`).join('');
$('foot').innerHTML=`<p>Bulletin généré automatiquement à partir de sources publiques : vérifier auprès des sources citées avant toute décision. Les revendications de groupes criminels restent « Non vérifiées » tant que la victime ne les a pas confirmées.</p><p>Sources consultées : ${e(D.consultees)}.</p><p>Indisponibles : ${e(D.indispo||'aucune')}.</p>${D.remarque?`<p>${e(D.remarque)}</p>`:''}`;
}

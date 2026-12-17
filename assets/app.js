// 共用渲染與關注項目篩選。
function esc(s){return String(s??"未提供").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function link(url,text){return url?`<a href="${esc(url)}" target="_blank" rel="noopener">${esc(text||url)}</a>`:esc(text||"未提供")}
// 回傳文字命中的關注項目名稱陣列（依設定順序）；text 為比對用字串。
function matchWatched(text,products){
  const t=String(text||"").toLowerCase();
  if(!t)return [];
  return (products||[]).filter(p=>(p.keywords||[]).some(k=>k&&t.includes(String(k).toLowerCase())))
    .map(p=>p.name);
}
async function loadWatched(){
  try{const r=await fetch("config/watched-products.json",{cache:"no-store"});
    if(!r.ok)throw new Error("HTTP "+r.status);
    const d=await r.json();
    return Array.isArray(d.products)?d.products.filter(p=>p&&p.id&&p.name):[];
  }catch(e){return null;}
}
// opts.watched: {storageKey, matchText(item)->string} 啟用關注項目篩選列（#filter）。
async function loadSection(jsonPath,renderItem,opts){
  opts=opts||{};
  const meta=document.getElementById("meta"),status=document.getElementById("status"),
        grid=document.getElementById("grid"),note=document.getElementById("note"),
        filterEl=document.getElementById("filter");
  let data;
  try{const r=await fetch(jsonPath,{cache:"no-store"});if(!r.ok)throw new Error("HTTP "+r.status);data=await r.json();}
  catch(e){meta.innerHTML=`<span class="stale">資料暫時無法載入，請稍後再試。</span>`;return;}
  meta.innerHTML=`資料更新時間：${esc(data.generated_at)}（Asia/Taipei）｜共 ${data.count} 筆`+
    (data.stale?`｜<span class="stale">顯示最近一次更新資料</span>`:"");
  if(note&&data.filter_note)note.textContent=data.filter_note;
  const failed=(data.source_status||[]).filter(s=>s.status!=="ok");
  status.innerHTML=failed.length?`<span class="failed">部分來源暫時無法取得：${failed.map(s=>esc(s.name)).join("、")}</span>`:"";
  const items=data.items||[];
  let watched=null,state={only:false,selected:null};
  if(opts.watched){
    watched=await loadWatched();
    if(watched){
      items.forEach(i=>{i._watched=matchWatched(opts.watched.matchText(i),watched);});
      try{const saved=JSON.parse(localStorage.getItem(opts.watched.storageKey)||"null");
        if(saved&&typeof saved==="object")state={only:!!saved.only,
          selected:Array.isArray(saved.selected)?saved.selected:null};}catch(e){}
      if(!state.selected)state.selected=watched.map(p=>p.id);
      buildFilter();
    }else if(filterEl){
      filterEl.innerHTML=`<span class="stale">篩選功能暫時無法使用。</span>`;
    }
  }
  function buildFilter(){
    const counts={};watched.forEach(p=>counts[p.id]=0);
    items.forEach(i=>watched.forEach(p=>{if(i._watched.includes(p.name))counts[p.id]++;}));
    filterEl.innerHTML=
      `<label class="filter-master"><input type="checkbox" id="watched-only"${state.only?" checked":""}> 只看關注項目</label>`+
      watched.map(p=>`<label class="filter-item"><input type="checkbox" class="watched-product" value="${esc(p.id)}"${state.selected.includes(p.id)?" checked":""}> ${esc(p.name)}（${counts[p.id]}）</label>`).join("")+
      `<button type="button" id="filter-clear">清除篩選</button>`+
      `<span class="meta" id="filter-count"></span>`;
    filterEl.querySelector("#watched-only").addEventListener("change",e=>{
      state.only=e.target.checked;save();draw(currentQuery());});
    filterEl.querySelectorAll(".watched-product").forEach(cb=>cb.addEventListener("change",()=>{
      state.selected=[...filterEl.querySelectorAll(".watched-product:checked")].map(x=>x.value);
      save();draw(currentQuery());}));
    filterEl.querySelector("#filter-clear").addEventListener("click",()=>{
      state={only:false,selected:watched.map(p=>p.id)};save();buildFilter();draw(currentQuery());});
  }
  function save(){try{localStorage.setItem(opts.watched.storageKey,JSON.stringify(state));}catch(e){}}
  function currentQuery(){const b=document.getElementById("search");
    return b?b.value.trim().toLowerCase():"";}
  const draw=q=>{
    let shown=items.filter(i=>!q||JSON.stringify(i).toLowerCase().includes(q));
    const watchedTotal=watched?items.filter(i=>i._watched.length).length:0;
    if(watched&&state.only){
      const names=new Set(watched.filter(p=>state.selected.includes(p.id)).map(p=>p.name));
      shown=shown.filter(i=>i._watched.some(n=>names.has(n)));
    }
    grid.innerHTML=shown.length?shown.map(i=>renderItem(i,i._watched||[])).join("")
      :"<p>沒有符合的資料。</p>";
    const fc=document.getElementById("filter-count");
    if(fc)fc.textContent=`顯示 ${shown.length}／共 ${items.length} 筆（關注項目符合 ${watchedTotal} 筆）`;
  };
  draw("");
  const box=document.getElementById("search");
  if(box)box.addEventListener("input",()=>draw(box.value.trim().toLowerCase()));
}
function row(label,value){return `<p><span class="label">${esc(label)}：</span>${value}</p>`}
function watchedBadges(names){
  return (names||[]).map(n=>`<span class="badge watched">關注：${esc(n)}</span>`).join("");
}
// 通用套話/無具體處置的 ai_action 不顯示（只呈現具體、依來源的處置）
const GENERIC_ACTION=["來源未提供","來源未說明","無法判斷","依來源連結","確認本公司",
  "評估是否影響","盤點是否使用","請查原廠公告","以廠商公告為準"];
function concreteAction(i){
  const a=(i.ai_action||"").trim();
  return a&&!GENERIC_ACTION.some(g=>a.includes(g))?a:"";
}
function aiBlock(i){
  if(!i.ai_summary)return "";
  const act=concreteAction(i);
  return `<div class="ai"><p><span class="label">說明：</span>${esc(i.ai_summary)}</p>`+
    (act?`<p><span class="label">具體處置：</span>${esc(act)}</p>`:"")+
    "</div>";
}
// Azure／Microsoft 365 服務狀態事件（data/incidents.json，Muse 監控維護）。
const INCIDENT_STATUS_CLASS={"進行中":"incident-active","監控中":"incident-monitoring","已恢復":"incident-resolved"};
function incidentCard(i){
  const cls=INCIDENT_STATUS_CLASS[i.status]||"";
  return `<article class="card incident">`+
    `<span class="badge">${esc(i.product)}</span>`+
    `<span class="badge ${cls}">${esc(i.status)}</span>`+
    (i.taiwan_impact?`<span class="badge taiwan">影響台灣</span>`:"")+
    `<h3>${esc(i.id)}｜${esc(i.title_zh)}</h3>`+
    (i.taiwan_impact&&i.taiwan_note?row("台灣影響",esc(i.taiwan_note)):"")+
    row("開始",esc(i.started_at))+row("更新",esc(i.updated_at))+
    (i.summary_zh?`<div class="ai"><p><span class="label">說明：</span>${esc(i.summary_zh)}</p></div>`:"")+
    row("來源",link(i.source_url,"官方狀態頁"))+`</article>`;
}
function renderIncidents(data){
  const items=(data&&data.items)||[];
  const active=items.filter(i=>i.status!=="已恢復");
  const resolved=items.filter(i=>i.status==="已恢復");
  let html="";
  if(active.length){
    html+=`<div class="grid">${active.map(incidentCard).join("")}</div>`;
  }else{
    html+=`<p class="meta">目前無進行中事件。</p>`;
  }
  if(resolved.length){
    html+=`<h3 class="incident-subhead">近期已恢復</h3><div class="grid">${resolved.map(incidentCard).join("")}</div>`;
  }
  if(data&&data.generated_at)
    html+=`<p class="meta">服務狀態更新時間：${esc(data.generated_at)}（Asia/Taipei）</p>`;
  return html;
}
async function loadIncidents(){
  const body=document.getElementById("incidents-body");
  if(!body)return;
  try{const r=await fetch("data/incidents.json",{cache:"no-store"});
    if(!r.ok)throw new Error("HTTP "+r.status);
    body.innerHTML=renderIncidents(await r.json());
  }catch(e){body.innerHTML=`<p class="meta">服務狀態暫時無法載入，請稍後再試。</p>`;}
}
if(typeof module!=="undefined"&&module.exports)module.exports={matchWatched,concreteAction,esc,loadSection,loadWatched,renderIncidents,loadIncidents};

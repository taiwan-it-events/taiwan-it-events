// 共用渲染：讀 data/*.json，顯示更新時間、來源狀態（失敗如實標示）、關鍵字搜尋。
// 關注產品篩選：讀 config/watched-products.json，以關鍵字（不分大小寫子字串）
// 對應（mapping）漏洞受影響產品與供應商產品欄位；維護見 manage.html。
function esc(s){return String(s??"未提供").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function link(url,text){return url?`<a href="${esc(url)}" target="_blank" rel="noopener">${esc(text||url)}</a>`:esc(text||"未提供")}
// 回傳文字命中的關注產品名稱陣列（依設定順序）；text 為比對用字串。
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
  }catch(e){return null;}  // 載入失敗回 null，頁面如實標示、不假裝可篩選
}
// opts.watched: {storageKey, matchText(item)->string} 啟用關注產品篩選列（#filter）。
async function loadSection(jsonPath,renderItem,opts){
  opts=opts||{};
  const meta=document.getElementById("meta"),status=document.getElementById("status"),
        grid=document.getElementById("grid"),note=document.getElementById("note"),
        filterEl=document.getElementById("filter");
  let data;
  try{const r=await fetch(jsonPath,{cache:"no-store"});if(!r.ok)throw new Error("HTTP "+r.status);data=await r.json();}
  catch(e){meta.innerHTML=`<span class="stale">資料載入失敗：${esc(e.message)}</span>`;return;}
  meta.innerHTML=`資料更新時間：${esc(data.generated_at)}（Asia/Taipei）｜共 ${data.count} 筆`+
    (data.stale?`｜<span class="stale">⚠ 本次抓取全部失敗，以下為上次成功資料（stale）</span>`:"");
  if(note&&data.filter_note)note.textContent=data.filter_note;
  status.innerHTML="<strong>來源狀態</strong><br>"+(data.source_status||[]).map(s=>
    `<span class="${s.status==="ok"?"ok":"failed"}">${s.status==="ok"?"✓":"✗ 抓取失敗"}</span> ${esc(s.name)}：${esc(s.detail)}`).join("<br>");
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
      filterEl.innerHTML=`<span class="stale">關注產品清單（config/watched-products.json）載入失敗，篩選功能暫不可用。</span>`;
    }
  }
  function buildFilter(){
    const counts={};watched.forEach(p=>counts[p.id]=0);
    items.forEach(i=>watched.forEach(p=>{if(i._watched.includes(p.name))counts[p.id]++;}));
    filterEl.innerHTML=
      `<label class="filter-master"><input type="checkbox" id="watched-only"${state.only?" checked":""}> 只看關注產品</label>`+
      watched.map(p=>`<label class="filter-item"><input type="checkbox" class="watched-product" value="${esc(p.id)}"${state.selected.includes(p.id)?" checked":""}> ${esc(p.name)}（${counts[p.id]}）</label>`).join("")+
      `<span class="meta" id="filter-count"></span>`+
      `<span class="meta">關注產品清單可在<a href="manage.html">關注產品維護</a>頁調整。</span>`;
    filterEl.querySelector("#watched-only").addEventListener("change",e=>{
      state.only=e.target.checked;save();draw(currentQuery());});
    filterEl.querySelectorAll(".watched-product").forEach(cb=>cb.addEventListener("change",()=>{
      state.selected=[...filterEl.querySelectorAll(".watched-product:checked")].map(x=>x.value);
      save();draw(currentQuery());}));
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
    if(fc)fc.textContent=`顯示 ${shown.length}／共 ${items.length} 筆（關注產品符合 ${watchedTotal} 筆）`;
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
  return `<div class="ai"><p><span class="label">白話說明（僅依來源文字）：</span>${esc(i.ai_summary)}</p>`+
    (act?`<p><span class="label">具體處置：</span>${esc(act)}</p>`:"")+
    (i.ai_generated_at?`<p class="meta">說明更新時間：${esc(i.ai_generated_at)}｜請以來源連結原文為準</p>`:"")+"</div>";
}
if(typeof module!=="undefined"&&module.exports)module.exports={matchWatched,concreteAction,esc};

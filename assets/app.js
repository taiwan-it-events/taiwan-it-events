// 共用渲染：讀 data/*.json，顯示更新時間、來源狀態（失敗如實標示）、關鍵字搜尋。
function esc(s){return String(s??"未提供").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function link(url,text){return url?`<a href="${esc(url)}" target="_blank" rel="noopener">${esc(text||url)}</a>`:esc(text||"未提供")}
async function loadSection(jsonPath,renderItem){
  const meta=document.getElementById("meta"),status=document.getElementById("status"),
        grid=document.getElementById("grid"),note=document.getElementById("note");
  let data;
  try{const r=await fetch(jsonPath,{cache:"no-store"});if(!r.ok)throw new Error("HTTP "+r.status);data=await r.json();}
  catch(e){meta.innerHTML=`<span class="stale">資料載入失敗：${esc(e.message)}</span>`;return;}
  meta.innerHTML=`資料更新時間：${esc(data.generated_at)}（Asia/Taipei）｜共 ${data.count} 筆`+
    (data.stale?`｜<span class="stale">⚠ 本次抓取全部失敗，以下為上次成功資料（stale）</span>`:"");
  if(note&&data.filter_note)note.textContent=data.filter_note;
  status.innerHTML="<strong>來源狀態</strong><br>"+(data.source_status||[]).map(s=>
    `<span class="${s.status==="ok"?"ok":"failed"}">${s.status==="ok"?"✓":"✗ 抓取失敗"}</span> ${esc(s.name)}：${esc(s.detail)}`).join("<br>");
  const draw=q=>{const items=(data.items||[]).filter(i=>!q||JSON.stringify(i).toLowerCase().includes(q));
    grid.innerHTML=items.length?items.map(renderItem).join(""):"<p>沒有符合的資料。</p>";};
  draw("");
  const box=document.getElementById("search");
  if(box)box.addEventListener("input",()=>draw(box.value.trim().toLowerCase()));
}
function row(label,value){return `<p><span class="label">${esc(label)}：</span>${value}</p>`}// 通用套話/無具體處置的 ai_action 不顯示（只呈現具體、依來源的處置）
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

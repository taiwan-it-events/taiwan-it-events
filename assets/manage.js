// 關注產品維護頁：編輯 config/watched-products.json 的內容並產生 JSON。
// 靜態站無法直接儲存：產生後需 commit 回 repo（或交給 Muse 更新）才生效。
// 草稿存 localStorage，重新整理不遺失。
const DRAFT_KEY="watched-products-draft";
const DESCRIPTION="關注產品清單：漏洞（CVE／KEV）與供應商情報頁面用關鍵字對應（mapping）篩選。比對方式為不分大小寫的子字串包含；維護方式見 manage.html 或 README。";
let products=[];
const $=id=>document.getElementById(id);
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function slug(name){return name.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-+|-+$/g,"")||"product";}
function render(){
  $("product-list").innerHTML=products.map((p,i)=>`
  <div class="card manage-card" data-i="${i}">
    <label>產品名稱 <input type="text" class="p-name" value="${esc(p.name)}" placeholder="例如 VMware"></label>
    <label>代號（id） <input type="text" class="p-id" value="${esc(p.id)}" placeholder="留空自動由名稱產生"></label>
    <label>比對關鍵字（逗號分隔，不分大小寫）
      <input type="text" class="p-keywords" value="${esc((p.keywords||[]).join(", "))}" placeholder="例如 vmware, vcenter, esxi"></label>
    <button type="button" class="p-delete">刪除此產品</button>
  </div>`).join("")||"<p>目前沒有關注產品，按下方按鈕新增。</p>";
  $("product-list").querySelectorAll(".manage-card").forEach(card=>{
    const i=+card.dataset.i;
    card.querySelector(".p-name").addEventListener("input",e=>{products[i].name=e.target.value;saveDraft();});
    card.querySelector(".p-id").addEventListener("input",e=>{products[i].id=e.target.value.trim();saveDraft();});
    card.querySelector(".p-keywords").addEventListener("input",e=>{
      products[i].keywords=e.target.value.split(/[,，]/).map(s=>s.trim()).filter(Boolean);saveDraft();});
    card.querySelector(".p-delete").addEventListener("click",()=>{
      products.splice(i,1);saveDraft();render();});
  });
}
function saveDraft(){
  try{localStorage.setItem(DRAFT_KEY,JSON.stringify(products));}catch(e){}
  $("discard-draft").hidden=false;
  $("manage-status").textContent="草稿已存於此瀏覽器（尚未生效，需產生 JSON 並 commit）。";
}
function validate(){
  const seen=new Set(),errors=[];
  const cleaned=products.map((p,i)=>{
    const name=(p.name||"").trim();
    const keywords=[...new Set((p.keywords||[]).map(k=>k.trim().toLowerCase()).filter(Boolean))];
    let id=(p.id||"").trim()||slug(name);
    if(!name)errors.push(`第 ${i+1} 項缺少產品名稱`);
    if(!keywords.length)errors.push(`「${name||"第 "+(i+1)+" 項"}」缺少比對關鍵字`);
    if(seen.has(id))errors.push(`代號「${id}」重複`);
    seen.add(id);
    return {id,name,keywords};
  });
  return {cleaned,errors};
}
function generate(){
  const {cleaned,errors}=validate();
  if(errors.length){$("manage-status").textContent="無法產生："+errors.join("；");return null;}
  const json=JSON.stringify({description:DESCRIPTION,products:cleaned},null,2)+"\n";
  $("json-output").value=json;
  $("manage-status").textContent=`已產生 JSON（${cleaned.length} 項關注產品），請複製或下載後 commit 到 config/watched-products.json。`;
  return json;
}
async function init(){
  let draft=null;
  try{draft=JSON.parse(localStorage.getItem(DRAFT_KEY)||"null");}catch(e){}
  if(Array.isArray(draft)){
    products=draft;
    $("manage-note").textContent="已載入此瀏覽器的編輯草稿（尚未 commit 生效）。";
    $("discard-draft").hidden=false;
  }else{
    try{
      const r=await fetch("config/watched-products.json",{cache:"no-store"});
      if(!r.ok)throw new Error("HTTP "+r.status);
      const d=await r.json();
      products=Array.isArray(d.products)?d.products:[];
      $("manage-note").textContent=`已載入線上設定（${products.length} 項關注產品）。`;
    }catch(e){
      products=[];
      $("manage-note").innerHTML=`<span class="stale">線上設定載入失敗：${esc(e.message)}；可從空白清單開始編輯。</span>`;
    }
  }
  render();
}
$("add-product").addEventListener("click",()=>{
  products.push({id:"",name:"",keywords:[]});saveDraft();render();
  const cards=$("product-list").querySelectorAll(".p-name");
  if(cards.length)cards[cards.length-1].focus();
});
$("discard-draft").addEventListener("click",()=>{
  try{localStorage.removeItem(DRAFT_KEY);}catch(e){}
  location.reload();
});
$("generate").addEventListener("click",generate);
$("copy-json").addEventListener("click",async()=>{
  const json=$("json-output").value||generate();
  if(!json)return;
  try{await navigator.clipboard.writeText(json);
    $("manage-status").textContent="JSON 已複製到剪貼簿。";
  }catch(e){$("json-output").select();
    $("manage-status").textContent="自動複製失敗，已選取 JSON，請手動複製。";}
});
$("download-json").addEventListener("click",()=>{
  const json=$("json-output").value||generate();
  if(!json)return;
  const a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([json],{type:"application/json"}));
  a.download="watched-products.json";a.click();
  URL.revokeObjectURL(a.href);
});
init();

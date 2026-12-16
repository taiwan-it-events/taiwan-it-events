import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config" / "watched-products.json"

EXPECTED_NAMES = ["SAP", "Microsoft 365", "Azure", "GCP", "AWS", "VMware",
                  "Omnissa", "Fortinet FortiGate", "Palo Alto Networks",
                  "微軟", "Windows", "Linux", "CISCO", "Radware"]


def load_products():
    return json.loads(CONFIG.read_text(encoding="utf-8"))["products"]


class TestWatchedConfig(unittest.TestCase):
    def test_config_valid_and_complete(self):
        products = load_products()
        self.assertEqual([p["name"] for p in products], EXPECTED_NAMES)
        ids = [p["id"] for p in products]
        self.assertEqual(len(ids), len(set(ids)))  # id 不重複
        for p in products:
            self.assertTrue(p["id"].strip())
            self.assertTrue(p["keywords"], p["name"])
            for k in p["keywords"]:
                self.assertEqual(k, k.lower().strip())  # 關鍵字一律小寫
                self.assertTrue(k)


@unittest.skipUnless(shutil.which("node"), "需要 node 執行 app.js 比對邏輯")
class TestMatchingLogic(unittest.TestCase):
    """直接執行 assets/app.js 的 matchWatched，驗證實際上線邏輯。"""

    def match(self, cases):
        script = """
const {matchWatched}=require(%s);
const products=require(%s).products;
const cases=%s;
console.log(JSON.stringify(cases.map(t=>matchWatched(t,products))));
""" % (json.dumps(str(ROOT / "assets" / "app.js")),
       json.dumps(str(CONFIG)),
       json.dumps(cases, ensure_ascii=False))
        out = subprocess.run(["node", "-e", script], capture_output=True,
                             text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_keyword_match_case_insensitive(self):
        results = self.match([
            "Broadcom / VMware vCenter Server",   # 漏洞 affected
            "FORTINET / FortiAnalyzer",           # 大小寫不敏感
            "Microsoft Azure",                    # 供應商 product 欄位
            "Google Cloud (GCP)",
            "VMware（Broadcom）",
            "Palo Alto Networks",
            "SAP",
            "Microsoft 365",
            "AWS",
            "Microsoft Windows Server",
            "Linux kernel",
            "Cisco IOS XE",
            "Radware DefensePro",
            "微軟 Exchange Server",
        ])
        self.assertEqual(results, [["VMware"], ["Fortinet FortiGate"],
                                   ["Azure", "微軟"], ["GCP"], ["VMware"],
                                   ["Palo Alto Networks"], ["SAP"],
                                   ["Microsoft 365", "微軟"], ["AWS"],
                                   ["微軟", "Windows"], ["Linux"],
                                   ["CISCO"], ["Radware"],
                                   ["Microsoft 365", "微軟"]])

    def test_alias_keywords(self):
        results = self.match([
            "PAN-OS GlobalProtect", "Omnissa Horizon", "ESXi host",
            "Exchange Server", "Amazon Web Services",
        ])
        self.assertEqual(results, [["Palo Alto Networks"], ["Omnissa"],
                                   ["VMware"], ["Microsoft 365"], ["AWS"]])

    def test_no_match(self):
        results = self.match(["Danfoss / AK-SM 800A Series", "未提供", "", None])
        self.assertEqual(results, [[], [], [], []])


@unittest.skipUnless(shutil.which("node"), "需要 node 執行 app.js 渲染邏輯")
class TestFilterRendering(unittest.TestCase):
    """迴歸測試：以真實 config/watched-products.json 結構（{products:[...]}）
    與真實 data 跑 loadSection，勾選框必須渲染、計數與篩選必須運作。
    （曾因 buildFilter innerHTML 指派尾端懸空 '+' 使 querySelector 在
    innerHTML 設定前執行而拋錯，篩選列空白。）"""

    HARNESS = r"""
const fs=require('fs');
const ROOT=%s;
const els={};let children=[];
function mkEl(id){return {id,_html:'',textContent:'',value:'',checked:false,_ls:{},
  set innerHTML(v){this._html=v;if(id==='filter')parseFilter(v);},
  get innerHTML(){return this._html;},
  querySelector(sel){return children.find(c=>match(c,sel))||null;},
  querySelectorAll(sel){return children.filter(c=>match(c,sel));},
  addEventListener(ev,fn){this._ls[ev]=fn;}};}
function match(c,sel){
  if(sel.startsWith('#'))return c.id===sel.slice(1);
  const checked=sel.endsWith(':checked');
  const cls=sel.replace(':checked','').slice(1);
  return c.cls===cls&&(!checked||c.checked);}
function parseFilter(html){children=[];
  for(const m of html.matchAll(/<input type="checkbox"(?: id="([^"]+)")?(?: class="([^"]+)")?(?: value="([^"]+)")?( checked)?>/g))
    children.push({id:m[1]||'',cls:m[2]||'',value:m[3]||'',checked:!!m[4],_ls:{},
      addEventListener(ev,fn){this._ls[ev]=fn;}});
  for(const m of html.matchAll(/<button[^>]* id="([^"]+)"/g))
    children.push({id:m[1],cls:'',value:'',checked:false,_ls:{},
      addEventListener(ev,fn){this._ls[ev]=fn;}});
  const fc=mkEl('filter-count');els['filter-count']=fc;}
global.document={getElementById:id=>els[id]||(els[id]=mkEl(id))};
global.localStorage={getItem:()=>null,setItem:()=>{}};
global.fetch=async url=>({ok:true,
  json:async()=>JSON.parse(fs.readFileSync(ROOT+'/'+url,'utf8'))});
const {loadSection}=require(ROOT+'/assets/app.js');
(async()=>{
  const out={};
  for(const [name,path,mt] of [
      ['vulns','data/vulns.json',i=>[i.affected,i.ai_summary].filter(Boolean).join(' ')],
      ['vendors','data/vendors.json',i=>i.product||'']]){
    children=[];for(const k of Object.keys(els))delete els[k];
    await loadSection(path,(i,w)=>`<article>${i.id||i.title}</article>`,
      {watched:{storageKey:'k-'+name,matchText:mt}});
    const boxes=children.filter(c=>c.id==='watched-only'||c.cls==='watched-product');
    const all=(els.grid.innerHTML.match(/<article>/g)||[]).length;
    const master=children.find(c=>c.id==='watched-only');
    master.checked=true;master._ls.change({target:master});
    const filtered=(els.grid.innerHTML.match(/<article>/g)||[]).length;
    const clear=children.find(c=>c.id==='filter-clear');
    clear._ls.click();
    const restored=(els.grid.innerHTML.match(/<article>/g)||[]).length;
    out[name]={checkboxes:boxes.length,
      labels:els.filter.innerHTML.includes('只看關注項目'),
      oldLabel:els.filter.innerHTML.includes('關注產品'),
      countText:els['filter-count'].textContent,all,filtered,restored};
  }
  console.log(JSON.stringify(out));
})().catch(e=>{console.error(e);process.exit(1);});
"""

    def test_checkboxes_render_and_filter(self):
        script = self.HARNESS % json.dumps(str(ROOT))
        out = subprocess.run(["node", "-e", script], capture_output=True,
                             text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        result = json.loads(out.stdout)
        for section in ["vulns", "vendors"]:
            r = result[section]
            # 主開關 + 14 項關注項目
            self.assertEqual(r["checkboxes"], 1 + len(EXPECTED_NAMES), section)
            self.assertTrue(r["labels"], section)
            self.assertFalse(r["oldLabel"], section)
            self.assertIn("關注項目符合", r["countText"], section)
            self.assertGreater(r["all"], 0, section)
            self.assertLessEqual(r["filtered"], r["all"], section)
            self.assertEqual(r["restored"], r["all"], section)


class TestPagesWiring(unittest.TestCase):
    def test_filter_and_no_manage_page(self):
        for page in ["index.html", "events.html", "vulns.html", "vendors.html"]:
            html = (ROOT / page).read_text(encoding="utf-8")
            self.assertNotIn("manage.html", html, page)
            self.assertNotIn("關注產品", html, page)
        self.assertFalse((ROOT / "manage.html").exists())
        self.assertFalse((ROOT / "assets" / "manage.js").exists())
        for page in ["vulns.html", "vendors.html"]:
            html = (ROOT / page).read_text(encoding="utf-8")
            self.assertIn('id="filter"', html, page)
            self.assertIn("watchedBadges(w)", html, page)


if __name__ == "__main__":
    unittest.main()

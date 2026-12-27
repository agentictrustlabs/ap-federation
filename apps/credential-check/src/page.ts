// The page. Its script is served separately and writes only text, never markup.
import type { CheckConfig } from './checks.js';
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export const page = (c: CheckConfig) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(c.appName)}</title>
<style>
:root{color-scheme:light;--ink:#1b2430;--soft:#5b6675;--line:#d9dfe7;--go:#1d5fd1;--ok:#12734a}
*{box-sizing:border-box}body{margin:0;background:#f5f7fa;color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:600px;margin:0 auto;padding:56px 20px}h1{font-size:28px;margin:0 0 8px}p{margin:0 0 16px;color:var(--soft)}
.card{background:#fff;border:1px solid var(--line);border-radius:12px;padding:24px;margin-top:20px}
label{display:block;font-weight:600;margin-bottom:6px}.row{display:flex;gap:10px;flex-wrap:wrap}
input{flex:1 1 220px;min-width:0;font:inherit;padding:10px 12px;border:1px solid #aab4c2;border-radius:8px}
button{font:inherit;font-weight:600;color:#fff;background:var(--go);border:0;border-radius:8px;padding:10px 18px;cursor:pointer}button:disabled{opacity:.6;cursor:default}
ul{list-style:none;padding:0;margin:0}li{border-top:1px solid var(--line);padding:14px 0}li:first-child{border-top:0}
li b{display:block}li span{color:var(--soft);font-size:14px;display:block}.ok{color:var(--ok);font-weight:600}
</style></head><body><main><h1>${esc(c.appName)}</h1>
<p>This app is not part of ${esc(c.home.name)}. It asks your agent for proof, and you decide in your own Home.</p>
<form class="card" id="ask"><label for="name">Your agent's name</label><div class="row"><input id="name" name="name" placeholder="yourname.me" autocomplete="off" autocapitalize="none" spellcheck="false" required><button id="go">Ask my agent</button></div>
<p style="margin:14px 0 0">It will ask for: ${c.trusts.map((t) => esc(t.label)).join(' and ')}.</p></form>
<section class="card" id="result" hidden aria-live="polite"><p id="said" style="margin:0"></p><ul id="list"></ul></section></main><script src="/app.js" type="module"></script></body></html>`;
export const script = `const $=(i)=>document.getElementById(i);
const say=(t,ok)=>{$('result').hidden=false;$('said').textContent=t;$('said').className=ok?'ok':'';};
const wait=(ms)=>new Promise((r)=>setTimeout(r,ms));
$('ask').addEventListener('submit',async(e)=>{e.preventDefault();$('go').disabled=true;$('list').replaceChildren();say('Asking your agent…');
try{const r=await fetch('/api/asks',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({name:$('name').value})});const a=await r.json();
if(!r.ok){say(a.error||'That did not work.');return;}
say('Your agent has the request. Open your Home and choose what to share.');
for(let n=0;n<600;n++){await wait(1000);const q=await fetch('/api/asks/'+a.id+'?view='+a.view).catch(()=>null);if(!q)continue;if(q.status===404){say('The request ran out. Ask again.');return;}if(!q.ok)continue;const s=await q.json();
if(s.state==='waiting')continue;
if(s.state==='declined'){say('You chose not to share. This app received nothing.');return;}
if(s.state==='refused'){say('The answer did not pass this app\\u2019s checks, so nothing was accepted.');return;}
say('Checked: both are real, current and yours.',true);
for(const c of s.credentials){const li=document.createElement('li'),b=document.createElement('b'),t=document.createElement('span'),i=document.createElement('span');b.textContent=c.label;t.textContent=c.says;i.textContent='Issued by '+c.issuer+(c.until?', valid until '+new Date(c.until).toLocaleString():'');li.append(b,t,i);$('list').append(li);}return;}
say('The request ran out. Ask again.');}catch{say('That did not work. Try again.');}finally{$('go').disabled=false;}});`;

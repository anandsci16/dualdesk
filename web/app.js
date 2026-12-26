"use strict";
const $=id=>document.getElementById(id), key=location.hash.slice(1);
const el=(t,c,s)=>{const e=document.createElement(t);if(c)e.className=c;if(s!=null)e.textContent=s;return e};
let st=null;
async function api(path,opt={}){const r=await fetch(path,{...opt,headers:{"X-Key":key}});if(!r.ok)throw 0;return r.json()}
const act=async(Do,V="")=>{const r=await api("/api/do",{method:"POST",body:JSON.stringify({Do,V})});refresh();return r.err};
const chip=k=>el("span","chip "+k,k==="Other"?"Virtual":k);

/* ---------- home ---------- */
let lastDev="",lastSess="",lastAddr="";
async function refresh(){
  try{st=await api("/api/state")}catch{ if(!$("home").hidden&&!dead){dead=true;show("DualDesk has closed","Open DualDesk again to continue.",{})} return}
  if(dead){dead=false;$("over").hidden=true}
  const m=st.me;
  if(st.os!==shownOS){shownOS=st.os;applyOS(st.os)}
  if(document.activeElement!==$("name"))$("name").value=m.name;
  $("code").textContent=/^[A-Z0-9]{8}$/.test(m.code)?m.code.slice(0,4)+" "+m.code.slice(4):m.code;
  $("hosting").checked=m.hosting;$("autostart").checked=st.autostart;
  $("fwli").hidden=st.firewall;
  let j=JSON.stringify([m.addrs,m.listening]);
  if(j!==lastAddr){lastAddr=j;const a=$("addrs");a.replaceChildren();
    for(const x of m.addrs.filter(x=>x.kind!=="Other"||m.addrs.length===1)){const d=el("div","net");d.append(chip(x.kind),el("span","",x.ip));a.append(d)}
    if(!m.addrs.length)a.append(el("p","err","Not connected to any network."));
    else if(!m.listening)a.append(el("p","err","Port 53318 is busy, so others can't connect. Close the app using it, then reopen DualDesk."))}
  j=JSON.stringify(st.sessions);
  if(j!==lastSess){lastSess=j;$("sessions").replaceChildren(...st.sessions.map(s=>{const d=el("div","sess"),b=el("button","","Disconnect");b.onclick=()=>act("kick",s.id);d.append(el("span","",s.name+" is "+s.doing+" over "+s.kind),b);return d}))}
  j=JSON.stringify(st.devices);
  if(j!==lastDev){lastDev=j;const box=$("devices");
    if(!st.devices.length){const e=el("div","empty");e.append(el("b","","Looking for other PCs…"),"Open DualDesk on another PC on your LAN or Wi-Fi and it will appear here.");box.replaceChildren(e)}
    else box.replaceChildren(...st.devices.map(d=>{
      const r=el("div","dev"+(d.online?"":" off")),w=el("div","who"),s=el("small");
      if(!d.online)s.append("Not seen right now");else if(!d.host)s.append("Online, but connections are turned off there");
      for(const a of d.addrs.filter(a=>a.kind!=="Other"||d.addrs.length===1)){const x=el("span");x.append(chip(a.kind)," "+a.ip);s.append(x)}
      w.append(el("b","",d.name),s);r.append(w);
      if(!d.online||d.known){const f=el("button","link","Forget");f.onclick=()=>act("forget",d.id);r.append(f)}
      const b=el("button","pri","Connect");b.setAttribute("aria-label","Connect to "+d.name);b.onclick=()=>connect({id:d.id},d.name);r.append(b);
      r.ondblclick=e=>{if(e.target.tagName!=="BUTTON")b.click()};return r}))}
}
let dead=false,shownOS="";
function applyOS(os){
  const mac=os==="mac";
  const stop=mac?"To stop it, quit DualDesk from Activity Monitor (Force Quit).":"To stop it, end <b>DualDesk.exe</b> in Task Manager.";
  $("bgnote").innerHTML="Closing this window keeps DualDesk running in the background so others can still connect. To reopen it, run DualDesk again. "+stop;
  $("autostartlbl").textContent=mac?"Start when I log in":"Start when I sign in to Windows";
  const keys=mac?[["","Send keys"],["57435,57","Spotlight (Cmd+Space)"],["57435,15","Switch app (Cmd+Tab)"],["29,57416","Mission Control"],["57435,16","Quit app (Cmd+Q)"],["57435,17","Close window (Cmd+W)"],["57435,56,1","Force Quit (Cmd+Opt+Esc)"]]
    :[["","Send keys"],["57435","Windows key"],["29,42,1","Ctrl+Shift+Esc (Task Manager)"],["56,15","Alt+Tab"],["56,62","Alt+F4"],["57435,32","Win+D (desktop)"],["57435,19","Win+R (run)"]];
  $("keys").replaceChildren(...keys.map(([v,t])=>{const o=document.createElement("option");o.value=v;o.textContent=t;return o}));
}
$("name").onchange=e=>act("name",e.target.value);
$("hosting").onchange=e=>act("hosting",e.target.checked?"on":"off");
$("autostart").onchange=async e=>{const m=await act("autostart",e.target.checked?"on":"off");codeErr(m)};
const codeErr=m=>{$("codeerr").textContent=m||"";$("codeerr").hidden=!m};
$("copy").onclick=async()=>{await navigator.clipboard.writeText(st.me.code);$("copy").textContent="Copied";setTimeout(()=>$("copy").textContent="Copy",1500)};
$("newcode").onclick=()=>act("newcode");
$("owncode").onclick=()=>{$("codeform").hidden=!$("codeform").hidden;$("codein").focus()};
$("codeform").onsubmit=async e=>{e.preventDefault();const m=await act("code",$("codein").value);codeErr(m);if(!m){$("codeform").hidden=true;$("codein").value=""}};
$("scan").onclick=()=>{act("scan");$("scan").textContent="Searching…";setTimeout(()=>$("scan").textContent="Search again",3000)};
$("fw").onclick=()=>act("firewall");$("folder").onclick=()=>act("folder");
$("manual").onsubmit=e=>{e.preventDefault();const v=$("ip").value.trim();if(v)connect({ip:v},v)};
setInterval(()=>{if(!$("home").hidden&&!document.hidden)refresh()},1500);refresh();

/* ---------- phone QR ---------- */
let qip="",qurl="";
async function qr(){
  const nets=st.me.addrs.filter(a=>a.kind!=="Other").sort((a,b)=>(b.kind==="Wi-Fi")-(a.kind==="Wi-Fi"));
  if(!nets.length)nets.push(...st.me.addrs);
  if(!nets.some(a=>a.ip===qip))qip=nets[0]?.ip||"";
  $("qrnet").hidden=nets.length<2;
  $("qrnet").replaceChildren(...nets.map(a=>{const b=el("button");b.append(chip(a.kind)," "+a.ip);b.setAttribute("aria-pressed",a.ip===qip);b.onclick=()=>{qip=a.ip;qr()};return b}));
  $("qrfw").hidden=st.firewall;$("qrbox").hidden=false;
  try{const r=await api("/api/qr?ip="+qip),n=r.rows.length;qurl=r.url;let d="";
    r.rows.forEach((s,y)=>{for(let x=0;x<n;x++)if(s[x]==="1")d+=`M${x+4} ${y+4}h1v1h-1z`});
    const N="http://www.w3.org/2000/svg",v=document.createElementNS(N,"svg"),p=document.createElementNS(N,"path");v.setAttribute("viewBox",`0 0 ${n+8} ${n+8}`);v.setAttribute("shape-rendering","crispEdges");v.setAttribute("role","img");v.setAttribute("aria-label","QR code");p.setAttribute("d",d);v.append(p);$("qr").replaceChildren(v);
    $("qrhint").textContent=st.me.hosting?"It opens in view-only. Tap Control on the phone to use this PC.":"Turn on \"Let others connect to this PC\" first.";
  }catch{$("qr").replaceChildren();$("qrhint").textContent="This PC isn't reachable right now. Check its network, then reopen DualDesk."}
}
$("phone").onclick=qr;$("qrclose").onclick=()=>$("qrbox").hidden=true;
$("qrnew").onclick=async()=>{await act("newqr");qr()};
$("qrcopy").onclick=async()=>{await navigator.clipboard.writeText(qurl);$("qrcopy").textContent="Copied";setTimeout(()=>$("qrcopy").textContent="Copy link",1500)};
$("fw2").onclick=async()=>{await act("firewall");await refresh();qr()};
addEventListener("keydown",e=>{if(e.key==="Escape"&&!$("qrbox").hidden)$("qrbox").hidden=true});

/* ---------- connect dialog ---------- */
function show(t,p,o){$("over").hidden=false;$("ot").textContent=t;$("op").textContent=p||"";$("op").hidden=!p;
  $("oform").hidden=!o.form;$("omatch").hidden=!o.match;$("omatch").textContent=o.match||"";
  $("oerr").hidden=!o.err;$("oerr").textContent=o.err||"";$("oretry").hidden=!o.retry;$("ocancel").hidden=!(o.cancel||o.close);$("ocancel").textContent=o.close?"Close":"Cancel";
  if(o.form)$("ocode").focus()}
let ws=null,want=null,wname="",sid="",tries=0,timer=0,chain=Promise.resolve(),gen=0;
function connect(t,name){control=false;disp=0;want=t;wname=name;tries=0;$("ocode").value="";open_()}
function open_(){
  clearTimeout(timer);const g=++gen;if(ws)ws.close();
  if(!tries)show("Connecting to "+wname,"Trying LAN and Wi-Fi together…",{cancel:1});
  const s=ws=new WebSocket("ws://"+location.host+"/ws?k="+key);s.binaryType="arraybuffer";
  s.onopen=()=>s.send(JSON.stringify(want));
  s.onmessage=e=>{if(g!==gen)return;typeof e.data==="string"?text(JSON.parse(e.data),s):frame(e.data,s,g)};
  s.onclose=()=>{if(g===gen&&want)lost()};
}
function lost(){
  if(!want)return;gen++;ws=null;
  if($("view").hidden&&!tries){show("Couldn't connect","The connection closed.",{retry:1,cancel:1});return}
  if(++tries>40){show("Connection lost","",{retry:1,cancel:1});return}
  show("Reconnecting to "+wname,"Trying LAN and Wi-Fi together…",{cancel:1});timer=setTimeout(open_,Math.min(300*tries,2500));
}
function leave(){want=null;gen++;clearTimeout(timer);if(ws)ws.close();ws=null;$("over").hidden=true;$("view").hidden=true;$("home").hidden=false;document.title="DualDesk";if(document.fullscreenElement)document.exitFullscreen();refresh()}
$("ocancel").onclick=leave;$("oretry").onclick=()=>{tries=0;open_()};
$("oform").onsubmit=e=>{e.preventDefault();if($("ocode").value.trim()){send({code:$("ocode").value,remember:$("orem").checked});show("Checking the code","",{cancel:1})}};
$("oask").onclick=()=>send({ask:true});
function send(m){if(ws&&ws.readyState===1)ws.send(JSON.stringify(m))}

function text(m,s){
  if(m.t==="state")return stateMsg(m);
  if(m.t==="display"){chain=chain.then(()=>{cv.width=m.w;cv.height=m.h;fit()});screens(m)}
  else if(m.t==="rtt")$("stat").textContent=via+" · "+(m.ms<1?"<1":Math.round(m.ms))+" ms";
  else if(m.t==="cursor"){shape=m.s;if(control)cv.style.cursor=shape}
  else if(m.t==="pos"){const g=$("ghost"),r=cv.getBoundingClientRect();g.hidden=m.mine||m.x<0||m.y<0||m.x>1||m.y>1;g.style.left=r.left+m.x*r.width+"px";g.style.top=r.top+m.y*r.height+"px"}
  else if(m.t==="blocked"){$("note").hidden=!m.on;$("note").textContent="That computer is locked or showing a system prompt. Only someone sitting at it can answer that."}
  else if(m.t==="xfer")xfer(m);
}
let via="";
function stateMsg(m){
  if(m.name)wname=m.name;
  if(m.s==="auth")show("Enter the code for "+m.name,"It is shown in DualDesk on that PC.",{form:1,err:m.err,cancel:1});
  else if(m.s==="asking")show("Waiting for "+m.name,"Someone there needs to click Yes. This number should match the one on their screen:",{match:m.match,cancel:1});
  else if(m.s==="error"){ if(m.final||$("view").hidden){gen++;if(ws)ws.close();ws=null;show("Couldn't connect to "+wname,m.err,{retry:1,cancel:1})} }
  else if(m.s==="ended"){const n=wname;leave();show(n+" ended the session","",{close:1})}
  else if(m.s==="connected"){
    want={id:m.id};sid=m.sid;tries=0;via=(m.kind==="LAN"||m.kind==="Wi-Fi"?m.kind+" ":"")+m.ip;$("stat").textContent=via;
    $("over").hidden=true;$("home").hidden=true;$("view").hidden=false;$("note").hidden=true;document.title=m.name+" - DualDesk";
    send({t:"mode",s:$("mode").value});setControl(control);send({t:"clipsync",on:clip});if(disp)send({t:"disp",i:disp});
    $("stage").focus();bar(true);hideSoon(3500)}
}

/* ---------- picture ---------- */
const cv=$("cv"),cx=cv.getContext("2d",{alpha:false});let actual=false,disp=0;
function frame(buf,s,g){
  const d=new DataView(buf),id=d.getUint32(0),n=d.getUint16(4),jobs=[];let o=6;
  for(let i=0;i<n;i++){const x=d.getUint16(o),y=d.getUint16(o+2),png=d.getUint8(o+4),l=d.getUint32(o+5);o+=9;
    jobs.push(createImageBitmap(new Blob([new Uint8Array(buf,o,l)],{type:png?"image/png":"image/jpeg"}),{colorSpaceConversion:"none"}).then(b=>[b,x,y]));o+=l}
  const all=Promise.all(jobs);all.catch(()=>{});
  chain=chain.then(async()=>{try{for(const[b,x,y]of await all){if(g===gen)cx.drawImage(b,x,y);b.close()}}catch{}
    if(s.readyState===1)s.send(JSON.stringify({t:"ack",n:id}))});
}
function fit(){$("stage").classList.toggle("fit",!actual);const r=devicePixelRatio||1;
  if(actual){cv.style.width=cv.width/r+"px";cv.style.height=cv.height/r+"px"}
  else{const k=Math.min(innerWidth/cv.width,innerHeight/cv.height);cv.style.width=Math.floor(cv.width*k)+"px";cv.style.height=Math.floor(cv.height*k)+"px"}
  const w=cv.getBoundingClientRect().width*r;cv.style.imageRendering=Math.abs(w-cv.width)<2?"pixelated":"auto"}
addEventListener("resize",fit);
function screens(m){disp=m.sel;const box=$("screens");box.replaceChildren();if(m.list.length<2)return;
  const mk=(t,i)=>{const b=el("button","",t);b.setAttribute("aria-pressed",i===m.sel);b.onclick=()=>{send({t:"disp",i});$("stage").focus()};box.append(b)};
  m.list.forEach((d,i)=>mk("Screen "+(i+1),i));mk("All",-1)}

/* ---------- mouse and keyboard ---------- */
const stage=$("stage");let control=false,shape="default";
// Every connection starts view-only; the other PC ignores input until this is on.
function setControl(on){control=on;held=0;send({t:"control",on});$("bctl").textContent=on?"Stop control":"Take control";$("bctl").classList.toggle("on",on);
  for(const i of["keys","bget"])$(i).disabled=!on;cv.style.cursor=on?shape:"default"}
$("bctl").onclick=()=>{setControl(!control);$("xfer").hidden=true;stage.focus();hideSoon()};
function viewOnly(){toast("View only. Click Take control at the top to use this PC.",2500);bar(true);hideSoon(2500)}
let pend=null,raf=0;
const pos=e=>{const r=cv.getBoundingClientRect();return{x:(e.clientX-r.left)/r.width,y:(e.clientY-r.top)/r.height}};
function flush(){raf=0;if(pend){send({t:"m",...pend});pend=null}}
stage.addEventListener("pointermove",e=>{if(!control)return;pend=pos(e);$("ghost").hidden=true;if(!raf)raf=requestAnimationFrame(flush)});
stage.addEventListener("pointerdown",e=>{e.preventDefault();stage.focus();if(!control){if(e.button===0)viewOnly();return}bar(false);try{stage.setPointerCapture(e.pointerId)}catch{}btn(e,true)});
stage.addEventListener("pointerup",e=>btn(e,false));
// With several buttons held, further presses arrive as pointermove; mousedown/up catches them.
let held=0;
function btn(e,d){if(!control)return;const b=e.button;if(b<0)return;const bit=1<<b;if(d===!!(held&bit))return;held^=bit;pend=null;send({t:"b",b,d,...pos(e)})}
stage.addEventListener("mousedown",e=>{e.preventDefault();btn(e,true)});stage.addEventListener("mouseup",e=>{e.preventDefault();btn(e,false)});
stage.addEventListener("contextmenu",e=>e.preventDefault());
stage.addEventListener("wheel",e=>{e.preventDefault();if(!control)return;const k=e.deltaMode===1?40:e.deltaMode===2?800:1.2;send({t:"w",x:Math.round(e.deltaX*k),y:Math.round(e.deltaY*k)})},{passive:false});
const K={};const E=0xE000;
"Escape Digit1 Digit2 Digit3 Digit4 Digit5 Digit6 Digit7 Digit8 Digit9 Digit0 Minus Equal Backspace Tab KeyQ KeyW KeyE KeyR KeyT KeyY KeyU KeyI KeyO KeyP BracketLeft BracketRight Enter ControlLeft KeyA KeyS KeyD KeyF KeyG KeyH KeyJ KeyK KeyL Semicolon Quote Backquote ShiftLeft Backslash KeyZ KeyX KeyC KeyV KeyB KeyN KeyM Comma Period Slash ShiftRight NumpadMultiply AltLeft Space CapsLock F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 NumLock ScrollLock Numpad7 Numpad8 Numpad9 NumpadSubtract Numpad4 Numpad5 Numpad6 NumpadAdd Numpad1 Numpad2 Numpad3 Numpad0 NumpadDecimal".split(" ").forEach((c,i)=>K[c]=i+1);
Object.assign(K,{IntlBackslash:0x56,F11:0x57,F12:0x58,IntlRo:0x73,IntlYen:0x7D,Convert:0x79,NonConvert:0x7B,KanaMode:0x70,Pause:0x7E,
 NumpadEnter:E|0x1C,ControlRight:E|0x1D,NumpadDivide:E|0x35,PrintScreen:E|0x37,AltRight:E|0x38,Home:E|0x47,ArrowUp:E|0x48,PageUp:E|0x49,ArrowLeft:E|0x4B,ArrowRight:E|0x4D,End:E|0x4F,ArrowDown:E|0x50,PageDown:E|0x51,Insert:E|0x52,Delete:E|0x53,MetaLeft:E|0x5B,MetaRight:E|0x5C,ContextMenu:E|0x5D,
 AudioVolumeMute:E|0x20,AudioVolumeDown:E|0x2E,AudioVolumeUp:E|0x30,MediaPlayPause:E|0x22,MediaTrackNext:E|0x19,MediaTrackPrevious:E|0x10,MediaStop:E|0x24});
stage.addEventListener("keydown",e=>{e.preventDefault();e.stopPropagation();if(e.code==="F11"){full();return}
  if(!control){if(!e.repeat&&e.key.length===1)viewOnly();return}
  const k=K[e.code];if(k)send({t:"k",k,d:true});else if(e.key.length===1)send({t:"text",s:e.key})});
stage.addEventListener("keyup",e=>{e.preventDefault();const k=K[e.code];if(!control||e.code==="F11")return;if(e.code==="PrintScreen")send({t:"k",k,d:true});if(k)send({t:"k",k,d:false})});
const up=()=>{held=0;send({t:"up"})};stage.addEventListener("blur",up);addEventListener("blur",up);

/* ---------- controls ---------- */
let ht=0;function bar(on){$("bar").classList.toggle("up",!on);$("tab").hidden=on}
function hideSoon(ms=1200){clearTimeout(ht);ht=setTimeout(()=>{if(!$("bar").matches(":hover")&&!$("bar").contains(document.activeElement))bar(false)},ms)}
$("tab").onpointerenter=$("tab").onclick=()=>{clearTimeout(ht);bar(true);hideSoon(3000)};$("bar").onpointerenter=()=>clearTimeout(ht);$("bar").onpointerleave=()=>hideSoon();
async function full(){if(document.fullscreenElement){document.exitFullscreen();return}
  try{await document.documentElement.requestFullscreen();await navigator.keyboard?.lock?.()}catch{}stage.focus()}
document.addEventListener("fullscreenchange",()=>{const f=!!document.fullscreenElement;$("bfull").textContent=f?"Exit full screen":"Full screen";if(!f)navigator.keyboard?.unlock?.();fit()});
$("bfull").onclick=full;$("bfit").onclick=()=>{actual=!actual;$("bfit").textContent=actual?"Fit to window":"Actual size";fit();stage.focus()};
$("mode").onchange=e=>{send({t:"mode",s:e.target.value});stage.focus()};
$("keys").onchange=e=>{const v=e.target.value;e.target.value="";if(v)send({t:"combo",keys:v.split(",").map(Number)});stage.focus()};
let clip=true;$("bclip").onclick=()=>{clip=!clip;$("bclip").setAttribute("aria-pressed",clip);$("bclip").textContent=clip?"Clipboard on":"Clipboard off";send({t:"clipsync",on:clip});stage.focus()};
$("bend").onclick=leave;
$("bget").onclick=()=>{send({t:"pick"});stage.focus();toast("Choose the files in the window that opens on the other PC.",5000)};
$("bsend").onclick=()=>$("file").click();$("file").onchange=()=>{sendFiles([...$("file").files]);$("file").value="";stage.focus()};
let tt=0;function toast(s,ms){clearTimeout(tt);$("xfer").textContent=s;$("xfer").hidden=false;if(ms)tt=setTimeout(()=>$("xfer").hidden=true,ms)}
function xfer(m){if(!m.done)toast("Receiving "+m.name+" · "+Math.floor(100*m.n/Math.max(1,m.size))+"%");else toast(m.err?m.name+": "+m.err:m.name+" saved in Downloads\\DualDesk",6000)}
async function sendFiles(fs){for(const f of fs){
  await new Promise(done=>{const x=new XMLHttpRequest;x.open("POST","/api/upload?sid="+sid+"&name="+encodeURIComponent(f.name));x.setRequestHeader("X-Key",key);
    x.upload.onprogress=e=>toast("Sending "+f.name+" · "+Math.floor(100*e.loaded/Math.max(1,e.total))+"%");
    x.onload=()=>{let e="Couldn't send it.";try{e=JSON.parse(x.responseText).err}catch{}toast(e?f.name+": "+e:f.name+" is in Downloads\\DualDesk on "+wname,6000);done()};
    x.onerror=()=>{toast(f.name+": couldn't be read. Folders can't be sent; zip them first.",6000);done()};x.send(f)})}}
let dn=0;const V=$("view");
V.addEventListener("dragenter",e=>{e.preventDefault();dn++;V.classList.add("drop")});V.addEventListener("dragleave",()=>{if(--dn<=0){dn=0;V.classList.remove("drop")}});
V.addEventListener("dragover",e=>e.preventDefault());V.addEventListener("drop",e=>{e.preventDefault();dn=0;V.classList.remove("drop");sendFiles([...e.dataTransfer.files])});
addEventListener("dragover",e=>e.preventDefault());addEventListener("drop",e=>e.preventDefault());

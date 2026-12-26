"use strict";
const $=id=>document.getElementById(id);
/* ---------- ChaCha20-Poly1305 (browsers offer no built-in crypto on local http pages) ---------- */
const le=(b,o)=>(b[o]|b[o+1]<<8|b[o+2]<<16|b[o+3]<<24)>>>0;
function rounds(x){let a=x[0],b=x[1],c=x[2],d=x[3],e=x[4],f=x[5],g=x[6],h=x[7],i=x[8],j=x[9],k=x[10],l=x[11],m=x[12],n=x[13],o=x[14],p=x[15];
  for(let r=0;r<10;r++){
    a=a+e|0;m^=a;m=m<<16|m>>>16;i=i+m|0;e^=i;e=e<<12|e>>>20;a=a+e|0;m^=a;m=m<<8|m>>>24;i=i+m|0;e^=i;e=e<<7|e>>>25;
    b=b+f|0;n^=b;n=n<<16|n>>>16;j=j+n|0;f^=j;f=f<<12|f>>>20;b=b+f|0;n^=b;n=n<<8|n>>>24;j=j+n|0;f^=j;f=f<<7|f>>>25;
    c=c+g|0;o^=c;o=o<<16|o>>>16;k=k+o|0;g^=k;g=g<<12|g>>>20;c=c+g|0;o^=c;o=o<<8|o>>>24;k=k+o|0;g^=k;g=g<<7|g>>>25;
    d=d+h|0;p^=d;p=p<<16|p>>>16;l=l+p|0;h^=l;h=h<<12|h>>>20;d=d+h|0;p^=d;p=p<<8|p>>>24;l=l+p|0;h^=l;h=h<<7|h>>>25;
    a=a+f|0;p^=a;p=p<<16|p>>>16;k=k+p|0;f^=k;f=f<<12|f>>>20;a=a+f|0;p^=a;p=p<<8|p>>>24;k=k+p|0;f^=k;f=f<<7|f>>>25;
    b=b+g|0;m^=b;m=m<<16|m>>>16;l=l+m|0;g^=l;g=g<<12|g>>>20;b=b+g|0;m^=b;m=m<<8|m>>>24;l=l+m|0;g^=l;g=g<<7|g>>>25;
    c=c+h|0;n^=c;n=n<<16|n>>>16;i=i+n|0;h^=i;h=h<<12|h>>>20;c=c+h|0;n^=c;n=n<<8|n>>>24;i=i+n|0;h^=i;h=h<<7|h>>>25;
    d=d+e|0;o^=d;o=o<<16|o>>>16;j=j+o|0;e^=j;e=e<<12|e>>>20;d=d+e|0;o^=d;o=o<<8|o>>>24;j=j+o|0;e^=j;e=e<<7|e>>>25}
  x[0]=a;x[1]=b;x[2]=c;x[3]=d;x[4]=e;x[5]=f;x[6]=g;x[7]=h;x[8]=i;x[9]=j;x[10]=k;x[11]=l;x[12]=m;x[13]=n;x[14]=o;x[15]=p}
function init(key,tail){const s=new Uint32Array(16);s.set([0x61707865,0x3320646e,0x79622d32,0x6b206574]);for(let i=0;i<8;i++)s[4+i]=le(key,i*4);for(let i=0;i<4;i++)s[12+i]=tail[i];return s}
function hchacha(key,n){const s=init(key,[le(n,0),le(n,4),le(n,8),le(n,12)]);rounds(s);const o=new Uint8Array(32),v=new DataView(o.buffer);for(let i=0;i<4;i++){v.setUint32(i*4,s[i],true);v.setUint32(16+i*4,s[12+i],true)}return o}
function xor(key,n,ctr,b){const s=init(key,[ctr,le(n,0),le(n,4),le(n,8)]),x=new Uint32Array(16),xb=new Uint8Array(x.buffer);
  for(let o=0;o<b.length;o+=64){x.set(s);rounds(x);for(let i=0;i<16;i++)x[i]+=s[i];const e=Math.min(64,b.length-o);for(let i=0;i<e;i++)b[o+i]^=xb[i];s[12]++}}
function poly(key,parts){ // 13-bit limbs, so every product fits a double exactly
  const r=new Float64Array(10),h=new Float64Array(10),t=new Float64Array(10),k=key.slice(0,32);
  k[3]&=15;k[7]&=15;k[11]&=15;k[15]&=15;k[4]&=252;k[8]&=252;k[12]&=252;
  const limb=(b,o,i)=>{const p=i*13,q=p>>3;return((b[o+q]|(b[o+q+1]||0)<<8|(b[o+q+2]||0)<<16)>>(p&7))&8191};
  for(let i=0;i<10;i++)r[i]=limb(k,0,i)&(i===9?2047:8191);
  const bl=new Uint8Array(16);
  for(const m of parts)for(let o=0;o<m.length;o+=16){
    bl.fill(0);bl.set(m.subarray(o,o+16)); // every part is padded to 16 bytes in this scheme
    for(let i=0;i<9;i++)h[i]+=limb(bl,0,i);h[9]+=(bl[14]>>5|bl[15]<<3)|2048;
    let c=0;for(let i=0;i<10;i++){let s=c;for(let j=0;j<=i;j++)s+=h[j]*r[i-j];for(let j=i+1;j<10;j++)s+=5*h[j]*r[i+10-j];c=Math.floor(s/8192);t[i]=s-c*8192}
    t[0]+=c*5;c=Math.floor(t[0]/8192);t[0]-=c*8192;t[1]+=c;h.set(t)}
  let c=0;for(let q=0;q<2;q++){for(let i=0;i<10;i++){h[i]+=c;c=Math.floor(h[i]/8192);h[i]-=c*8192}h[0]+=c*5;c=0}
  for(let i=0;i<10;i++){h[i]+=c;c=Math.floor(h[i]/8192);h[i]-=c*8192}
  const g=new Float64Array(10);c=5;for(let i=0;i<10;i++){g[i]=h[i]+c;c=Math.floor(g[i]/8192);g[i]-=c*8192}
  const f=c?g:h;let n=0n;for(let i=9;i>=0;i--)n=n<<13n|BigInt(f[i]);
  let s=0n;for(let i=31;i>=16;i--)s=s<<8n|BigInt(key[i]);n+=s;
  const o=new Uint8Array(16);for(let i=0;i<16;i++){o[i]=Number(n&255n);n>>=8n}return o}
function tag(key,n,ct){const ok=new Uint8Array(32);xor(key,n,0,ok);const len=new Uint8Array(16);new DataView(len.buffer).setUint32(8,ct.length,true);return poly(ok,[ct,len])}
function seal(key,n,pt){const o=new Uint8Array(pt.length+16);o.set(pt);const ct=o.subarray(0,pt.length);xor(key,n,1,ct);o.set(tag(key,n,ct),pt.length);return o}
function unseal(key,n,b){const ct=b.subarray(0,b.length-16),t=tag(key,n,ct);let d=0;for(let i=0;i<16;i++)d|=t[i]^b[ct.length+i];if(d||b.length<17)throw Error("tampered");xor(key,n,1,ct);return ct}
const nonce=(d,c)=>{const n=new Uint8Array(12),v=new DataView(n.buffer);n[0]=d;v.setUint32(4,Math.floor(c/4294967296));v.setUint32(8,c>>>0);return n};

/* ---------- connection ---------- */
let link=location.hash.slice(1);try{link?localStorage.setItem("k",link):link=localStorage.getItem("k")||""}catch{}
const secret=()=>Uint8Array.from(atob(link.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0));
const te=new TextEncoder,td=new TextDecoder;
let ws=null,sk=null,out=0,inp=0,gen=0,tries=0,tm=0,stop=false,live=false,chain=Promise.resolve(),pcName="your PC";
function raw(t,p){if(!ws||ws.readyState!==1||!sk)return;const m=new Uint8Array(p.length+1);m[0]=t;m.set(p,1);ws.send(seal(sk,nonce(2,++out),m))}
const send=o=>raw(74,te.encode(JSON.stringify(o)));
function msg(t,p,r){$("msg").hidden=!t;$("mt").textContent=t||"";$("mp").textContent=p||"";$("retry").hidden=!r}
function open_(){
  clearTimeout(tm);stop=false;const g=++gen;if(ws)ws.close();sk=null;out=inp=0;live=false;
  let key;try{key=secret();if(key.length!==32)throw 0}catch{stop=true;msg("Scan the QR code again","This page needs the link from the code in DualDesk on your PC.");return}
  msg(tries?"Reconnecting to "+pcName+"…":"Connecting…","");
  const s=ws=new WebSocket("ws://"+location.host+"/ws");s.binaryType="arraybuffer";
  const slow=setTimeout(()=>{if(!live&&g===gen)s.close()},7000);
  s.onmessage=e=>{if(g!==gen)return;
    if(typeof e.data==="string"){stop=true;s.close();msg("This link no longer works","Open DualDesk on the PC and scan the new QR code.");return}
    const b=new Uint8Array(e.data);
    if(!sk){const cn=crypto.getRandomValues(new Uint8Array(8)),n=new Uint8Array(16);n.set(b.subarray(0,8));n.set(cn,8);sk=hchacha(key,n);
      const m=te.encode('J{"t":"hi"}'),c=seal(sk,nonce(2,++out),m),o=new Uint8Array(8+c.length);o.set(cn);o.set(c,8);s.send(o);return}
    let m;try{m=unseal(sk,nonce(1,++inp),b)}catch{s.close();return}
    if(m[0]===70)frame(m.subarray(1),g);else if(m[0]===74)text(JSON.parse(td.decode(m.subarray(1))))};
  s.onclose=()=>{clearTimeout(slow);if(g!==gen||stop)return;gen++;live=false;
    if(document.hidden){msg("Paused","");return}
    if(++tries>8)msg("Can't reach "+pcName,"Check that DualDesk is open there and this phone is on the same Wi-Fi.",true);
    else{msg("Reconnecting to "+pcName+"…","");tm=setTimeout(open_,300*tries)}};
}
setInterval(()=>{if(live)raw(80,new Uint8Array(8))},1500);
document.addEventListener("visibilitychange",()=>{if(!document.hidden&&!stop&&(!ws||ws.readyState>1||!live)){tries=0;open_()}});
$("retry").onclick=()=>{tries=0;open_()};
let list=[],sel=0;
function text(m){
  if(m.t==="hello"){pcName=m.name;document.title=m.name;live=true;const first=!tries;tries=0;msg();setControl(control);send({t:"mode",s:saver?"fast":"auto"});if(sel)send({t:"disp",i:sel});if(first&&!control)tip("View only. Pinch to zoom.",3000)}
  else if(m.t==="display"){sel=m.sel;list=m.list;chain=chain.then(()=>{cv.width=m.w;cv.height=m.h;reset()});screens()}
  else if(m.t==="pos"){rx=m.x;ry=m.y;$("dot").hidden=(m.mine&&!control)||m.x<0||m.y<0||m.x>1||m.y>1;place()}
  else if(m.t==="blocked"){if(m.on)tip("The PC is locked or showing an administrator prompt.",0);else $("tip").hidden=true}
  else if(m.t==="bye"){stop=true;ws.close();msg(pcName+" ended the session","",true)}
}
let tt=0;function tip(s,ms){clearTimeout(tt);$("tip").textContent=s;$("tip").hidden=false;if(ms)tt=setTimeout(()=>$("tip").hidden=true,ms)}

/* ---------- picture ---------- */
const cv=$("cv"),cx=cv.getContext("2d",{alpha:false}),stage=$("stage");let rx=0,ry=0;
function frame(b,g){const d=new DataView(b.buffer,b.byteOffset,b.length),id=d.getUint32(0),n=d.getUint16(4),jobs=[];let o=6;
  for(let i=0;i<n;i++){const x=d.getUint16(o),y=d.getUint16(o+2),png=b[o+4],l=d.getUint32(o+5);o+=9;jobs.push(createImageBitmap(new Blob([b.subarray(o,o+l)],{type:png?"image/png":"image/jpeg"})).then(i=>[i,x,y]));o+=l}
  const all=Promise.all(jobs);all.catch(()=>{});
  chain=chain.then(async()=>{try{for(const[i,x,y]of await all){if(g===gen)cx.drawImage(i,x,y);i.close()}}catch{}if(g===gen)send({t:"ack",n:id})})}
let z=1,px=0,py=0,base=1;
function limits(){const w=stage.clientWidth,h=stage.clientHeight,W=cv.width*z,H=cv.height*z;px=W<=w?(w-W)/2:Math.min(0,Math.max(w-W,px));py=H<=h?(h-H)/2:Math.min(0,Math.max(h-H,py))}
function place(){limits();cv.style.transform=`translate(${px}px,${py}px) scale(${z})`;$("dot").style.transform=`translate(${px+rx*cv.width*z}px,${py+ry*cv.height*z}px)`}
function reset(){base=Math.min(stage.clientWidth/cv.width,stage.clientHeight/cv.height)||1;z=base;place()}
function zoom(k,x,y){const nz=Math.max(base,Math.min(4,z*k));px=x-(x-px)*nz/z;py=y-(y-py)*nz/z;z=nz}
$("fit").onclick=()=>{if(z>base*1.05)reset();else{zoom(1/z/(devicePixelRatio>1?1.5:1),stage.clientWidth/2,stage.clientHeight/2);place()}};
function layout(){const v=window.visualViewport;if(v){$("app").style.height=v.height+"px";$("app").style.top=v.offsetTop+"px"}const was=z<=base*1.05;base=Math.min(stage.clientWidth/cv.width,stage.clientHeight/cv.height)||1;if(was)z=base;z=Math.max(z,base);place()}
(window.visualViewport||window).addEventListener("resize",layout);addEventListener("orientationchange",()=>setTimeout(layout,300));
function screens(){const box=$("scr");box.replaceChildren();if(list.length<2)return;const mk=(t,i)=>{const b=document.createElement("button");b.textContent=t;b.setAttribute("aria-pressed",i===sel);b.onclick=()=>send({t:"disp",i});box.append(b)};list.forEach((_,i)=>mk("Screen "+(i+1),i));mk("All",-1)}

/* ---------- touch ----------
   tap = click, hold = right click, hold then move = drag, swipe = pan (zoomed in) or scroll,
   two fingers = pinch to zoom or scroll */
let control=false,saver=false;const pt=new Map;let mode="",sx=0,sy=0,hold=0,lx=0,ly=0,gap=0,last=null,acc=[0,0];
const at=(x,y)=>({x:(x-px)/(cv.width*z),y:(y-py)/(cv.height*z)});
const loc=e=>{const r=stage.getBoundingClientRect();return[e.clientX-r.left,e.clientY-r.top]};
const scroll=(dx,dy)=>{acc[0]-=dx*3;acc[1]-=dy*3;const x=Math.trunc(acc[0]/30)*30,y=Math.trunc(acc[1]/30)*30;if(x||y){acc[0]-=x;acc[1]-=y;send({t:"w",x,y})}};
const btn=(b,d,x,y)=>send({t:"b",b,d,...at(x,y)});
const two=()=>{const[a,b]=[...pt.values()];return{d:Math.hypot(a[0]-b[0],a[1]-b[1]),x:(a[0]+b[0])/2,y:(a[1]+b[1])/2}};
stage.addEventListener("pointerdown",e=>{if(e.target.closest("button"))return;e.preventDefault();try{stage.setPointerCapture(e.pointerId)}catch{}const[x,y]=loc(e);pt.set(e.pointerId,[x,y]);clearTimeout(hold);
  if(pt.size===1){mode="tap";sx=lx=x;sy=ly=y;acc=[0,0];if(control)hold=setTimeout(()=>{if(mode==="tap"){mode="held";navigator.vibrate?.(15);send({t:"m",...at(sx,sy)})}},450)}
  else if(pt.size===2){if(mode==="drag")btn(0,false,lx,ly);mode="two";const t=two();gap=t.d;lx=sx=t.x;ly=sy=t.y}});
stage.addEventListener("pointermove",e=>{if(!pt.has(e.pointerId))return;const[x,y]=loc(e);pt.set(e.pointerId,[x,y]);
  if(pt.size===2){const t=two();
    if(mode==="two"){if(Math.abs(t.d-gap)>22)mode="pinch";else if(Math.hypot(t.x-sx,t.y-sy)>12)mode=control?"scroll":"pinch";else return;gap=t.d;lx=t.x;ly=t.y}
    if(mode==="pinch"){px+=t.x-lx;py+=t.y-ly;zoom(t.d/gap,t.x,t.y);gap=t.d;place()}else if(mode==="scroll")scroll(t.x-lx,t.y-ly);
    lx=t.x;ly=t.y;return}
  if(pt.size!==1)return;const far=Math.hypot(x-sx,y-sy)>9;
  if(mode==="tap"&&far){clearTimeout(hold);mode=z>base*1.05||!control?"pan":"swipe";if(mode==="swipe")send({t:"m",...at(sx,sy)})}
  if(mode==="held"&&far){mode="drag";btn(0,true,sx,sy)}
  if(mode==="pan"){px+=x-lx;py+=y-ly;place()}else if(mode==="swipe")scroll(x-lx,y-ly);else if(mode==="drag")send({t:"m",...at(x,y)});
  lx=x;ly=y});
function lift(e){if(!pt.delete(e.pointerId))return;clearTimeout(hold);if(pt.size){mode="done";return}
  if(e.type==="pointercancel"){if(mode==="drag")btn(0,false,lx,ly);mode="";return}
  if(mode==="tap"){if(!control)tip("View only. Tap Control to use this PC.",2200);
    else{let x=sx,y=sy;const now=performance.now();if(last&&now-last[2]<450&&Math.hypot(x-last[0],y-last[1])<34){x=last[0];y=last[1]}last=[x,y,now];btn(0,true,x,y);btn(0,false,x,y)}}
  else if(mode==="held"){btn(2,true,sx,sy);btn(2,false,sx,sy)}else if(mode==="drag")btn(0,false,lx,ly);mode=""}
stage.addEventListener("pointerup",lift);stage.addEventListener("pointercancel",lift);
for(const t of["touchmove","gesturestart","contextmenu","dblclick"])document.addEventListener(t,e=>{if(!e.target.closest?.("#bar,#keys"))e.preventDefault()},{passive:false});
function setControl(on){control=on;send({t:"control",on});$("ctl").textContent=on?"Stop control":"Control";$("ctl").setAttribute("aria-pressed",on);$("kb").hidden=!on;if(!on){keys(false);mods()}}
$("ctl").onclick=()=>{setControl(!control);tip(control?"Tap to click. Hold for right click. Hold, then move to drag.":"View only",control?4000:1500)};
$("qual").onclick=()=>{saver=!saver;$("qual").setAttribute("aria-pressed",saver);send({t:"mode",s:saver?"fast":"auto"})};
if(document.documentElement.requestFullscreen){$("fs").hidden=false;$("fs").onclick=()=>document.fullscreenElement?document.exitFullscreen():document.documentElement.requestFullscreen().catch(()=>{})}

/* ---------- keyboard ---------- */
const E=0xE000,ta=$("type"),held=new Map,MOD=[["Ctrl",29],["Alt",56],["Shift",42],["Win",E|91]];
const KEYS=[["Esc",1],["Tab",15],...MOD,["Del",E|83],["\u2190",E|75],["\u2191",E|72],["\u2193",E|80],["\u2192",E|77],["Home",E|71],["End",E|79],["PgUp",E|73],["PgDn",E|81],...Array.from({length:12},(_,i)=>["F"+(i+1),i<10?59+i:77+i])];
const SC={};"1234567890-=".split("").forEach((c,i)=>SC[c]=2+i);"qwertyuiop[]".split("").forEach((c,i)=>SC[c]=16+i);"asdfghjkl;'`".split("").forEach((c,i)=>SC[c]=30+i);"\\zxcvbnm,./".split("").forEach((c,i)=>SC[c]=43+i);SC[" "]=57;
function mods(){held.forEach(b=>b.setAttribute("aria-pressed",false));held.clear()}
function press(k){send({t:"combo",keys:[...held.keys(),k]});mods()}
for(const[t,k]of KEYS){const b=document.createElement("button");b.textContent=t;const mod=MOD.some(m=>m[1]===k);if(mod)b.setAttribute("aria-pressed",false);
  b.addEventListener("pointerdown",e=>e.preventDefault());
  b.onclick=()=>{if(!mod)press(k);else if(held.has(k)){if(k===(E|91)&&held.size===1){mods();send({t:"combo",keys:[k]})}else{held.delete(k);b.setAttribute("aria-pressed",false)}}else{held.set(k,b);b.setAttribute("aria-pressed",true)}
    if(!$("keys").dataset.quiet)ta.focus({preventScroll:true})};$("keys").append(b)}
function keys(on){$("keys").hidden=!on;$("kb").setAttribute("aria-pressed",on);if(on){fill();ta.focus({preventScroll:true})}else ta.blur();setTimeout(layout,60)}
$("kb").onclick=()=>keys($("keys").hidden);
const PAD="\u200b\u200b\u200b\u200b";let old=PAD,comp=false;function fill(){ta.value=old=PAD;ta.setSelectionRange(4,4)}
function typed(){ // works out what the phone keyboard changed, including autocorrect and swipe typing
  const v=ta.value;let i=0;while(i<old.length&&i<v.length&&old[i]===v[i])i++;
  for(let n=[...old.slice(i)].length;n>0;n--)press(14);
  let buf="";const flush=()=>{if(buf)send({t:"text",s:buf});buf=""};
  for(const c of v.slice(i)){if(c==="\n"){flush();press(28)}else if(held.size&&SC[c.toLowerCase()]){flush();press(SC[c.toLowerCase()])}else buf+=c}
  flush();old=v;if(!comp&&(v.length<3||v.length>60||v.endsWith("\n")))fill()}
ta.addEventListener("compositionstart",()=>comp=true);ta.addEventListener("compositionend",()=>{comp=false;typed()});ta.addEventListener("input",typed);
open_();

(function(){"use strict";
const $=i=>document.getElementById(i),T=(i,v)=>($(i).textContent=v),V=(i,v)=>v==null?$(i).value:($(i).value=v),H=(i,f)=>$(i).classList.toggle("hd",!!f),Z=i=>{const e=$(i);e.textContent="";return e},K=(i,f)=>($(i).onclick=()=>busy($(i),f)),M=k=>((k||0)/1024).toFixed(1),E=(t,x,c)=>{const e=document.createElement(t);if(x!=null)e.textContent=x;if(c)e.className=c;return e},B=(x,f,c)=>{const b=E("button",x,c);b.type="button";b.onclick=f;return b},em=(tb,n,x)=>{const r=E("tr"),d=E("td",x,"mt");d.colSpan=n;r.append(d);tb.append(r)};
const AE={"invalid password":"密码错误，请确认输入的是 ZTEPlus 面板密码（非路由器原厂密码或 Wi-Fi 密码）。","current password incorrect":"当前面板密码错误"};
let S={h:{},sd:[],bm:[],pm:[],u:{},d:null,si:null,le:"",ps:0,ed:0,sD:0,hD:0},tm=null;
const msg=(m,er)=>{if(er&&m)S.le=String(m);const t=$("ts");t.textContent=m;t.classList.toggle("er",!!er);t.classList.add("on");clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove("on"),2600)};
const busy=async(b,f)=>{if(b)b.disabled=true;try{return await f()}finally{if(b)b.disabled=false}};
const po=(p,b)=>api(p,{method:"POST",body:b});
async function api(p,o){o={credentials:"same-origin",headers:{},...o};if(o.body&&typeof o.body!="string"&&!(o.body instanceof Blob)){o.headers["Content-Type"]="application/json";o.body=JSON.stringify(o.body)}const r=await fetch(p,o),d=await r.json().catch(()=>({ok:false,error:"响应错误"}));if(r.status==401&&p!="/api/auth/login"&&p!="/api/auth/password"){showA(1);throw new Error("请先登录")}if(!r.ok)throw new Error(AE[d.error]||d.error||"HTTP "+r.status);return d}
const up=s=>{const d=s/86400|0,h=(s%86400)/3600|0,m=(s%3600)/60|0;return(d?d+"天 ":"")+h+"时"+m+"分"};
const ft=s=>{if(!s||s.length<10)return s||"-";const d=new Date(s);return isNaN(d)?s:d.toLocaleTimeString("zh-CN",{hour12:false})};
const spd=b=>{const u=["bps","Kbps","Mbps","Gbps"];let i=0;b=+b||0;while(b>=1000&&i<3){b/=1000;i++}return(i?b.toFixed(1):Math.round(b))+" "+u[i]};
const byt=b=>{const u=["B","KiB","MiB","GiB","TiB"];let i=0;b=+b||0;while(b>=1024&&i<4){b/=1024;i++}return(i?b.toFixed(i>2?2:1):Math.round(b))+" "+u[i]};
const cntC=a=>{let n=0;for(const p of(a||"").split(",")){const q=p.trim();if(!q)continue;const r=q.split("-"),x=+r[0],y=r.length>1?+r[1]:x;if(!isNaN(x)&&!isNaN(y)&&y>=x)n+=y-x+1}return n};
const cpuT=(a,o)=>{const n=cntC(a)||o||0,l=n==2?"双核":n==1?"单核":n?n+"核":"-";return a?l+" ("+a+")":l};
const pl=(e,t,c)=>{e.textContent=t;e.className="pl "+c};
function showA(ps){cS();S.d=null;S.le="";S.ps=!!ps;H("mv",1);H("av",0);T("ae","");T("ad",S.ps?"请输入 ZTEPlus 面板密码（不是路由器原厂密码或 Wi-Fi 密码）。":"首次使用，请创建至少 8 位 ZTEPlus 面板密码（独立于路由器原厂密码与 Wi-Fi 密码，不会修改原厂设置）。");T("ab",S.ps?"登录":"设置密码并进入");const p=$("ap"),c=$("ac");p.autocomplete=S.ps?"current-password":"new-password";p.type=c.type="password";p.value=c.value="";T("at","显示");H("acw",S.ps);c.required=!S.ps;H("ah",!S.ps);clearInterval(tm);tm=null}
function showM(){rS();H("av",1);H("mv",0);load(1);if(!tm)tm=setInterval(()=>{if(!document.hidden&&!S.ed)load(0)},5000)}
let sq=Promise.resolve(),rv=0;
async function load(sy){const r=rv;try{const d=await api("/api/status");if(r===rv)rend(d,sy)}catch(e){if(r===rv)msg(e.message,1)}}
const macs=c=>{S.bm=c.bypass_macs||[];S.pm=c.paused_macs||[]};
const sv=(p,ok,sy,cb,b)=>busy(b,()=>sq=sq.then(async()=>{try{const d=await po("/api/config",typeof p=="function"?p():p);rv++;macs(d.config);if(cb)cb();msg(ok);load(sy)}catch(e){rv++;msg(e.message,1);await load(0)}}));
function rend(d,sy){
S.d=d;
T("hv","v"+d.version);const s=d.system||{},dp=d.dataplane||{},dn=d.dns||{},tf=d.traffic||{};
T("sm",s.model||"ZTE Router");T("sf",s.firmware||"-");T("sc",cpuT(s.cpus_allowed,s.cpu_online));T("su",up(s.uptime_sec||0));
T("st",s.temp_valid?s.temp_c+" °C":"-");T("sx",(s.flash_free_mib||0).toFixed(1)+"/"+(s.flash_total_mib||0).toFixed(1)+" MiB");T("sg","RSS "+M(s.go_heap_alloc_kb)+" MiB");
T("tr",(tf.iface?tf.iface+" · ":"")+"↓ "+spd(tf.rx_bps)+" / ↑ "+spd(tf.tx_bps));
T("td","↓ "+byt(tf.daily_rx_bytes)+" / ↑ "+byt(tf.daily_tx_bytes));
T("tf",(tf.conntrack||0)+(tf.ffe_max?" · FFE "+(tf.ffe_flows||0)+"/"+tf.ffe_max:" · FFE -"));
T("mrp",(s.max_rules_cap||35000).toLocaleString());
const tot=s.mem_total_kb||0,us=s.mem_used_kb||0,pc=tot?Math.min(100,Math.round(us*100/tot)):0;$("mb").style.width=pc+"%";T("sy",M(us)+"/"+M(tot)+" MiB ("+pc+"%)");
pl($("p4"),dp.ipv4_hijack_active?"DNS 劫持运行":"DNS 劫持关闭",dp.ipv4_hijack_active?"ok":"wn");
pl($("p6"),dp.ipv6_guard_status=="active"?"IPv6 防护开启":dp.ipv6_guard_status=="unavailable"?"IPv6 不可用":"IPv6 防护关闭",dp.ipv6_guard_status=="active"?"ok":dp.ipv6_guard_status=="unavailable"?"bd":"wn");
const pp=$("pp");if(dp.paused_active&&dp.paused_count)pl(pp,"已暂停 "+dp.paused_count+" 台","wn");else pp.className="pl wn hd";
pl($("pc"),dn.ca_loaded?(dn.dot_backoff?"DoT/DoH 回落中":"DoT/DoH 就绪"):"无 CA(UDP 回落)",dn.ca_loaded&&!dn.dot_backoff?"ok":"wn");
const q=dn.queries||0,b=dn.blocked||0;T("mq",q);T("mB",b);T("mr",q?(b*100/q).toFixed(1)+"%":"0%");T("mc",dn.cache_hits||0);T("ml",d.adblock_rules||0);
T("dd",`来源:${d.adblock_source} · DoT:${dn.dot_queries||0} · DoH:${dn.doh_queries||0} · UDP:${dn.udp_queries||0}(回落${dn.udp_fallbacks||0}) · 分流:${dn.split_dns_hits||0} · Hosts:${dn.hosts_hits||0} · 缓存:${dn.cache_entries||0}`);
const tb=Z("bb"),ls=d.recent_blocked||[];if(!ls.length)em(tb,5,"暂无记录");else for(const x of ls){const r=E("tr");for(const v of[ft(x.time),x.domain,x.qtype,x.client||"-",x.reason])r.append(E("td",v));tb.append(r)}
S.u=d.uu||{};T("uh",S.u.note||(S.u.supported?(S.u.enabled?"运行中":"已暂停"):"不支持"));const ub=$("ub");ub.disabled=!S.u.supported;ub.textContent=S.u.enabled?"暂停释放内存":"恢复运行";ub.className=S.u.enabled?"d":"p";
if(sy&&d.config){const c=d.config,sl=$("cp");if(!sl.options.length&&d.presets)for(const p of d.presets){const o=E("option",p.label);o.value=p.id;sl.append(o)}
$("ch").checked=!!c.dns_hijack;$("c6").checked=!!c.ipv6_dns_guard;$("ca").checked=!!c.adblock_enabled;$("cf").checked=!!c.allow_udp_fallback;
sl.value=c.upstream_preset||"alidns-dot";V("cm",c.block_mode||"zero");V("cr",String(c.adblock_refresh_hours||0));V("cu",c.custom_upstream||"");V("cl",c.adblock_url||"");
V("wl",(c.whitelist||[]).join("\n"));V("bl",(c.blacklist||[]).join("\n"));H("cw",sl.value!="custom");
if(!S.hD){S.h={...c.hosts};rH()}if(!S.sD){S.sd=(c.split_dns||[]).map(x=>({domain:x.domain,upstream:x.upstream}));rSD()}macs(c);rBM();rPM();rW(c.wol_presets||[])}
else if(d.config&&!S.ed){macs(d.config);rBM();rPM()}
rCL(d.clients||[])}
function rSD(){const tb=Z("sfb");if(!S.sd.length)return em(tb,3,"暂无域名规则");S.sd.forEach((r,i)=>{const tr=E("tr"),td=E("td");td.append(B("删除",()=>{S.sd.splice(i,1);S.sD=1;rSD()},"d"));tr.append(E("td",r.domain),E("td",r.upstream),td);tb.append(tr)})}
const ch=(b,t,...a)=>{const s=E("span",null,"ch");s.append(E("span",t),...a);b.append(s)};
function rBM(){const b=Z("bms");for(const m of S.bm)ch(b,m,B("×",()=>sv(()=>({bypass_macs:S.bm.filter(x=>x!=m)}),"已恢复接管 "+m,1)))}
function rPM(){const b=Z("pms");for(const m of S.pm)ch(b,"已暂停 "+m,B("×",()=>sv(()=>({paused_macs:S.pm.filter(x=>x!=m)}),"已恢复上网 "+m,1)))}
function rCL(ls){const tb=Z("clb");if(!ls.length)return em(tb,4,"暂无在线设备");for(const c of ls){const tr=E("tr"),td=E("td");td.append(B(c.paused?"恢复上网":"暂停上网",()=>sv(()=>({paused_macs:c.paused?S.pm.filter(x=>x!=c.mac):S.pm.concat([c.mac])}),(c.paused?"已恢复上网 ":"已暂停上网 ")+c.mac,1),c.paused?"p":"d"),B(c.bypassed?"恢复接管":"绕过 DNS",()=>sv(()=>({bypass_macs:c.bypassed?S.bm.filter(x=>x!=c.mac):S.bm.concat([c.mac])}),(c.bypassed?"已恢复接管 ":"已绕过 ")+c.mac,1),c.bypassed?"":"d"));tr.append(E("td",c.ip),E("td",c.mac),E("td",c.hostname||"-"),td);tb.append(tr)}}
function rH(){const tb=Z("hb"),ks=Object.keys(S.h).sort();if(!ks.length)return em(tb,3,"暂无条目");for(const k of ks){const tr=E("tr"),td=E("td");td.append(B("删除",()=>{delete S.h[k];S.hD=1;rH()},"d"));tr.append(E("td",k),E("td",S.h[k]),td);tb.append(tr)}}
function rW(ls){const b=Z("wp");for(const p of ls)ch(b,p.name+"("+p.mac+")",B("唤醒",()=>wol(p.mac,p.name,0)),B("×",()=>sv({wol_presets:ls.filter(i=>i.mac!=p.mac)},"已删除预设",1)))}
async function wol(mac,name,save,b){return busy(b,async()=>{try{const d=await po("/api/wol",{mac,name,save:!!save});msg("已发送唤醒包 "+d.mac);if(save)load(1)}catch(e){msg(e.message,1)}})}
const lines=v=>v.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
$("at").onclick=()=>{const s=$("ap").type=="password";$("ap").type=$("ac").type=s?"text":"password";T("at",s?"隐藏":"显示")};
$("af").onsubmit=async e=>{e.preventDefault();T("ae","");const p=V("ap");if(!S.ps&&p!=V("ac"))return T("ae","两次输入的面板密码不一致，请核对");await busy($("ab"),async()=>{try{await po(S.ps?"/api/auth/login":"/api/auth/setup",{password:p});V("ap","");V("ac","");$("ap").type=$("ac").type="password";T("at","显示");showM()}catch(r){T("ae",r.message)}})};
K("lb",async()=>{await po("/api/auth/logout").catch(()=>{});showA(1)});K("rb",()=>load(1));
$("cp").onchange=()=>H("cw",V("cp")!="custom");
["cu","cl","wl","bl","sfd","sfu","bm","pm","hd","hi","wn","wm","op","np","np2"].forEach(i=>{$(i).onfocus=()=>S.ed=1;$(i).onblur=()=>S.ed=0});
$("sd").onclick=()=>sv({dns_hijack:$("ch").checked,ipv6_dns_guard:$("c6").checked,adblock_enabled:$("ca").checked,adblock_refresh_hours:+V("cr")||0,allow_udp_fallback:$("cf").checked,upstream_preset:V("cp"),custom_upstream:V("cu").trim(),block_mode:V("cm"),adblock_url:V("cl").trim(),whitelist:lines(V("wl")),blacklist:lines(V("bl"))},"已保存并生效",1,null,$("sd"));
K("ar",async()=>{try{const d=await po("/api/adblock/refresh",{url:V("cl").trim()});msg("刷新成功："+d.rules+" 条("+d.elapsed_ms+"ms)");load(0)}catch(e){msg(e.message,1)}});
$("sfa").onclick=()=>{const d=V("sfd").trim().toLowerCase().replace(/^\.+|\.+$/g,""),u=V("sfu").trim();if(!d||!u)return msg("请输入域名后缀和上游 DNS",1);const i=S.sd.findIndex(x=>x.domain==d);if(i>=0)S.sd[i].upstream=u;else S.sd.push({domain:d,upstream:u});S.sD=1;V("sfd","");V("sfu","");rSD()};
$("sfs").onclick=()=>sv({split_dns:S.sd},"域名规则已保存",1,()=>{S.sD=0},$("sfs"));
$("ba").onclick=()=>{const m=V("bm").trim();if(!m)return msg("请输入 MAC 地址",1);sv(()=>({bypass_macs:S.bm.concat([m])}),"已添加绕过",1,()=>V("bm",""),$("ba"))};
$("pa").onclick=()=>{const m=V("pm").trim();if(!m)return msg("请输入 MAC 地址",1);sv(()=>({paused_macs:S.pm.concat([m])}),"已暂停上网",1,()=>V("pm",""),$("pa"))};
$("ha").onclick=()=>{const d=V("hd").trim().toLowerCase(),ip=V("hi").trim();if(!d||!ip)return msg("请输入域名和 IP",1);S.h[d]=ip;S.hD=1;V("hd","");V("hi","");rH()};
$("sh").onclick=()=>sv({hosts:S.h},"Hosts 已保存",1,()=>{S.hD=0},$("sh"));
$("ws").onclick=()=>wol(V("wm"),V("wn"),0,$("ws"));$("wv").onclick=()=>wol(V("wm"),V("wn"),1,$("wv"));
K("ub",async()=>{try{await po("/api/uu",{enabled:!S.u.enabled});msg(S.u.enabled?"已暂停 UU 插件":"已恢复 UU 插件");load(0)}catch(e){msg(e.message,1)}});
K("pb",async()=>{const n=V("np");if(n!=V("np2"))return msg("两次输入的新面板密码不一致，请核对",1);if(n.length<8)return msg("新面板密码至少 8 位",1);try{await po("/api/auth/password",{old_password:V("op"),new_password:n});V("op","");V("np","");V("np2","");msg("密码已更新")}catch(e){msg(e.message,1)}});
K("ex",async()=>{try{const r=await fetch("/api/config/export",{credentials:"same-origin"});if(r.status==401){showA(1);throw new Error("请先登录")}if(!r.ok)throw new Error("HTTP "+r.status);const u=URL.createObjectURL(await r.blob()),a=E("a");a.href=u;a.download="zteplus-lite-config.json";a.click();setTimeout(()=>URL.revokeObjectURL(u),1e3);msg("已导出脱敏配置")}catch(e){msg(e.message,1)}});
const mkRd=()=>{const m={};let n=0;return t=>String(t||"").replace(/[\r\n\t]+/g," ").replace(/(https?:\/\/)[^/\s@]+@/gi,"$1<redacted>@").replace(/(https?:\/\/[^\s"'`?#]+)[?#]\S*/gi,"$1?<redacted>").replace(/\b(Bearer|Basic)\s+\S{6,}/gi,"$1 <redacted>").replace(/(["']?(?:pass\w*|pwd|token|access_token|secret|api_?key|cookie|authorization)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|\S+)/gi,"$1<redacted>").replace(/\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi,"<mac>").replace(/\b(\d{1,3}\.){3}\d{1,3}\b/g,x=>x=="127.0.0.1"?"<loopback>":x=="0.0.0.0"?"<any>":(m[x]||(m[x]="<ip-"+(++n)+">"))).replace(/\[?(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\]?(?:\/\d{1,3})?/gi,x=>x.includes("::")||x.split(":").length>3?"<ipv6>":x).slice(0,180)};
$("dg").onclick=async()=>{const d=S.d;if(!d)return msg("暂无状态",1);const r=mkRd(),s=d.system||{},p=d.dataplane||{},n=d.dns||{},f=d.traffic||{},ls=["### ZTEPlus-Lite 脱敏排障摘要","- v"+(d.version||"?")+" · "+r(s.model||"未知")+" · "+r(s.firmware||"-"),"- 运行 "+up(s.uptime_sec||0)+" · "+cpuT(s.cpus_allowed,s.cpu_online)+" · 内存 "+M(s.mem_used_kb)+"/"+M(s.mem_total_kb)+"M · /status "+(s.flash_free_mib||0).toFixed(2)+"/"+(s.flash_total_mib||0).toFixed(1)+"M","- 网络 "+r(f.iface||"-")+" · ct="+(f.conntrack||0)+(f.ffe_max?" · FFE="+(f.ffe_flows||0)+"/"+f.ffe_max:""),"- DNS 劫持="+(p.ipv4_hijack_active?1:0)+" v6="+r(p.ipv6_guard_status||"-")+" CA="+(n.ca_loaded?1:0)+" 回落="+(n.dot_backoff?1:0)+" 规则="+(d.adblock_rules||0)+"("+r(d.adblock_source||"-")+") DoT/DoH/UDP="+(n.dot_queries||0)+"/"+(n.doh_queries||0)+"/"+(n.udp_queries||0)+"("+(n.udp_fallbacks||0)+")"];if(S.si){const i=S.si;ls.push("- 插件 "+r(i.id)+" v"+r(i.version)+"("+(i.running?"运行":"停止")+","+r(i.arch||"-")+")"+(i.last_error?" 异常:"+r(i.last_error):""))}if(S.le)ls.push("- 报错 "+r(S.le));ls.push("> 已抹除真实 IP/MAC/凭据，发送前请复核。");const x=ls.join("\n");try{if(navigator.clipboard?.writeText)await navigator.clipboard.writeText(x);else{const a=E("textarea");a.value=x;a.style="position:fixed;opacity:0";document.body.append(a);a.select();const ok=document.execCommand("copy");a.remove();if(!ok)throw 0}msg("已复制排障摘要")}catch{msg("复制失败，请导出配置",1)}};
const L={v:0,s:""},si=$("si"),se=$("se"),sr=$("ser"),pk=$("spkg"),pu=$("spub");
function cP(){T("spr","");pk.value=pu.value=""}
function cS(){L.v++;L.s="";S.si=null;clearTimeout(L.t);L.b=0;si.textContent=se.textContent=sr.textContent="";cP();for(const i of["scn","scr","scs","scc"])V(i,"");V("scf","config.conf");$("sca").checked=false;$("sscr").open=false}
const sA=(op,body,hdr)=>api("/api/slot"+(op?"/"+op:""),{method:op&&op!="logs"?"POST":"GET",body,headers:hdr||{},cache:"no-store",redirect:"error"});
async function rS(){if(L.b)return;const v=++L.v;clearTimeout(L.t);try{const d=await sA();if(v!=L.v)return;si.textContent="";$("simp").hidden=$("sscr").hidden=!d.available;if(!d.available)si.append(E("div",d.reason||"单槽暂不可用","nt"));if(!d.item){S.si=null;if(d.available)si.append(E("div","当前为空槽，可上传 "+(d.arch||"当前架构")+" / any 格式的 .rpkg 插件","mt"));return}S.si=d.item;rSI(d.item,d.available)}catch(e){if(v==L.v){sr.textContent="未刷新："+e.message;L.t=setTimeout(rS,5000)}}}
async function sP(op,data,hdr){if(L.b)return;L.b=1;const v=++L.v;clearTimeout(L.t);sr.textContent="";try{await sA(op,data,hdr);if(v!=L.v)return;cP();se.textContent="";L.s="";$("simp").open=$("sscr").open=false;msg("操作已完成")}catch(e){if(v==L.v)sr.textContent=e.message}finally{if(v==L.v){L.b=0;rS()}}}
K("scheck",async()=>{const p=pk.files[0],k=pu.files[0];sr.textContent="";if(!p||!/\.rpkg$/i.test(p.name)||p.size>4*1024*1024)return sr.textContent="请选择有效的 .rpkg 文件（≤ 4 MiB）";const h={"Content-Type":"application/octet-stream"};if(k)h["X-RPKG-Pubkey"]=(await k.text()).trim();await sP("install",p,h)});
K("scb",async()=>{sr.textContent="";const rs=V("scr");if(!rs.trim())return sr.textContent="请填写启动脚本 run.sh";const b={name:V("scn").trim(),run_script:rs,stop_script:V("scs"),config_file:V("scf").trim()||"config.conf",config_raw:V("scc"),autostart:$("sca").checked};if(L.s)b.id=L.s;await sP("script",b)});
function rSI(i,av){const sg={verified:"已验签",signed_unverified:"带签名（未核验公钥）",unsigned:"未签名"}[i.signature_status]||i.signature_status;si.append(E("b",i.name+" · v"+i.version+" · "+(i.running?"运行中":"已停止")+" ("+sg+")"),E("div","ID "+i.id+" · 架构 "+i.arch+" · 内存软上限 "+i.memory_mb+" MiB"+(i.rss_bytes?" · 当前 RSS "+(i.rss_bytes/1048576).toFixed(1)+" MiB":"")+" · 开机自启"+(i.autostart?"开":"关"),"mt"));if(i.last_error)si.append(E("div",i.last_error,"err"));const bt=E("div",null,"rw mt9");if(i.running){L.t=setTimeout(rS,8000);bt.append(B("停止",()=>sP("stop",{})))}else if(av)bt.append(B("启动",()=>sP("start",{}),"p"));bt.append(B("配置",()=>sC(i)));if(i.run_script&&av)bt.append(B("编辑脚本",()=>{L.s=i.id;V("scn",i.name||"");V("scf",i.config_file||"config.conf");V("scr",i.run_script);V("scs",i.stop_script||"");V("scc",i.config_raw||"");$("sca").checked=!!i.autostart;$("sscr").open=true;$("sscr").scrollIntoView({behavior:"smooth",block:"nearest"})}));bt.append(B("日志",async()=>{try{const r=await sA("logs");se.textContent="";se.append(E("pre",r.logs||"（暂无日志输出）","mt"))}catch(e){sr.textContent=e.message}}));if(i.rollback_available)bt.append(B("回退 "+i.previous_version,()=>{if(confirm("回退到 "+i.previous_version+"？"))sP("rollback",{})}));bt.append(B("卸载",()=>{if(confirm("卸载并清空插件数据？"))sP("remove",{})},"d"));si.append(bt)}
function sC(i){const cf=i.config_file||"main.json",isJ=/\.json$/i.test(cf);se.textContent="";const f=E("form"),ta=E("textarea"),au=E("input"),lb=E("label","开机自启");ta.rows=6;ta.value=i.config_raw||(isJ?"{}":"");au.type="checkbox";au.checked=!!i.autostart;lb.prepend(au);const sv2=E("button","保存配置","p");sv2.type="submit";f.append(E("label","配置"+(isJ?" JSON":"文本")+" ("+cf+")"),ta,lb,sv2,B("取消",()=>se.textContent=""));f.onsubmit=e=>{e.preventDefault();sP("config",{config_raw:ta.value,autostart:au.checked})};se.append(f)}
$("srefresh").onclick=()=>{sr.textContent="";rS()};
api("/api/auth/status").then(d=>{if(d.authenticated)showM();else showA(d.password_set)}).catch(e=>msg(e.message,1));
})();

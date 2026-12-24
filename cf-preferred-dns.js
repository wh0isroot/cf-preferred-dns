/* CF preferred DNS — Surge JavaScriptCore compatible.
 * Sources: https://manual.nssurge.com/scripting/dns.html
 * Cloudflare CDN ranges: https://api.cloudflare.com/client/v4/ips (snapshot 2026-12-24).
 * No TLS interception; only complete, unambiguous CDN address answers are rewritten.
 */
(function () {
  "use strict";
  const CF = [
  "173.245.48.0/20",
  "103.21.244.0/22",
  "103.22.200.0/22",
  "103.31.4.0/22",
  "141.101.64.0/18",
  "108.162.192.0/18",
  "190.93.240.0/20",
  "188.114.96.0/20",
  "197.234.240.0/22",
  "198.41.128.0/17",
  "162.158.0.0/15",
  "104.16.0.0/13",
  "104.24.0.0/14",
  "172.64.0.0/13",
  "131.0.72.0/22",
  "2400:cb00::/32",
  "2606:4700::/32",
  "2803:f800::/32",
  "2405:b500::/32",
  "2405:8100::/32",
  "2a06:98c0::/29",
  "2c0f:f248::/32"
];
  const NS = "cf-preferred-dns:v1:";
  const MAX_TTL = 60, POOL_TTL = 86400, RANGE_TTL = 86400, RANGE_RETRY_TTL = 300;
  const RANGE_URL = "https://api.cloudflare.com/client/v4/ips";
  const MAX_BODY = 262144;
  const MAX_RESULTS = 3;
  const PROBE_LIMIT = 50, PROBE_CONCURRENCY = 6, PROBE_TIMEOUT = 2, PROBE_TTL = 86400;
  const MARK_LIMIT = 128;
  const DETECT_TIMEOUT = 1, DETECT_COOLDOWN = 30, DETECT_LEASE = 3;
  const now = () => Date.now();
  const domain = v => String(v || "").trim().toLowerCase().replace(/\.$/, "");
  const urlHost = u => { const m = /^https:\/\/([a-z0-9.-]+)(?::[0-9]+)?(?:[/?#]|$)/i.exec(String(u || "")); return m ? domain(m[1]) : ""; };
  const validDomain = d => d.length <= 253 && d.includes(".") && d.split(".").every(x => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x));
  const isWithin = (d, s) => d === s || d.endsWith("." + s);
  function parseIPv4(s) {
    const words = String(s).split(".");
    if (words.length !== 4 || words.some(x => !/^(0|[1-9]\d{0,2})$/.test(x) || +x > 255)) return null;
    return words.map(Number);
  }
  function parseIP(s) {
    s = String(s).toLowerCase();
    const v4 = parseIPv4(s);
    if (v4) return { family: 4, bytes: v4 };
    if (!/^[0-9a-f:]+$/.test(s) || !s.includes(":") || s.includes(":::")) return null;
    let h = s.split("::");
    if (h.length > 2) return null;
    let left = h[0] ? h[0].split(":") : [], right = h.length === 2 && h[1] ? h[1].split(":") : [];
    let n = left.length + right.length;
    if ((h.length === 1 && n !== 8) || (h.length === 2 && n >= 8)) return null;
    let all = h.length === 2 ? left.concat(Array(8 - n).fill("0"), right) : left;
    if (all.some(x => !/^[0-9a-f]{1,4}$/.test(x))) return null;
    return { family: 6, bytes: all.flatMap(x => { const n = parseInt(x, 16); return [n >> 8, n & 255]; }) };
  }
  function parseCIDR(s) {
    const p = String(s).split("/");
    if (p.length !== 2 || !/^\d+$/.test(p[1])) return null;
    const ip = parseIP(p[0]), bits = +p[1];
    if (!ip || bits < 1 || bits > ip.bytes.length * 8) return null;
    return { ip, bits };
  }
  function inRange(ip, range) {
    if (ip.family !== range.ip.family) return false;
    let n = range.bits;
    for (let i = 0; n > 0; i++, n -= 8) {
      const mask = n >= 8 ? 255 : (255 << (8 - n)) & 255;
      if ((ip.bytes[i] & mask) !== (range.ip.bytes[i] & mask)) return false;
    }
    return true;
  }
  const ipKey = ip => ip.family + ":" + ip.bytes.join(".");
  function member(value, ranges) {
    const ip = parseIP(value);
    return !!ip && ranges.some(r => inRange(ip, r));
  }
  function cacheRead(k) {
    try { return JSON.parse($persistentStore.read(NS + k) || "null"); } catch (_) { return null; }
  }
  function cacheWrite(k, value) {
    try { return $persistentStore.write(JSON.stringify(value), NS + k); } catch (_) { return false; }
  }
  // No user-supplied value is logged. Limit cached marks and do not trust an expired mark.
  function mark(d, result, normalized, cfg) {
    const old = cacheRead("marks");
    const current = old && typeof old === "object" && !Array.isArray(old) ? old : {};
    const entries = Object.entries(current).filter(([k,v]) => k !== d && v && v.until > now())
      .sort((a,b) => b[1].until - a[1].until).slice(0, MARK_LIMIT-1);
    const next = Object.fromEntries(entries);
    next[d] = { until: now() + result.ttl*1000, values: normalized, config: cfg.key };
    return cacheWrite("marks", next);
  }
  const hash = s => { let n=2166136261; for (let i=0;i<s.length;i++) n=Math.imul(n^s.charCodeAt(i),16777619); return (n>>>0).toString(16); };
  function config(raw) {
    const p = String(raw || "").split("|");
    if (![5,6,7].includes(p.length) || (p.length===7 && p[6]!=="fast")) return null;
    const [upstream, url, staticIPs, exclusions, direct] = p.map(x => x.trim() === "-" ? "" : x.trim());
    if (!urlHost(upstream) || (url && !urlHost(url)) || (!url && !staticIPs)) return null;
    const blocked = ["local","lan","internal","home.arpa","in-addr.arpa","ip6.arpa","ts.net","localhost","api.cloudflare.com",urlHost(upstream),urlHost(url)]
      .concat(exclusions.split(/[;\s]+/).map(x=>domain(x.replace(/^\*\./,"")))).filter(Boolean);
    return { upstream, url, staticIPs, blocked, direct: direct==="true", latency:p[5]?.trim()==="true", fast:p[6]==="fast", key:hash(p.join("|")) };
  }
  function excluded(d,cfg) {
    return !validDomain(d) || cfg.blocked.some(x=>isWithin(d,x));
  }
  function get(url, headers, seconds=2) {
    return new Promise((resolve,reject)=>{
      $httpClient.get({url, headers, timeout:seconds},(err,res,body)=>{
        if (err || !res || Number(res.status)!==200 || typeof body!=="string" || body.length>MAX_BODY) return reject(new Error("fetch failed"));
        resolve(body);
      });
    });
  }
  async function ranges(refresh=true) {
    const cached = cacheRead("ranges");
    const normalize = values => Array.isArray(values) && values.length>0 && values.length<256 && values.every(x=>parseCIDR(x)) ? values.map(parseCIDR) : null;
    if (cached && cached.until>now()) { const parsed=normalize(cached.values); if (parsed) return parsed; }
    if(!refresh) return CF.map(parseCIDR);
    try {
      const j=JSON.parse(await get(RANGE_URL,{"Accept":"application/json"},1.5));
      const data=j.result;
      if (j.success!==true || !data || !Array.isArray(data.ipv4_cidrs) || !Array.isArray(data.ipv6_cidrs)) throw new Error("range shape");
      const values=data.ipv4_cidrs.concat(data.ipv6_cidrs), parsed=normalize(values);
      if (!parsed || !parsed.some(x=>x.ip.family===4) || !parsed.some(x=>x.ip.family===6)) throw new Error("range shape");
      cacheWrite("ranges",{until:now()+RANGE_TTL*1000,values}); return parsed;
    } catch (_) {
      // Use the known official snapshot, never a non-Cloudflare range.
      cacheWrite("ranges",{until:now()+RANGE_RETRY_TTL*1000,values:CF});
      return CF.map(parseCIDR);
    }
  }
  function parsePool(raw, labels={}) {
    let xs;
    try { const j=JSON.parse(raw); xs=Array.isArray(j)?j:Array.isArray(j.ips)?j.ips:null; } catch (_) { xs=null; }
    if (!xs) xs=String(raw).split(/[\n;,]+/);
    const seen=new Set(), out=[];
    for (const el of xs.slice(0,10000)) {
      if (typeof el!=="string") continue;
      const parts=el.split("#");
      let x=parts[0].trim();
      // Accept a raw IP or common Cloudflare speed-test IP:443 / [IPv6]:443 only.
      if (/^\d+\.\d+\.\d+\.\d+:443$/.test(x)) x=x.slice(0,-4);
      const v6=/^\[([0-9a-f:]+)\]:443$/i.exec(x); if(v6) x=v6[1];
      const ip=parseIP(x); if (!ip || seen.has(ipKey(ip))) continue;
      seen.add(ipKey(ip)); out.push(x);
      const region=/^\s*([A-Z]{2})(?:\s|$)/.exec(parts[1]||"");
      if(region) labels[x]=region[1];
    }
    return out;
  }
  async function pool(cfg, cf, refresh=true) {
    let list=[], labels={}, remaining=MAX_TTL;
    if (cfg.url) {
      const key="pool:"+hash(cfg.url), old=cacheRead(key);
      if (old && old.until>now() && Array.isArray(old.values)) {
        list=old.values; labels=old.labels||{}; remaining=Math.floor((old.until-now())/1000);
      } else if(refresh) {
        try { list=parsePool(await get(cfg.url,{"Accept":"text/plain, application/json"},1.5),labels); if(list.length) { cacheWrite(key,{until:now()+POOL_TTL*1000,values:list,labels}); remaining=POOL_TTL; } }
        catch(_) { list=[]; }
      }
    }
    list=list.filter(ip=>typeof ip==="string" && member(ip,cf));
    if (!list.length && cfg.staticIPs) { labels={}; list=parsePool(cfg.staticIPs,labels).filter(ip=>member(ip,cf)); remaining=MAX_TTL; }
    return { values:list, remaining, labels };
  }
  // The probe is deliberately HTTP to port 443, not an insecure HTTPS
  // connection. CF's 400 response proves this edge answered our request.
  // It does not prove a particular site's TLS, throughput, or SNI behavior.
  function probe(ip) {
    return new Promise(resolve=>{
      const t=now();
      const host=parseIP(ip).family===6?"["+ip+"]":ip;
      $httpClient.head({url:"http://"+host+":443/cdn-cgi/trace",
        headers:{"Host":"speed.cloudflare.com","Connection":"close"},
        policy:"DIRECT",timeout:PROBE_TIMEOUT,"auto-redirect":false,"auto-cookie":false},
        (err,res)=>{
          const h=res&&res.headers||{};
          const server=Object.keys(h).find(k=>k.toLowerCase()==="server");
          const ms=now()-t;
          resolve({ip,ms:!err&&Number(res?.status)===400&&server&&
            /^cloudflare$/i.test(String(h[server]).trim())&&Number.isFinite(ms)&&ms>=0 ? Math.max(1,ms) : null});
        });
    });
  }
  function networkKey() {
    const n=typeof $network==="object" && $network ? $network : {};
    // Only a local, opaque change detector. No network identity is sent.
    return hash(JSON.stringify([n.wifi?.ssid,n.wifi?.bssid,n.v4?.primaryAddress,n.v4?.primaryInterface,
      n.v4?.primaryRouter,n.v6?.primaryAddress,n.v6?.primaryInterface,
      n["cellular-data"]?.carrier,n["cellular-data"]?.radio]));
  }
  const signature = values => hash(values.join("\n"));
  const speedKey = cfg => "speed:"+cfg.key;
  function speedRecord(cfg, values) {
    if(!cfg.latency || !values.length) return null;
    const r=cacheRead(speedKey(cfg));
    if(!r || r.until<=now() || r.network!==networkKey() || r.pool!==signature(values) ||
      !Array.isArray(r.results) || r.results.length!==Math.min(PROBE_LIMIT,values.length)) return null;
    const expected=new Set(values.slice(0,PROBE_LIMIT));
    for(const x of r.results) {
      if(!x || !expected.delete(x.ip) || !(x.ms===null ||
        (Number.isFinite(x.ms)&&x.ms>0&&x.ms<=(PROBE_TIMEOUT+2)*1000))) return null;
    }
    return r;
  }
  function ranked(cfg,candidates) {
    const r=speedRecord(cfg,candidates.values);
    if(!r) return candidates; // no blocking or extra testing in the DNS hot path
    // Use only measured reachable candidates; if none of the same address
    // family respond, the existing DNS code preserves the original family.
    return {values:r.results.filter(x=>x.ms!==null).sort((a,b)=>a.ms-b.ms).map(x=>x.ip),
      remaining:Math.min(candidates.remaining,Math.floor((r.until-now())/1000))};
  }
  async function measure(cfg,values,force) {
    const cached=speedRecord(cfg,values);
    if(cached&&!force) return cached;
    if(!values.length||typeof $httpClient.head!=="function") return null;
    const network=networkKey(), start=now(), selected=values.slice(0,PROBE_LIMIT), results=[];
    let next=0;
    async function worker(){
      while(next<selected.length){
        const index=next++;
        results[index]=await probe(selected[index]);
      }
    }
    await Promise.all(Array.from({length:Math.min(PROBE_CONCURRENCY,selected.length)},worker));
    if(networkKey()!==network) return null; // do not publish after a network switch
    const record={network,pool:signature(values),testedAt:start,until:now()+PROBE_TTL*1000,results};
    cacheWrite(speedKey(cfg),record);
    return record;
  }
  function panel(r,count,labels={}) {
    if(!r) return {title:"Cloudflare 443 延迟",content:count?"尚无本机有效结果 · 点击刷新":"没有有效候选 IP",style:"info"};
    const ok=r.results.filter(x=>x.ms!==null).sort((a,b)=>a.ms-b.ms);
    const lines=["可达 "+ok.length+"/"+r.results.length+" · 443 HTTP HEAD 延迟",
      ...ok.slice(0,10).map((x,i)=>(i+1)+". "+(/^[A-Z]{2}$/.test(labels[x.ip]||"")?labels[x.ip]+" ":"")+x.ip+"  "+x.ms+" ms"),
      "更新："+new Date(r.testedAt).toLocaleString(),
      "仅端口可达性，不验证目标站点 TLS"];
    return {title:"Cloudflare 443 延迟",content:lines.join("\n"),style:ok.length?"good":"alert"};
  }
  async function speed(cfg,force) {
    if(!cfg) return {title:"Cloudflare 443 延迟",content:"配置无效",style:"info"};
    if(!cfg.latency && !cfg.fast) return {title:"Cloudflare 443 延迟",content:"本机测速已关闭",style:"info"};
    const candidates=await pool(cfg,await ranges());
    if(!cfg.latency) return {title:"Cloudflare 443 延迟",content:"本机测速已关闭",style:"info"};
    return panel(await measure(cfg,candidates.values,force),candidates.values.length,candidates.labels);
  }
  async function resolve(d,type,cfg) {
    const sep=cfg.upstream.includes("?")?"&":"?";
    const j=JSON.parse(await get(cfg.upstream+sep+"name="+encodeURIComponent(d)+"&type="+type,{"Accept":"application/dns-json"},cfg.fast?DETECT_TIMEOUT:2));
    const typ=type==="A"?1:28;
    // AliDNS returns a single Question object; Google/Cloudflare use an array.
    const q=Array.isArray(j.Question) ? (j.Question.length===1 ? j.Question[0] : null) : j.Question;
    if (j.Status!==0 || j.TC || !q || typeof q!=="object" || domain(q.name)!==d || q.type!==typ)
      throw new Error("DNS result not valid");
    const answers=Array.isArray(j.Answer)? j.Answer : [];
    if(answers.length>128) throw new Error("DNS result too large");
    const chain=new Set([d]);
    let cur=d;
    for(let i=0;i<16;i++){
      const targets=answers.filter(x=>x.type===5 && domain(x.name)===cur);
      if(targets.length===0) break;
      if(targets.length!==1 || !validDomain(domain(targets[0].data)) || chain.has(domain(targets[0].data))) throw new Error("CNAME ambiguity");
      cur=domain(targets[0].data); chain.add(cur);
      if(i===15) throw new Error("CNAME depth");
    }
    const ips=answers.filter(x=>x.type===typ);
    if(ips.some(x=>domain(x.name)!==cur || !parseIP(x.data) || parseIP(x.data).family!==(typ===1?4:6))) throw new Error("unexpected address");
    const ttl=answers.filter(x=>chain.has(domain(x.name)) && (x.type===5||x.type===typ)).map(x=>Number(x.TTL));
    if(ttl.some(x=>!Number.isFinite(x)||x<1)) throw new Error("TTL expired");
    return { ips:ips.map(x=>x.data), ttl:Math.min(MAX_TTL,...ttl) };
  }
  // The fast module never downloads the IP tables in a DNS evaluation. A
  // cold/expired pool goes straight back to the configured native resolver.
  // Keep a short acquisition lease and network-scoped circuit breaker, so
  // many distinct domains cannot repeatedly hit a failed detector.
  async function dns(cfg,d) {
    if(excluded(d,cfg)) return {};
    if(!cfg.fast) return detect(cfg,d,null,null);
    const cf=await ranges(false), candidates=ranked(cfg,await pool(cfg,cf,false));
    if(!candidates.values.length||candidates.remaining<1) return {};
    const key="detector:"+hash(cfg.upstream),network=networkKey(), prior=cacheRead(key);
    if(prior&&prior.network===network&&prior.until>now()) return {};
    const owner=String(now())+":"+String(Math.random());
    if(!cacheWrite(key,{network,owner,until:now()+DETECT_LEASE*1000})) return {};
    let cooldown=false;
    try { return await detect(cfg,d,cf,candidates); }
    catch(e) { cooldown=e?.message==="fetch failed"; return {}; }
    finally {
      const latest=cacheRead(key);
      if(latest?.owner===owner) cacheWrite(key,{network,until:cooldown?now()+DETECT_COOLDOWN*1000:0});
    }
  }
  async function detect(cfg,d,knownRanges,knownPool) {
    const [a,aaaa,cf]=await Promise.all([resolve(d,"A",cfg),resolve(d,"AAAA",cfg),knownRanges||ranges()]);
    const all=a.ips.concat(aaaa.ips);
    if(!all.length || !all.every(ip=>member(ip,cf))) return {};
    const candidates=knownPool||ranked(cfg,await pool(cfg,cf));
    const selected=[];
    let changed=false;
    for(const [family,original] of [[4,a.ips],[6,aaaa.ips]]) {
      if(!original.length) continue;
      const p=candidates.values.filter(ip=>parseIP(ip).family===family).slice(0,MAX_RESULTS);
      if(p.length){ selected.push(...p); changed=true; }
      else selected.push(...original);
    }
    if(!changed) return {};
    const ttl=Math.min(MAX_TTL,a.ttl,aaaa.ttl,candidates.remaining);
    if(!Number.isFinite(ttl)||ttl<1) return {};
    const result={addresses:selected,ttl:Math.floor(ttl)};
    if(cfg.direct) mark(d,result,selected.map(x=>ipKey(parseIP(x))),cfg);
    return result;
  }
  function rule(cfg,req){
    if(!cfg.direct || !req || ![80,443].includes(Number(req.destPort))) return false;
    const d=domain(req.hostname); if(excluded(d,cfg)) return false;
    if(req.protocol && !["HTTP","HTTPS","TCP","QUIC"].includes(req.protocol)) return false;
    const m=(cacheRead("marks")||{})[d];
    if(!m || m.until<=now() || m.config!==cfg.key || !Array.isArray(m.values) || !req.dnsResult) return false;
    const ip=(req.dnsResult.v4Addresses||[]).concat(req.dnsResult.v6Addresses||[]);
    return ip.length>0 && ip.every(x=>parseIP(x) && m.values.includes(ipKey(parseIP(x))));
  }
  const c=config(typeof $argument==="undefined"?"":$argument);
  if(typeof $request!=="undefined" && $request) {
    try {$done({matched:!!c && rule(c,$request)});} catch(_){$done({matched:false});}
    return;
  }
  const scriptType=typeof $script==="object" && $script ? $script.type : "";
  const trigger=typeof $trigger==="string" ? $trigger : "";
  const isPanel=typeof $input==="object" && $input?.purpose==="panel";
  if(scriptType==="cron" || scriptType==="generic" || isPanel) {
    // Cron and a manual refresh retest; an automatic panel refresh uses a
    // valid daily record and only measures when the pool/network changes.
    speed(c,scriptType==="cron"||trigger!=="auto-interval").then(
      r=>$done(scriptType==="cron"?{}:r),
      ()=> $done(scriptType==="cron"?{}:{title:"Cloudflare 443 延迟",content:"测试失败 · 点击刷新",style:"alert"}));
    return;
  }
  if(!c || typeof $domain==="undefined") {$done({});return;}
  dns(c,domain($domain)).then(r=>$done(r),()=> $done({}));
})();
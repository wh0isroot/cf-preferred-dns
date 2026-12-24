import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { test } from "node:test";
const code=readFileSync(new URL("../cf-preferred-dns.js",import.meta.url),"utf8");
const RANGES={ipv4_cidrs:["104.16.0.0/13","172.64.0.0/13"],ipv6_cidrs:["2606:4700::/32"]};
const DEFAULT="https://resolver.example/dns-query|https://pool.example/ips||private.example|true";
function fixture() {
  const cache=new Map(), requests=[];
  let probeResults={}, probeCalls=[], activeProbes=0,maxInFlight=0, network={wifi:{ssid:"test-one"}}, a=["104.16.8.1"], aaaa=["2606:4700::99"], preferred="104.16.1.1#fast\n[2606:4700::1]:443\n192.0.2.4\nnot-an-ip", failType=0, status=0, failPool=false, cname=false,poolCount=0,ali=false,badQuestion=false,failRange=false,rangeCount=0;
  function run(d, args=DEFAULT, req, script, trigger, input) {
    let calls=0;
    return new Promise((resolve,reject)=>{
      const http={head(o,cb){
        probeCalls.push(o); activeProbes++;maxInFlight=Math.max(maxInFlight,activeProbes);
        const match=/^http:\/\/([^/]+):443\//.exec(o.url);
        const ip=match?.[1]?.replace(/^\[|\]$/g,"");
        const p=probeResults[ip] ?? {delay:1,status:400,server:"cloudflare"};
        setTimeout(()=>{activeProbes--;p.error?cb(Error("timeout")):cb(null,{status:p.status,headers:{Server:p.server}});},p.delay??1);
      },get(o,cb){
        requests.push(o.url);
        if(o.url.includes("/client/v4/ips")) {rangeCount++;return failRange?cb(Error("unavailable")):cb(null,{status:200},JSON.stringify({success:true,result:RANGES}));}
        if(o.url==="https://pool.example/ips"||o.url==="https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top50.txt") {poolCount++;return failPool?cb(Error("unavailable")):cb(null,{status:200},preferred);}
        const type=o.url.endsWith("type=A")?1:28;
        if(type===failType) return cb(Error("timeout"));
        const answers=(type===1?a:aaaa).map(data=>({type,name:cname?"cdn.example.":d+".",data,TTL:120}));
        if(cname) answers.unshift({type:5,name:d+".",data:"cdn.example.",TTL:30});
        return cb(null,{status:200},JSON.stringify({Status:status,Question:ali?{name:badQuestion?"different.example.":d+".",type}:[{name:d+".",type}],Answer:answers}));
      }};
      try {
        new Function("$argument","$domain","$request","$httpClient","$persistentStore","$network","$script","$trigger","$input","$done",code)(args,d,req,http,
          {read:k=>cache.get(k),write:(v,k)=>{cache.set(k,v);return true;}},network,script,trigger,input,r=>{
            calls++; if(calls!==1) return reject(Error("done called repeatedly"));
            // Resolve on a subsequent microtask to also catch synchronous repeats.
            Promise.resolve().then(()=>{if(calls===1)resolve(JSON.parse(JSON.stringify(r)));else reject(Error("done called repeatedly"));});
          });
      } catch(e){reject(e);}
    });
  }
  return { run,cache,requests,probeCalls,maxInFlight:()=>maxInFlight, change(options){if("probeResults"in options)probeResults=options.probeResults;if("network"in options)network=options.network;if("a"in options)a=options.a;if("aaaa"in options)aaaa=options.aaaa;if("preferred"in options)preferred=options.preferred;if("failType"in options)failType=options.failType;if("status"in options)status=options.status;if("failPool"in options)failPool=options.failPool;if("cname"in options)cname=options.cname;if("ali"in options)ali=options.ali;if("badQuestion"in options)badQuestion=options.badQuestion;if("failRange"in options)failRange=options.failRange;},count:()=>poolCount,rangeCount:()=>rangeCount };
}
const http=(host,v4=["104.16.1.1"],v6=["2606:4700::1"],port=443)=>({hostname:host,destPort:port,protocol:"HTTPS",dnsResult:{v4Addresses:v4,v6Addresses:v6}});
test("CF dual-stack is rewritten, non-CF preferred addresses rejected; direct is scoped to exact answer",async()=>{const f=fixture();assert.deepEqual(await f.run("test.example"),{addresses:["104.16.1.1","2606:4700::1"],ttl:60});assert.deepEqual(await f.run("test.example",DEFAULT,http("test.example")),{matched:true});assert.deepEqual(await f.run("wrong.example",DEFAULT,http("wrong.example")),{matched:false});assert.deepEqual(await f.run("test.example",DEFAULT,http("test.example",["104.16.9.1"])),{matched:false});assert.deepEqual(await f.run("test.example",DEFAULT,http("test.example",["104.16.1.1"],[],22)),{matched:false});});
test("unrelated or mixed DNS answers default to normal resolver",async()=>{const f=fixture();f.change({a:["192.0.2.1"],aaaa:[]});assert.deepEqual(await f.run("other.example"),{});f.change({a:["104.16.8.1","192.0.2.1"]});assert.deepEqual(await f.run("mixed.example"),{});assert.equal(f.count(),0)});
test("dualstack with only preferred IPv4 preserves original IPv6",async()=>{const f=fixture();f.change({preferred:"104.16.1.1"});assert.deepEqual(await f.run("dual.example"),{addresses:["104.16.1.1","2606:4700::99"],ttl:60})});
test("IPv6 canonicalization and CNAME TTL",async()=>{const f=fixture();f.change({a:[],aaaa:["2606:4700:0:0:0:0:0:99"],cname:true});assert.deepEqual(await f.run("alias.example"),{addresses:["2606:4700::1"],ttl:30})});
test("CIDR boundary outside official list is ignored",async()=>{const f=fixture();f.change({a:["104.24.0.1"],aaaa:[]});assert.deepEqual(await f.run("outside.example"),{})});
test("unreachable upstream, DNS error, unknown candidates, and no configuration all fall back",async()=>{const f=fixture();f.change({failType:28});assert.deepEqual(await f.run("down.example"),{});f.change({failType:0,status:3});assert.deepEqual(await f.run("nx.example"),{});f.change({status:0,preferred:"192.0.2.1\nnot-an-ip"});assert.deepEqual(await f.run("bad-pool.example"),{});assert.deepEqual(await f.run("empty.example","https://resolver.example/dns-query|||private.example|true"),{})});
test("local and upstream/subscribe/range endpoints bypass detection",async()=>{const f=fixture();for(const h of ["nas","host.local","private.example","host.private.example","machine.ts.net","resolver.example","pool.example","api.cloudflare.com"]) assert.deepEqual(await f.run(h),{});assert.equal(f.requests.length,0)});
test("dynamic list cache refreshes after expiry, failure uses untouched DNS",async()=>{const f=fixture();await f.run("first.example");f.change({preferred:"104.16.2.2\n2606:4700::2"});assert.deepEqual((await f.run("second.example")).addresses,["104.16.1.1","2606:4700::1"]);assert.equal(f.count(),1);const k=[...f.cache.keys()].find(s=>s.includes(":pool:"));f.cache.set(k,JSON.stringify({until:0,values:["104.16.1.1"]}));assert.deepEqual((await f.run("third.example")).addresses,["104.16.2.2","2606:4700::2"]);assert.equal(f.count(),2);f.cache.set(k,JSON.stringify({until:0,values:[]}));f.change({failPool:true});assert.deepEqual(await f.run("down-pool.example"),{})});
test("explicit static fallback never uses an invalid dynamic IP",async()=>{const f=fixture();f.change({preferred:"192.0.2.1"});const r=await f.run("static.example","https://resolver.example/dns-query|https://pool.example/ips|104.16.3.3;2606:4700::3|private.example|true");assert.deepEqual(r.addresses,["104.16.3.3","2606:4700::3"])});
test("direct false or expired marks never force direct",async()=>{const f=fixture();const r=await f.run("exp.example");assert.ok(r.addresses.length);const k=[...f.cache.keys()].find(x=>x.endsWith(":marks"));const m=JSON.parse(f.cache.get(k));m["exp.example"].until=0;f.cache.set(k,JSON.stringify(m));assert.deepEqual(await f.run("exp.example",DEFAULT,http("exp.example")),{matched:false});const off=DEFAULT.replace("|true","|false");await f.run("off.example",off);assert.deepEqual(await f.run("off.example",off,http("off.example")),{matched:false})});

const ALI="https://dns.alidns.com/resolve|https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top50.txt|-|ts.net|false";
test("AliDNS single Question object and comma-separated default IP feed preserve IPv6",async()=>{const f=fixture();f.change({ali:true,preferred:"104.16.1.1,172.64.1.1,192.0.2.4"});assert.deepEqual(await f.run("test.example",ALI),{addresses:["104.16.1.1","172.64.1.1","2606:4700::99"],ttl:60});assert.ok(f.requests.includes("https://dns.alidns.com/resolve?name=test.example&type=A"));assert.ok(f.requests.includes("https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top50.txt"));f.change({badQuestion:true});assert.deepEqual(await f.run("invalid.example",ALI),{});});
test("default upstream and feed hosts are excluded; user can switch off the feed",async()=>{const f=fixture();for(const h of ["dns.alidns.com","raw.githubusercontent.com","machine.ts.net"])assert.deepEqual(await f.run(h,ALI),{});assert.equal(f.requests.length,0);assert.deepEqual(await f.run("test.example",ALI.replace("https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top50.txt","-")),{});assert.equal(f.requests.length,0);});

test("preferred pool stays cached for 24 hours; DNS answers still expire within 60 seconds",async()=>{const f=fixture(),start=Date.now();assert.equal((await f.run("first.example")).ttl,60);const k=[...f.cache.keys()].find(s=>s.includes(":pool:"));const record=JSON.parse(f.cache.get(k));assert.ok(record.until>=start+86400000&&record.until<=Date.now()+86400000);f.change({preferred:"104.16.2.2"});f.cache.set(k,JSON.stringify({...record,until:record.until-300000}));assert.equal((await f.run("five-minutes.example")).addresses[0],"104.16.1.1");assert.equal(f.count(),1);f.cache.set(k,JSON.stringify({...record,until:Date.now()-1}));assert.equal((await f.run("next-day.example")).addresses[0],"104.16.2.2");assert.equal(f.count(),2);});

test("official CIDR snapshot retries after five minutes, independently of 24-hour preferred cache",async()=>{const f=fixture();f.change({failRange:true});const start=Date.now();assert.ok((await f.run("range-fail.example")).addresses.length);const k=[...f.cache.keys()].find(x=>x.endsWith(":ranges"));const rec=JSON.parse(f.cache.get(k));assert.ok(rec.until>=start+300000&&rec.until<=Date.now()+300000);assert.equal(f.rangeCount(),1);f.change({failRange:false});await f.run("range-cache.example");assert.equal(f.rangeCount(),1);f.cache.set(k,JSON.stringify({...rec,until:Date.now()-1}));await f.run("range-retry.example");assert.equal(f.rangeCount(),2);assert.ok(JSON.parse(f.cache.get(k)).until>=start+86400000);assert.equal(f.count(),1);});


const SPEED=ALI.replace("|false","|false|true");
const panelRun=(f,args=SPEED,trigger="button")=>f.run(undefined,args,undefined,{type:"generic"},trigger,{purpose:"panel"});
test("Top50 annotated IP:443 feed preserves order, only official ranges and no DNS hot-path probe",async()=>{
  const f=fixture();f.change({ali:true,preferred:"# 50 best cf ips scanned at 2026-12-24 10:52\n172.64.144.64:443#SG 🇸🇬\n104.18.43.18:443#SG 🇸🇬\n192.0.2.4:443#US 🇺🇸\n104.16.1.1:8443#wrong"});
  const r=await f.run("test.example",SPEED);
  assert.deepEqual(r.addresses,["172.64.144.64","104.18.43.18","2606:4700::99"]);
  assert.equal(f.probeCalls.length,0);
});
test("Tap panel ranks measured 443 successes only and DNS uses the cached fastest candidates",async()=>{
  const f=fixture();f.change({ali:true,preferred:"104.16.1.1:443#SG\n172.64.1.1:443#JP\n104.16.2.2:443#US\n192.0.2.4:443",
    probeResults:{"104.16.1.1":{delay:35,status:400,server:"cloudflare"},"172.64.1.1":{delay:1,status:400,server:"cloudflare"},"104.16.2.2":{status:400,server:"other"}}});
  const panel=await panelRun(f);
  assert.match(panel.content,/可达 2\/3/);assert.match(panel.content,/1\. JP 172\.64\.1\.1/);
  assert.equal(f.probeCalls.length,3);
  for(const o of f.probeCalls) {
    assert.equal(o.policy,"DIRECT");assert.equal(o["auto-redirect"],false);assert.equal(o["auto-cookie"],false);
    assert.equal(o.insecure,undefined);assert.equal(o.headers.Host,"speed.cloudflare.com");
    assert.match(o.url,/^http:\/\/[^/]+:443\//);
  }
  assert.deepEqual((await f.run("test.example",SPEED)).addresses,["172.64.1.1","104.16.1.1","2606:4700::99"]);
  await panelRun(f,SPEED,"auto-interval");assert.equal(f.probeCalls.length,3);
  f.change({network:{wifi:{ssid:"test-two"}}});
  assert.deepEqual((await f.run("test.example",SPEED)).addresses,["104.16.1.1","172.64.1.1","104.16.2.2","2606:4700::99"]);
  assert.equal(f.probeCalls.length,3);
});
test("unreachable measured pool preserves original DNS; stale results are not used",async()=>{
  const f=fixture();f.change({ali:true,preferred:"104.16.1.1",probeResults:{"104.16.1.1":{error:true}}});
  assert.match((await panelRun(f)).content,/可达 0\/1/);
  assert.deepEqual(await f.run("test.example",SPEED),{});
  const k=[...f.cache.keys()].find(x=>x.includes(":speed:"));
  const rec=JSON.parse(f.cache.get(k));rec.until=0;f.cache.set(k,JSON.stringify(rec));
  assert.deepEqual((await f.run("test.example",SPEED)).addresses,["104.16.1.1","2606:4700::99"]);
  // Disabling speed ranking uses the original pool, and even a panel refresh sends no probe.
  assert.equal((await panelRun(f,ALI)).content,"本机测速已关闭");assert.equal(f.probeCalls.length,1);
});
test("daily cron probes at most 50 public candidates and never changes the 24-hour subscription cache",async()=>{
  const f=fixture();f.change({ali:true,preferred:Array.from({length:55},(_,i)=>"104.16.1."+(i+1)+":443#SG").join("\n")});
  assert.deepEqual(await f.run(undefined,SPEED,undefined,{type:"cron"}),{});
  assert.equal(f.probeCalls.length,50);assert.ok(f.maxInFlight()<=6);assert.equal(f.count(),1);
  await f.run("test.example",SPEED);
  assert.equal(f.probeCalls.length,50);assert.equal(f.count(),1);
});

test("all four modules use Cloudflare DoH and the Top50 default and separate DNS, panel and daily Cron",()=>{
  const files=["cf-preferred-dns.sgmodule","cf-preferred-dns-only.sgmodule","cf-preferred-dns.remote.sgmodule","cf-preferred-dns-only.remote.sgmodule"];
  for(const file of files) {
    const module=readFileSync(new URL("../"+file,import.meta.url),"utf8");
    assert.match(module,/upstream:https:\/\/cloudflare-dns\.com\/dns-query/);
    assert.match(module,/preferred_url:https:\/\/raw\.githubusercontent\.com\/LancelotRar\/best-cf-ips\/main\/best-cf-ip-scanned-top50\.txt/);
    assert.match(module,/latency_test:true/);
    assert.match(module,/cf-preferred-dns = type=dns,.*timeout=5/);
    assert.match(module,/cf-preferred-speed = type=generic,.*timeout=40/);
    assert.match(module,/cf-preferred-speed-daily = type=cron,cronexp="0 4 \* \* \*",.*timeout=40/);
    assert.match(module,/\[Panel\][\s\S]+script-name=cf-preferred-speed/);
    assert.doesNotMatch(module,/ipTop10\.html/);
  }
});

const FAST=ALI+"|false|fast";
test("fast module uses native DNS for a cold or expired subscription, no detector or metadata fetch",async()=>{
 const f=fixture();f.change({ali:true});assert.deepEqual(await f.run("cold.example",FAST),{});assert.equal(f.requests.length,0);
 await panelRun(f,FAST);const warmRequests=f.requests.length;assert.equal(f.count(),1);assert.equal(f.rangeCount(),1);
 assert.ok((await f.run("warm.example",FAST)).addresses.length);assert.equal(f.requests.length,warmRequests+2);
 const k=[...f.cache.keys()].find(x=>x.includes(":pool:"));f.cache.set(k,JSON.stringify({until:0,values:["104.16.1.1"]}));
 const before=f.requests.length;assert.deepEqual(await f.run("expired.example",FAST),{});assert.equal(f.requests.length,before);
});
test("a transport failure opens a network-scoped circuit across domains without extra lookup",async()=>{
 const f=fixture();f.change({ali:true});await panelRun(f,FAST);f.change({failType:28});assert.deepEqual(await f.run("down.example",FAST),{});
 const before=f.requests.length;for(const d of ["other.example","second.example","third.example"])assert.deepEqual(await f.run(d,FAST),{});assert.equal(f.requests.length,before);
 f.change({failType:0,network:{wifi:{ssid:"different"}}});assert.ok((await f.run("recovered.example",FAST)).addresses.length);assert.equal(f.requests.length,before+2);
});

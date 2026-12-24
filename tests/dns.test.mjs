import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { test } from "node:test";
const code=readFileSync(new URL("../cf-preferred-dns.js",import.meta.url),"utf8");
const RANGES={ipv4_cidrs:["104.16.0.0/13","172.64.0.0/13"],ipv6_cidrs:["2606:4700::/32"]};
const DEFAULT="https://resolver.example/dns-query|https://pool.example/ips||private.example|true";
function fixture() {
  const cache=new Map(), requests=[];
  let a=["104.16.8.1"], aaaa=["2606:4700::99"], preferred="104.16.1.1#fast\n[2606:4700::1]:443\n192.0.2.4\nnot-an-ip", failType=0, status=0, failPool=false, cname=false,poolCount=0,ali=false,badQuestion=false,failRange=false,rangeCount=0;
  function run(d, args=DEFAULT, req) {
    let calls=0;
    return new Promise((resolve,reject)=>{
      const http={get(o,cb){
        requests.push(o.url);
        if(o.url.includes("/client/v4/ips")) {rangeCount++;return failRange?cb(Error("unavailable")):cb(null,{status:200},JSON.stringify({success:true,result:RANGES}));}
        if(o.url==="https://pool.example/ips"||o.url==="https://ip.164746.xyz/ipTop10.html") {poolCount++;return failPool?cb(Error("unavailable")):cb(null,{status:200},preferred);}
        const type=o.url.endsWith("type=A")?1:28;
        if(type===failType) return cb(Error("timeout"));
        const answers=(type===1?a:aaaa).map(data=>({type,name:cname?"cdn.example.":d+".",data,TTL:120}));
        if(cname) answers.unshift({type:5,name:d+".",data:"cdn.example.",TTL:30});
        return cb(null,{status:200},JSON.stringify({Status:status,Question:ali?{name:badQuestion?"different.example.":d+".",type}:[{name:d+".",type}],Answer:answers}));
      }};
      try {
        new Function("$argument","$domain","$request","$httpClient","$persistentStore","$done",code)(args,d,req,http,
          {read:k=>cache.get(k),write:(v,k)=>{cache.set(k,v);return true;}},r=>{
            calls++; if(calls!==1) return reject(Error("done called repeatedly"));
            // Resolve on a subsequent microtask to also catch synchronous repeats.
            Promise.resolve().then(()=>{if(calls===1)resolve(JSON.parse(JSON.stringify(r)));else reject(Error("done called repeatedly"));});
          });
      } catch(e){reject(e);}
    });
  }
  return { run,cache,requests, change(options){if("a"in options)a=options.a;if("aaaa"in options)aaaa=options.aaaa;if("preferred"in options)preferred=options.preferred;if("failType"in options)failType=options.failType;if("status"in options)status=options.status;if("failPool"in options)failPool=options.failPool;if("cname"in options)cname=options.cname;if("ali"in options)ali=options.ali;if("badQuestion"in options)badQuestion=options.badQuestion;if("failRange"in options)failRange=options.failRange;},count:()=>poolCount,rangeCount:()=>rangeCount };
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

const ALI="https://dns.alidns.com/resolve|https://ip.164746.xyz/ipTop10.html|-|ts.net|false";
test("AliDNS single Question object and comma-separated default IP feed preserve IPv6",async()=>{const f=fixture();f.change({ali:true,preferred:"104.16.1.1,172.64.1.1,192.0.2.4"});assert.deepEqual(await f.run("test.example",ALI),{addresses:["104.16.1.1","172.64.1.1","2606:4700::99"],ttl:60});assert.ok(f.requests.includes("https://dns.alidns.com/resolve?name=test.example&type=A"));assert.ok(f.requests.includes("https://ip.164746.xyz/ipTop10.html"));f.change({badQuestion:true});assert.deepEqual(await f.run("invalid.example",ALI),{});});
test("default upstream and feed hosts are excluded; user can switch off the feed",async()=>{const f=fixture();for(const h of ["dns.alidns.com","ip.164746.xyz","machine.ts.net"])assert.deepEqual(await f.run(h,ALI),{});assert.equal(f.requests.length,0);assert.deepEqual(await f.run("test.example",ALI.replace("https://ip.164746.xyz/ipTop10.html","-")),{});assert.equal(f.requests.length,0);});

test("preferred pool stays cached for 24 hours; DNS answers still expire within 60 seconds",async()=>{const f=fixture(),start=Date.now();assert.equal((await f.run("first.example")).ttl,60);const k=[...f.cache.keys()].find(s=>s.includes(":pool:"));const record=JSON.parse(f.cache.get(k));assert.ok(record.until>=start+86400000&&record.until<=Date.now()+86400000);f.change({preferred:"104.16.2.2"});f.cache.set(k,JSON.stringify({...record,until:record.until-300000}));assert.equal((await f.run("five-minutes.example")).addresses[0],"104.16.1.1");assert.equal(f.count(),1);f.cache.set(k,JSON.stringify({...record,until:Date.now()-1}));assert.equal((await f.run("next-day.example")).addresses[0],"104.16.2.2");assert.equal(f.count(),2);});

test("official CIDR snapshot retries after five minutes, independently of 24-hour preferred cache",async()=>{const f=fixture();f.change({failRange:true});const start=Date.now();assert.ok((await f.run("range-fail.example")).addresses.length);const k=[...f.cache.keys()].find(x=>x.endsWith(":ranges"));const rec=JSON.parse(f.cache.get(k));assert.ok(rec.until>=start+300000&&rec.until<=Date.now()+300000);assert.equal(f.rangeCount(),1);f.change({failRange:false});await f.run("range-cache.example");assert.equal(f.rangeCount(),1);f.cache.set(k,JSON.stringify({...rec,until:Date.now()-1}));await f.run("range-retry.example");assert.equal(f.rangeCount(),2);assert.ok(JSON.parse(f.cache.get(k)).until>=start+86400000);assert.equal(f.count(),1);});

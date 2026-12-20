import test from "node:test";
import assert from "node:assert/strict";
import {incident,decimal,parseLocal,warning} from "../app/evidence/incident.ts";

const id=(n,size=64)=>"0x"+n.toString(16).padStart(size,"0");
const a=id(1,40),b=id(2,40),c=id(3,40),token=id(4,40);
const method="Synthetic allocation control";
const movement=(block,from,to,raw)=>({
  tx:id(block),block,index:0,kind:"outer",location:"outer",from,to,asset:"ETH",raw,ok:true
});
function seed(origin,raw){
  return {origin,credit:{...movement(origin,a,b,raw),creditProof:{
    blockHash:id(101+origin),rpcLocation:"outer",indexLocation:"outer",
    source:"https://example.org/reference",support:"published transaction"
  }},feeBasis:"0"};
}
function fixture(){
  const credits=[seed(1,6),seed(2,5)];
  const movements=[6,4].map((n,i)=>({...movement(3,b,c,10),amount:n,basis:n,basisAsset:"ETH",hop:1,origin:i+1,
    confidence:"Confirmed",sources:{dRPC:"outer",SQD:"outer"}}));
  const edges=[{sender:b,receiver:c,asset:"ETH",total:10,count:1,hashes:[id(3)],first:id(3),last:id(3),
    confidence:"Confirmed",hops:[1]}];
  const endpoints=movements.map(m=>({address:c,asset:"ETH",raw:m.amount,basis:m.basis,basisAsset:"ETH",hop:1,origin:m.origin}));
  endpoints.push({address:b,asset:"ETH",raw:1,basis:1,basisAsset:"ETH",hop:0,origin:2});
  const originDetails=credits.map(s=>({endpoints:endpoints.filter(e=>e.origin===s.origin).map(e=>({
    ...e,ending:e.hop?"unresolved contract":"residual balance",label:null}))}));
  return {chainId:1,version:"incident-credits/1",notice:warning,attempts:5,scope:"Synthetic",method,
    issues:[],nodes:{},cutoff:9,credits,edges,endpoints,movements,originDetails,
    byAsset:{ETH:{principal:11,fees:"0",endpointBasis:11,labelledBasis:"0"}}};
}
function rejects(change){
  const v=fixture();
  change(v);
  assert.throws(()=>incident(v));
}

test("split capacity counts one payment and one hash",()=>{
  const r=incident(fixture());
  assert.deepEqual([r.payments,r.hashes,r.shared,r.confirmed],[1,1,1,1]);
  assert.equal(r.groups[0].total,BigInt(10));
  assert.deepEqual(r.groups[0].payments[0].parts.map(p=>p.amount),["6","4"]);
  assert.deepEqual(r.balances.map(e=>[e.reason,e.basis]),[["unresolved contract","10"],["residual balance","1"]]);
});
test("multiple original assets remain separate",()=>{
  const r=fixture(),s=seed(3,200);
  Object.assign(s.credit,{asset:token,kind:"log",location:"log:1"});
  Object.assign(s.credit.creditProof,{rpcLocation:"log:1",indexLocation:"log:1"});
  s.credit.tx=id(4);s.credit.block=4;
  const end={address:b,asset:token,basisAsset:token,basis:200,raw:200,origin:3,hop:0};
  r.credits.push(s);r.endpoints.push(end);r.originDetails.push({endpoints:[{...end,ending:"holding"}]});
  r.byAsset[token]={principal:200,endpointBasis:200,fees:0,labelledBasis:0};
  assert.deepEqual(incident(r).assets.map(x=>x.principal),["11","200"]);
});
test("one fee charge stays separate",()=>{
  const r=fixture();r.credits[1].feeBasis=1;
  r.endpoints.pop();r.originDetails[1].endpoints.pop();
  Object.assign(r.byAsset.ETH,{fees:1,endpointBasis:10});
  assert.equal(incident(r).assets[0].fees,"1");
});
test("large integer and fractional display avoid floating point",()=>{
  assert.equal(decimal("123456789012345678901234567890",18),"123,456,789,012.34567890123456789");
  assert.equal(decimal("1/2",6),"0.0000005");
  assert.equal(decimal("1/3",0),"0.333333333333…");
  assert.throws(()=>decimal("1/0",1));assert.throws(()=>decimal("1",37));
});
test("untrusted object keys never participate",()=>{
  for(const key of ["__proto__","prototype","constructor"])assert.throws(()=>parseLocal('{"data":{"'+key+'":1}}'));
  rejects(r=>{r.credits[0].credit=Object.create(r.credits[0].credit);});
});
test("unknown versions, unsafe proof links and missing evidence are rejected",()=>{
  rejects(r=>r.version="anything");
  rejects(r=>r.chainId=1234);
  rejects(r=>r.credits[0].credit.creditProof.source="javascript:alert(0)");
  rejects(r=>r.credits[0].credit.creditProof.source="https://user@example.org/");
  rejects(r=>r.credits[0].credit.tx="https://example.org/");
  rejects(r=>r.movements[0].ok=false);
  rejects(r=>r.credits[1].credit.creditProof={});
  rejects(r=>r.movements[0].sources={SQD:"outer"});
});
test("inconsistent or fabricated links are rejected",()=>{
  rejects(r=>r.edges[0].receiver=a);
  rejects(r=>r.edges[0].hashes.push(id(4)));
  rejects(r=>r.edges[0].count=2);
  rejects(r=>r.edges[0].total=11);
  rejects(r=>r.edges.push(r.edges[0]));
  rejects(r=>r.movements[0].from=a);
  rejects(r=>r.movements[1].hop=2);
  rejects(r=>r.movements[1].location="outer:1");
  rejects(r=>r.movements[0].index=1);
});
test("failed conservation at seed, payment or endpoint",()=>{
  rejects(r=>r.credits[1].credit.tx=r.credits[0].credit.tx);
  rejects(r=>r.movements.forEach(m=>m.raw=9));
  rejects(r=>r.movements[0].basis=3);
  rejects(r=>r.byAsset.ETH.labelledBasis=7);
  rejects(r=>r.originDetails[0].endpoints[0].ending="mixer");
  rejects(r=>r.credits[0].feeBasis="1/2");
  rejects(r=>r.endpoints[0].raw=9);
  rejects(r=>r.byAsset.ETH.principal=Number.MAX_SAFE_INTEGER+1);
});
test("oversized arrays, unsafe precision and invalid ranks are rejected",()=>{
  rejects(r=>r.movements=Array(50001).fill(r.movements[0]));
  rejects(r=>r.credits=Array(2001).fill(r.credits[0]));
  rejects(r=>r.movements[0].raw="0".repeat(500));
  rejects(r=>r.movements[0].origin=0);
  rejects(r=>r.movements[0].block=10);
});
test("assets reconcile independently after a supported conversion",()=>{
  const r=fixture();
  for(const m of r.movements){
    Object.assign(m,{confidence:"Probable",swapOutput:token,swapRaw:m.amount*2,
      outputEvidence:{...movement(3,c,b,20),kind:"log",asset:token,location:"log:3"}});
    const e=r.endpoints[m.origin-1];
    Object.assign(e,{address:b,asset:token,raw:m.amount*2});
    Object.assign(r.originDetails[m.origin-1].endpoints[0],e,{ending:"holding"});
  }
  r.edges[0].confidence="Probable";
  assert.equal(incident(r).balances[0].basis,"10");
  r.movements[1].swapRaw=9;
  assert.throws(()=>incident(r));
});

test("derive labelled share and validate the pinned service citation",()=>{
  const r=fixture();
  const source="https://github.com/dawsbot/eth-labels/blob/"+"a".repeat(40)+"/data/csv/accounts.csv#L1";
  const label={category:"bridge",source};
  r.nodes[c]={label};
  for(const info of r.originDetails)Object.assign(info.endpoints[0],{label,ending:"bridge"});
  Object.assign(r.byAsset.ETH,{labelledBasis:10,labelledShare:"100%"});
  assert.equal(incident(r).assets[0].share,"90.90909");
  label.source="https://example.org/"+source;
  assert.throws(()=>incident(r));
});

test("large payments can be grouped without expanding their allocation rows in the UI",()=>{
  const r=fixture(), count=12000;
  r.credits.length=1;r.credits[0].credit.raw=count;r.cutoff=count+4;
  r.movements=Array.from({length:count},(_,i)=>({...r.movements[0],...movement(i+3,b,c,1),amount:1,basis:1}));
  const hashes=r.movements.map(m=>m.tx);
  Object.assign(r.edges[0],{hashes,count,total:count,last:hashes.at(-1)});
  r.endpoints=[{...r.endpoints[0],raw:count,basis:count}];
  r.originDetails=[{endpoints:[{...r.endpoints[0],ending:"holding"}]}];
  Object.assign(r.byAsset.ETH,{principal:count,endpointBasis:count});
  const result=incident(r);
  assert.equal(result.payments,count);
  assert.equal(result.groups.length,1);
});

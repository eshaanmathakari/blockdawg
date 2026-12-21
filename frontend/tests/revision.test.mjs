import test from "node:test";
import assert from "node:assert/strict";
import {revision,notice,maxRevision,demoNotice} from "../app/evidence/revision.ts";
import {createHash} from "node:crypto";
const pin=n=>String(n).repeat(64);
const tx=n=>"0x"+pin(n);
const stamp=n=>"2020-01-0"+n+"T00:00:00Z";
const payment=(index,block=3)=>({tx:tx(block),location:"log:"+index,block,raw:"12",allocated:"8",parts:2,
  confidence:"Probable",event:"match"});
function fixture(){
  const item=n=>({pin:pin(n),previous:n===1?null:pin(1),asOf:stamp(n+4),status:"reconciled",
    data:{block:n+2,through:stamp(n+2),sourceTime:stamp(3),asset:"0x"+"a".repeat(40),principal:"40",fees:"0",
      unresolved:"40",retained:"0",service:null,events:true,credits:2,evidence:pin(n+3),
      creditPin:pin(7),payments:[payment(1),payment(2)]}});
  return {version:"revision-view/1",chain:137,status:"reconciled",notice,basis:"retrieval",manifest:pin(3),
    early:item(1),update:item(2)};
}
function open(v,expected){
  const buf=new TextEncoder().encode(typeof v==="string"?v:JSON.stringify(v));
  return revision(buf.buffer,expected??createHash("sha256").update(buf).digest("hex"));
}
test("distinct equal logs, shared allocations, no extra payments",async()=>{
  const r=await open(fixture());
  assert.equal(r.difference.added.length,0);
  assert.equal(r.report.update.data.payments.length,2);
});
test("evidence changes and new payments measured independently",async()=>{
  const v=fixture();
  v.early.status="held";v.status="partial";
  v.early.data.payments[1].event="missing";
  v.update.data.payments.push(payment(3,4));
  const d=(await open(v)).difference;
  assert.equal(d.added.length,1);
  assert.equal(d.changed[0].payment.location,"log:2");
  assert.equal(d.changed[0].previous,"missing");
});
test("no eligible baseline is never zero",async()=>{
  const v=fixture();v.early.data=null;v.early.status="held";v.status="partial";
  assert.equal((await open(v)).difference,null);
});
test("reject bad or oversized files, wrong pins, duplicate and inherited fields",async()=>{
  await assert.rejects(open(fixture(),pin(8)));
  await assert.rejects(revision(new ArrayBuffer(maxRevision+1),pin(4)));
  const s=JSON.stringify(fixture());
  for(const k of ["chain","__proto__","constructor","prototype","path"])await assert.rejects(open('{"'+k+'":137,'+s.slice(1)));
  await assert.rejects(open(" { }"));
});
test("reject inconsistent time, lineage, unsupported states, identity and totals",async()=>{
  for(const change of [v=>v.update.previous=pin(9),v=>v.early.asOf=stamp(8),v=>v.update.data.sourceTime=stamp(7),
    v=>v.update.data.through="2020-02-31T00:00:00Z",v=>v.update.data.block=2,v=>v.chain=1,
    v=>v.update.data.creditPin=pin(1),v=>v.update.data.asset="https://example.org",
    v=>v.early.data.payments.reverse(),v=>v.update.data.payments.push(payment(2)),v=>v.update.data.payments.pop(),
    v=>v.update.data.payments.push(payment(8)),v=>v.update.data.payments[0].allocated="16",
    v=>v.update.data.payments[0].location="<b>",v=>v.update.data.payments[0].confidence="Possible",
    v=>v.update.data.payments[0].event="conflict",v=>v.early.data.unresolved=40,v=>v.early.data.fees="1",
    v=>v.update.data.payments[0].parts=0,v=>v.early.data.service="41",v=>v.early.data.retained="1",v=>v.early.status="held"]){
    const v=fixture();change(v);await assert.rejects(open(v),change.toString());
  }
});

test("synthetic comparisons require a distinct version and warning",async()=>{
  const demo={...fixture(),version:"synthetic-revision/1",notice:demoNotice+" "+notice};
  assert.equal((await open(demo)).report.version,"synthetic-revision/1");
  await assert.rejects(open({...demo,notice}));
  await assert.rejects(open({...demo,version:"revision-view/1"}));
  await assert.rejects(open({...demo,chain:1}));
  await assert.rejects(open({...demo,extra:true}));
  await assert.rejects(open(demo,pin(0)));
});

import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {continuationSummary,warning} from "../app/evidence/incident.ts";

const id=(i,n=40)=>"0x"+String(i).repeat(n);
const common={version:"continuation-summary/1",notice:warning,packetPin:"b".repeat(64),reportPin:"c".repeat(64)};
function sample(){
  const move=(n,raw)=>({tx:id(n,64),log:1,block:n,index:1,sender:id(n),recipient:id(n+1),raw});
  const credit={...move(2,"125"),assigned:"100",remaining:"0",tier:"Probable"};
  const payment={...move(3,"400"),allocated:"100",feeWei:"12",tier:"Confirmed",
    claims:[{tx:credit.tx,log:credit.log,amount:"100"}]};
  return {...common,status:"partial",reason:null,chainId:1,asset:id(8),cutoff:4,blockHash:id(4,64),
    timestamp:100,seedTier:"Confirmed",seed:move(1,"100"),terminalRaw:null,openingRaw:null,
    rootGross:"125",otherRaw:"25",reviewed:"100",observed:"400",allocated:"100",feesWei:"12",
    unextended:"0",branches:[{wallet:id(3),state:"checked",otherRaw:"500",excluded:[],
      credits:[credit],payments:[payment]}]};
}
function parse(value,pin){
  const bytes=new TextEncoder().encode(JSON.stringify(value));
  return continuationSummary(bytes.buffer,pin??createHash("sha256").update(bytes).digest("hex"));
}
test("direct movement tier cannot replace the original credit tier",async()=>{
  const {data}=await parse(sample());
  assert.equal(data.branches[0].credits[0].tier,"Probable");
  assert.equal(data.branches[0].payments[0].tier,"Confirmed");
  assert.equal(data.allocated,100n);
  assert.equal(data.observed,400n);
  assert.equal(data.fees,12n);
  assert.match(data.seed.href,/^https:\/\/etherscan\.io\/tx\/0x/);
});
test("missing and conflicting captures never show a numeric outcome",async()=>{
  for(const reason of ["missing","conflict"]){
    assert.equal((await parse({...common,status:"held",reason})).data,null);
  }
});
test("local checksum, chain, ordering, hold and arithmetic checks",async()=>{
  await assert.rejects(parse(sample(),"a".repeat(64)));
  for(const change of [
    s=>s.chainId=56,s=>s.cutoff=2,s=>s.branches[0].state="unsupported",
    s=>s.seed.tx="javascript:invalid",s=>s.terminalRaw="100",s=>s.openingRaw="0",
    s=>s.branches[0].payments[0].claims[0].amount="101",
    s=>s.branches.push(s.branches[0]),s=>s.branches[0].credits[0].remaining="1",
    s=>s.branches[0].payments[0].tx=s.seed.tx,s=>s.feesWei="13",s=>s.allocated="101"
  ]){
    const s=sample();change(s);
    await assert.rejects(parse(s));
  }
});
test("single index keeps observed transfers with no checked allocation",async()=>{
  const s={...sample(),chainId:56,status:"held",allocated:"0",unextended:"100"};
  const b=s.branches[0];
  b.state="single-index";
  b.credits[0].remaining="100";
  Object.assign(b.payments[0],{allocated:"0",claims:[]});
  const {data}=await parse(s);
  assert.equal(data.observed,400n);
  assert.equal(data.allocated,0n);
  assert.match(data.seed.href,/^https:\/\/bscscan\.com\/tx\/0x/);
});

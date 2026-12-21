import test from "node:test";
import assert from "node:assert/strict";
import {ledger} from "../app/evidence/ledger.ts";

function sample(){
  const count=(n=0)=>({matched:n,missing:0,conflicting:0,"not-checked":0});
  const wallet="0x"+"b".repeat(40);
  return {version:"ethereum-ledger/1",chainId:1,status:"partial",cutoff:50,providerIssues:0,
    counts:{balances:count(1),internal:count(),tokens:{...count(),"not-checked":1}},
    balances:[{wallet,state:"matched",firstBlock:5,opening:"1",externalNet:"9007199254740993",internalNet:"-2",
      fees:"1",closing:"9007199254740991",delta:"0"}],
    internal:[],tokens:[{tx:"0x"+"c".repeat(64),block:8,index:2,location:"log:0",asset:wallet,
      sender:wallet,receiver:"0x"+"d".repeat(40),raw:"1",state:"not-checked"}]};
}
test("exact wei and unreviewed event",()=>{
  const parsed=ledger(sample());
  assert.equal(parsed.status,"partial");
  assert.deepEqual(parsed.sections[2].counts,[0,0,0,1]);
});
test("conflict holds even with other unchecked events",()=>{
  const d=sample();
  Object.assign(d.balances[0],{closing:"9007199254740992",delta:"1",state:"conflicting"});
  Object.assign(d.counts.balances,{matched:0,conflicting:1});
  assert.throws(()=>ledger(d));
  d.status="held";
  assert.equal(ledger(d).status,"held");
});
test("no optimistic status, duplicate identity or malformed ledger",()=>{
  for(const change of [x=>x.chainId=137,x=>x.status="reconciled",x=>x.counts.balances.matched++,
    x=>x.tokens[0].location="https://example.invalid",x=>x.balances[0].closing="0",
    x=>x.tokens[0].block=51,x=>x.balances[0].state="closed",x=>x.tokens[0]=Object.create(x.tokens[0]),
    x=>{x.tokens.push({...x.tokens[0]}); x.counts.tokens["not-checked"]++;}]){
    const d=sample(); change(d);assert.throws(()=>ledger(d));
  }
});

import test from "node:test";
import assert from "node:assert/strict";
import {returnSummary,warning} from "../app/evidence/incident.ts";

const id=(i,n=40)=>"0x"+i.repeat(n);
const pin="a".repeat(64);
function fixture(){
  return {version:"return-summary/1",chainId:137,caseId:"example",asset:id("2"),notice:warning,
    inputPin:pin,sourcePin:pin,snapshotPin:pin,asOf:"2024-01-04T00:00:00Z",through:"2024-01-03T10:00:00Z",
    review:"partial",observation:"reconciled",block:13,state:"credited",principal:"100",fees:"2",
    service:"0",serviceAssessed:false,gross:"120",overage:"25",credited:"95",share:"95.00000%",remaining:"3",
    source:{destination:id("1"),citations:[{source:"https://example.org/report",reviewedAt:"2024-01-03T11:00:00Z",
      published:"2024-01-02",firstBlock:10,lastBlock:12}]},
    payments:[{tx:id("4",64),logIndex:0,to:id("1"),raw:"120",allocated:"95",confidence:"Probable",
      block:10,blockTime:"2024-01-02T01:00:00Z",evidence:"match",service:false}]};
}
async function read(d,override){
  const bytes=new TextEncoder().encode(JSON.stringify(d)).buffer;
  const digest=Buffer.from(await crypto.subtle.digest("SHA-256",bytes)).toString("hex");
  return returnSummary(bytes,override??digest);
}
test("recompute separate Polygon return amounts and verify external pin",async()=>{
  const d=fixture();
  assert.equal((await read(d)).share,"95.00000%");
  await assert.rejects(read(d,pin));
  d.source=null;d.sourcePin=null;d.state="unavailable";d.share=null;
  d.credited="0";d.gross=null;d.overage=null;d.remaining="98";
  assert.equal((await read(d)).state,"unavailable");
});
test("unsafe or inconsistent summaries are rejected even when re-pinned",async()=>{
  for(const change of [
    d=>d.chainId=1,d=>d.credited="120",d=>d.overage="24",d=>d.payments.push(d.payments[0]),
    d=>d.payments[0].service=true,d=>d.payments[0].evidence="missing",d=>d.review="held",
    d=>d.source.citations[0].published="2024-01-03",d=>d.source.citations[0].firstBlock=11,
    d=>d.source.citations[0].source="javascript:void(0)",d=>d.payments[0].tx="bad",
    d=>d.source.citations.push(d.source.citations[0]),d=>d.source.destination=id("3"),
    d=>d.constructor={},d=>d.payments[0].allocated="121",
  ]){const d=fixture(); change(d); await assert.rejects(read(d));}
});

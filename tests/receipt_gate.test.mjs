import test from 'node:test';
import assert from 'node:assert/strict';
import {assessReceipt,parseCanonicalReceipt} from '../lib/receipt_gate.mjs';
const h40='a'.repeat(40),h64='b'.repeat(64);
function valid(stage='reference-model') {
  const n=['reference-model','abi-link','atto-guest','simulator','physical-device'].indexOf(stage);
  const r={
    schema:'attolang.atto-xp.receipt/1',target:'ios-arm64',adapter:'uikit',stage,result:'PASS',
    source:{repo:'atto-xp/atto-xp-ios',head:h40,tree:h40,fixtureSha256:h64},
    execution:{runId:10,jobId:20,attempt:1,steps:['checkout','run'],conclusion:'success'},
    artifact:{sha256:h64,kind:[
      'host-reference','native-library','guest-executable',
      'simulator-session','physical-device-session'][n]},
    claims:{abiLinked:n>=1,guestCompiled:n>=2,guestExecuted:n>=2,
      targetExecuted:n>=3,hardwareExecuted:n>=4,negativeTestsPassed:true}
  };
  if(n>=2) r.compiler={backend:'llvm',sourceCommit:h40,binarySha256:h64};
  if(n>=3) r.device={kind:n===3?'simulator':'physical',
    identifier:'test-device',osVersion:'1'};
  return r;
}
const invalid=(edit,stage='reference-model')=>{
  const r=valid(stage);edit(r);
  assert.equal(assessReceipt(r).classification,'INVALID');
};
test('all five stage claims demand review, never automatic promotion',()=>{
  for(const stage of ['reference-model','abi-link','atto-guest','simulator','physical-device'])
    assert.equal(assessReceipt(valid(stage)).classification,'REVIEW_REQUIRED');
});
test('nonpass can never be promoted',()=>{
  assert.equal(assessReceipt({schema:'attolang.atto-xp.receipt/1',
    target:'ios-arm64',adapter:'uikit',stage:'atto-guest',
    result:'NOT_EXECUTED'}).classification,'NOT_PROMOTED');
});
test('canonical JSON round trip blocks duplicate and ambiguous keys',()=>{
  const raw=JSON.stringify(valid());
  assert.deepEqual(parseCanonicalReceipt(raw),valid());
  for(const bad of [
    '{"x":1,"x":2}', '{"outer":{"a":1,"a":2}}',
    raw+' ', ' '+raw, raw.replace('"attempt":1','"attempt":1,"attempt":1'),
  ]) assert.throws(()=>parseCanonicalReceipt(bad));
});
test('zero steps, duplicated steps, wrong run/attempt and wrong conclusion denied',()=>{
  invalid(r=>r.execution.steps=[]);
  invalid(r=>r.execution.steps=['checkout','checkout']);
  invalid(r=>r.execution.attempt=0);
  invalid(r=>r.execution.jobId='not-a-job');
  invalid(r=>r.execution.conclusion='failure');
});
test('wrong adapter, wrong repo, forged target and stage denied',()=>{
  invalid(r=>r.adapter='android-view');
  invalid(r=>r.source.repo='attacker/other');
  invalid(r=>r.target='unknown');
  invalid(r=>r.stage='production');
  invalid(r=>r.source.repo='atto-xp/atto-xp-conformance','abi-link');
});
test('compiler and guest proof are stage specific',()=>{
  invalid(r=>r.claims.guestExecuted=true);
  invalid(r=>r.claims.guestCompiled=false,'atto-guest');
  invalid(r=>r.compiler.binarySha256='bad','atto-guest');
  invalid(r=>r.compiler.backend='java','atto-guest');
});
test('simulator cannot impersonate physical hardware',()=>{
  invalid(r=>r.device.kind='simulator','physical-device');
  invalid(r=>r.claims.hardwareExecuted=true,'simulator');
  invalid(r=>r.claims.targetExecuted=false,'simulator');
});
test('unknown claims, missing hashes and accessor-based receipts denied',()=>{
  invalid(r=>r.extra=true);
  invalid(r=>r.source.head='0');
  const r=valid();let gets=0;
  Object.defineProperty(r,'target',{enumerable:true,get(){gets++;return 'ios-arm64';}});
  assert.equal(assessReceipt(r).classification,'INVALID');
  assert.equal(gets,0);
  assert.equal(assessReceipt(Object.create(valid())).classification,'INVALID');
});
test('hostile trap objects cannot crash the verifier',()=>{
  const r=new Proxy(valid(),{getPrototypeOf(){throw Error('trap');}});
  assert.equal(assessReceipt(r).classification,'INVALID');
});

test('receipt result/stage accessors never execute during schema selection',()=>{
  for(const key of ['result','stage']) {
    const r=valid();let invoked=0;
    Object.defineProperty(r,key,{enumerable:true,
      get(){invoked++;return key==='result'?'PASS':'reference-model';}});
    assert.equal(assessReceipt(r).classification,'INVALID');
    assert.equal(invoked,0);
  }
});

test('accessor or sparse step arrays never execute untrusted getters',()=>{
  const r=valid();let invoked=0;
  Object.defineProperty(r.execution.steps,0,{
    enumerable:true, configurable:true, get(){invoked++;return 'checkout';}
  });
  assert.equal(assessReceipt(r).classification,'INVALID');
  assert.equal(invoked,0);
  const sparse=valid();delete sparse.execution.steps[0];
  assert.equal(assessReceipt(sparse).classification,'INVALID');
  const extra=valid();extra.execution.steps.extra='x';
  assert.equal(assessReceipt(extra).classification,'INVALID');
});

test('higher stages cannot disguise host reference bytes as guest/device artifact',()=>{
  invalid(r=>r.artifact.kind='host-reference','abi-link');
  invalid(r=>r.artifact.kind='host-reference','atto-guest');
  invalid(r=>r.artifact.kind='host-reference','simulator');
  invalid(r=>r.artifact.kind='simulator-session','physical-device');
  invalid(r=>r.artifact.kind='native-library','physical-device');
});

test('non-enumerable receipt fields and steps are rejected',()=>{
  const receipt=valid();
  Object.defineProperty(receipt,'claims',{value:receipt.claims,enumerable:false});
  assert.equal(assessReceipt(receipt).classification,'INVALID');
  const stepReceipt=valid();
  Object.defineProperty(stepReceipt.execution.steps,0,{
    value:'checkout',enumerable:false,writable:true,configurable:true});
  assert.equal(assessReceipt(stepReceipt).classification,'INVALID');
});

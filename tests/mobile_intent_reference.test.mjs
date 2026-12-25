import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {assessMobileIntent} from '../lib/mobile_intent_reference.mjs';
const contract = JSON.parse(readFileSync(new URL('../contracts/mobile-intent-negatives-v1.json',import.meta.url)));

test('mobile negative contract includes mandatory revocation, thread and lifetime gates',()=>{
  assert.equal(contract.evidence,'HOST_REFERENCE_ONLY');
  const ids=new Set(contract.cases.map(c=>c.id));
  for(const id of ['off-main-thread','foreign-actor','stale-generation','backgrounded',
     'destroyed','permission-revoked-after-queue','missing-signed-entitlement',
     'actor-grant-revoked','replayed-revision','oversize-batch'])
     assert.ok(ids.has(id),id);
  for(const fixture of contract.cases){
    const intent={...contract.fixture.intent,...(fixture.intent||{})};
    const host={...contract.fixture.host,...(fixture.host||{})};
    assert.equal(assessMobileIntent(intent,host),fixture.expected,fixture.id);
  }
});

test('pointer-like and callable actor payloads cannot reach the value-only ingress',()=>{
  const baseline=structuredClone(contract.fixture.intent);
  const host=contract.fixture.host;
  assert.equal(assessMobileIntent({...baseline,nativeView:123},host),'INVALID');
  assert.equal(assessMobileIntent({...baseline,callback:()=>{}},host),'INVALID');
  assert.equal(assessMobileIntent({...baseline,owner:'3'},host),'INVALID');
  assert.equal(assessMobileIntent({...baseline,owner:Number.MAX_SAFE_INTEGER+1},host),'INVALID');
  assert.equal(assessMobileIntent(Object.create(null),host),'INVALID');
});

test('host authorization and lifecycle flags require explicit boolean data',()=>{
  const {intent,host}=contract.fixture;
  const flags=['onUIThread','alive','foreground','osPermission','entitlement','actorGrant'];
  for(const flag of flags){
    for(const value of ['false',1,null,{},undefined]){
      assert.equal(assessMobileIntent(intent,{...host,[flag]:value}),'INVALID',flag);
    }
    const missing={...host};
    delete missing[flag];
    assert.equal(assessMobileIntent(intent,missing),'INVALID',flag);
    const accessor={...host};
    Object.defineProperty(accessor,flag,{get(){throw new Error('getter evaluated');}});
    assert.equal(assessMobileIntent(intent,accessor),'INVALID',flag);
  }
});

test('reference denies proxies, host accessors and hidden or extra keys',()=>{
  const {intent,host}=contract.fixture;
  let traps=0;
  const trap={get(){traps++;throw Error('get trap');},
    getPrototypeOf(){traps++;throw Error('prototype trap');},
    ownKeys(){traps++;throw Error('ownKeys trap');},
    getOwnPropertyDescriptor(){traps++;throw Error('descriptor trap');}};
  assert.equal(assessMobileIntent(new Proxy(intent,trap),host),'INVALID');
  assert.equal(assessMobileIntent(intent,new Proxy(host,trap)),'INVALID');
  assert.equal(traps,0);
  let called=0;const accessor={...host};
  Object.defineProperty(accessor,'app',{enumerable:true,get(){called++;return 1;}});
  assert.equal(assessMobileIntent(intent,accessor),'INVALID');
  assert.equal(called,0);
  assert.equal(assessMobileIntent({...intent,[Symbol('hidden')]:1},host),'INVALID');
  assert.equal(assessMobileIntent(intent,{...host,extra:true}),'INVALID');
  assert.equal(assessMobileIntent(intent,{...host,app:'1'}),'INVALID');
});

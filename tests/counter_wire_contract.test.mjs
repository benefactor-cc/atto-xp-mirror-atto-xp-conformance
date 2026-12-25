import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {evaluateCounterWire,encodeDeclaredOps} from '../lib/counter_wire_contract.mjs';
const data=JSON.parse(readFileSync(new URL('../contracts/counter-wire-v1.json',import.meta.url),'utf8'));
test('versioned native wire contract has explicit bounded schema',()=>{
 assert.equal(data.schema,'attolang.attoxp.counter-wire/1');
 assert.equal(data.widthBytes,5);
 assert.equal(data.maxOperations,256);
 assert.equal(data.counterMin,-1000000);
 assert.equal(data.counterMax,1000000);
 const ids=new Set(data.cases.map(c=>c.id));
 assert.equal(ids.size,data.cases.length);
 assert.ok(data.cases.length>=8);
});
for(const scenario of data.cases){
 test('independent native wire oracle: '+scenario.id,()=>{
   const bytes=encodeDeclaredOps(scenario.ops);
   if(Object.hasOwn(scenario,'expected')){
     assert.equal(evaluateCounterWire(bytes),scenario.expected);
   } else {
     assert.throws(()=>evaluateCounterWire(bytes),
       e=>e.message.includes(scenario.error));
   }
 });
}
test('exact 42 bytes and truncated/oversized wire must reject',()=>{
 assert.deepEqual([...encodeDeclaredOps([[1,40],[1,2]])],
   [1,40,0,0,0,1,2,0,0,0]);
 for(const bytes of [new Uint8Array(0),new Uint8Array(6),
   new Uint8Array(1285)]){
   assert.throws(()=>evaluateCounterWire(bytes),/wire shape/);
 }
});

test('wire oracle rejects proxy, accessor, subclass and extended containers',()=>{
  let traps=0;
  const trap={get(){traps++;throw Error('get trap');},
    getPrototypeOf(){traps++;throw Error('prototype trap');},
    ownKeys(){traps++;throw Error('ownKeys trap');}};
  assert.throws(()=>evaluateCounterWire(new Proxy(encodeDeclaredOps([[1,1]]),trap)),
    /wire shape/);
  assert.throws(()=>evaluateCounterWire([1,0,0,0,0]),/wire shape/);
  class Bytes extends Uint8Array {}
  assert.throws(()=>evaluateCounterWire(new Bytes(encodeDeclaredOps([[1,1]]))),
    /wire shape/);
  let called=0;const shadow=encodeDeclaredOps([[1,1]]);
  Object.defineProperty(shadow,'byteLength',{enumerable:false,configurable:true,
    get(){called++;return 5;}});
  assert.throws(()=>evaluateCounterWire(shadow),/wire shape/);
  assert.equal(called,0);
  assert.equal(traps,0);
  assert.throws(()=>encodeDeclaredOps(new Proxy([[1,1]],trap)),/ops quota/);
  assert.throws(()=>encodeDeclaredOps([new Proxy([1,1],trap)]),
    /invalid declared op/);
  const accessor=[[1,1]];
  Object.defineProperty(accessor[0],0,{enumerable:true,configurable:true,
    get(){called++;return 1;}});
  assert.throws(()=>encodeDeclaredOps(accessor),/invalid declared op/);
  assert.equal(called,0);
  const extended=[[1,1]];extended[0].extra=true;
  assert.throws(()=>encodeDeclaredOps(extended),/invalid declared op/);
  const hidden=[[1,1]];hidden[Symbol('hidden')]=true;
  assert.throws(()=>encodeDeclaredOps(hidden),/ops quota/);
});

test('variadic entry containers reject non-enumerable cells without executing getters',()=>{
  const hidden=[[1,1]];
  Object.defineProperty(hidden,0,{value:hidden[0],enumerable:false,
    writable:true,configurable:true});
  assert.throws(()=>encodeDeclaredOps(hidden),/ops quota|invalid declared op/);
  const tuple=[1,1];
  Object.defineProperty(tuple,0,{value:1,enumerable:false,writable:true,configurable:true});
  assert.throws(()=>encodeDeclaredOps([tuple]),/invalid declared op/);
  const bytes=encodeDeclaredOps([[1,1]]);
  assert.equal(evaluateCounterWire(bytes),1);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import {admitQueuedEvent} from '../lib/event_admission.mjs';
const scene=()=>({app:1,scene:2,owner:3,generation:4,revision:0,
  alive:true,committing:false});
const event=()=>({app:1,scene:2,owner:3,generation:4,revision:0,
  uiThread:true,actorCapability:true});
test('event reference admits only a matching live host-owned revision',()=>{
  assert.equal(admitQueuedEvent(scene(),event()),'PREFLIGHT_ONLY');
  for(const [key,value,status] of [
    ['app',9,'STALE_OR_WRONG_OWNER'],
    ['scene',9,'STALE_OR_WRONG_OWNER'],
    ['owner',9,'STALE_OR_WRONG_OWNER'],
    ['generation',9,'STALE_OR_WRONG_OWNER'],
    ['revision',1,'REVISION'],
    ['uiThread',false,'WRONG_UI_THREAD'],
    ['actorCapability',false,'PERMISSION_DENIED']]) {
    assert.equal(admitQueuedEvent(scene(),{...event(),[key]:value}),status);
  }
  assert.equal(admitQueuedEvent({...scene(),alive:false},event()),
    'STALE_OR_WRONG_OWNER');
  assert.equal(admitQueuedEvent({...scene(),committing:true},event()),'REENTRANT');
});
test('event reference refuses accessors, spoofed fields and fractional ids',()=>{
  let called=0;
  const attack=event();
  Object.defineProperty(attack,'actorCapability',{enumerable:true,get(){
    called++;throw Error('attacker getter');
  }});
  assert.equal(admitQueuedEvent(scene(),attack),'INVALID');
  assert.equal(called,0);
  assert.equal(admitQueuedEvent(scene(),{...event(),extra:true}),'INVALID');
  assert.equal(admitQueuedEvent(scene(),{...event(),scene:1.5}),'INVALID');
  const withSymbol=event();withSymbol[Symbol('hidden')]=true;
  assert.equal(admitQueuedEvent(scene(),withSymbol),'INVALID');
});

test('admission refines independent status oracle over all 512 boolean cases',()=>{
  let cases=0;
  for(let mask=0;mask<512;mask++){
    const [thread,alive,app,sceneId,owner,generation,grant,clear,revision]=Array.from({length:9},(_,i)=>Boolean(mask&(1<<i)));
    const s={...scene(),alive,committing:!clear};
    const e={...event(),uiThread:thread,app:app?1:9,scene:sceneId?2:9,owner:owner?3:9,generation:generation?4:9,actorCapability:grant,revision:revision?0:1};
    const checks=[[thread,'WRONG_UI_THREAD'],[alive&&app&&sceneId&&owner&&generation,'STALE_OR_WRONG_OWNER'],[grant,'PERMISSION_DENIED'],[clear,'REENTRANT'],[revision,'REVISION']];
    const expected=checks.find(([ok])=>!ok)?.[1]??'PREFLIGHT_ONLY';
    assert.equal(admitQueuedEvent(s,e),expected,'case '+mask);
    cases++;
  }
  assert.equal(cases,512);
});

test('data-only admission rejects proxies without invoking traps',()=>{
  let invoked=0;
  const reject=()=>{invoked++;throw Error('unexpected proxy access');};
  const trap={get:reject,getPrototypeOf:reject,ownKeys:reject,getOwnPropertyDescriptor:reject};
  assert.equal(admitQueuedEvent(new Proxy(scene(),trap),event()),'INVALID');
  assert.equal(admitQueuedEvent(scene(),new Proxy(event(),trap)),'INVALID');
  assert.equal(invoked,0);
});

test('hidden event or scene fields are rejected',()=>{
  const scene={app:1,scene:2,owner:3,generation:4,revision:5,alive:true,committing:false};
  const event={app:1,scene:2,owner:3,generation:4,revision:5,uiThread:true,actorCapability:true};
  Object.defineProperty(scene,'app',{value:1,enumerable:false});
  assert.equal(admitQueuedEvent(scene,event),'INVALID');
  const scene2={app:1,scene:2,owner:3,generation:4,revision:5,alive:true,committing:false};
  Object.defineProperty(event,'actorCapability',{value:true,enumerable:false});
  assert.equal(admitQueuedEvent(scene2,event),'INVALID');
});

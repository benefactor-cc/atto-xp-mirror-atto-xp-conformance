import test from 'node:test';
import assert from 'node:assert/strict';
import {ActorTerminationReference} from '../lib/actor_termination.mjs';

const actor=(app=1,scene=2,id=3)=>({app,scene,actor:id});
const scene=(app=1,scene=2,owner=3)=>({
  app,scene,owner,generation:4,revision:0,alive:true,committing:false
});
const event=(app=1,scene=2,owner=3)=>({
  app,scene,owner,generation:4,revision:0,uiThread:true,
  actorCapability:true
});

test('supervisor termination BEFORE first handle denies fresh grants and queued events',()=>{
  const m=new ActorTerminationReference();
  assert.equal(m.terminate(actor()),'OK');
  assert.equal(m.terminate(actor()),'STALE');
  assert.equal(m.grant(actor()),'CLOSED');
  assert.equal(m.admitQueuedEvent(scene(),event()),'STALE_OR_WRONG_OWNER');
  assert.deepEqual(m.snapshot(),{
    sealed:false,terminatedActors:1,closedScenes:0
  });
  assert.equal(m.closeScene(1,2),'OK');
  assert.equal(m.closeScene(1,2),'CLOSED');
  assert.equal(m.grant(actor()),'CLOSED');
  assert.deepEqual(m.snapshot(),{
    sealed:false,terminatedActors:0,closedScenes:1
  });
});

test('termination isolates unrelated actors and scenes, including same numeric actor ID',()=>{
  const m=new ActorTerminationReference();
  assert.equal(m.grant(actor(1,2,3)),'OK');
  assert.equal(m.grant(actor(1,2,4)),'OK');
  assert.equal(m.grant(actor(1,5,3)),'OK');
  assert.equal(m.terminate(actor(1,2,3)),'OK');
  assert.equal(m.grant(actor(1,2,3)),'CLOSED');
  assert.equal(m.grant(actor(1,2,4)),'OK');
  assert.equal(m.grant(actor(1,5,3)),'OK');
  assert.equal(m.admitQueuedEvent(scene(1,2,3),event(1,2,3)),
    'STALE_OR_WRONG_OWNER');
  assert.equal(m.admitQueuedEvent(scene(1,2,4),event(1,2,4)),
    'PREFLIGHT_ONLY');
  assert.equal(m.admitQueuedEvent(scene(1,5,3),event(1,5,3)),
    'PREFLIGHT_ONLY');
  assert.equal(m.closeScene(1,2),'OK');
  assert.equal(m.admitQueuedEvent(scene(1,2,4),event(1,2,4)),
    'STALE_OR_WRONG_OWNER');
  assert.equal(m.admitQueuedEvent(scene(1,5,3),event(1,5,3)),
    'PREFLIGHT_ONLY');
});

test('bounded supervisor tombstones fail CLOSED, not open, at quota',()=>{
  const m=new ActorTerminationReference({maxActors:2});
  assert.equal(m.grant(actor(1,9,7)),'OK');
  assert.equal(m.terminate(actor(1,9,1)),'OK');
  assert.equal(m.terminate(actor(1,9,2)),'OK');
  assert.equal(m.terminate(actor(1,9,3)),'QUOTA');
  assert.equal(m.snapshot().sealed,true);
  assert.equal(m.grant(actor(1,9,7)),'CLOSED');
  assert.equal(m.admitQueuedEvent(scene(1,9,7),event(1,9,7)),
    'STALE_OR_WRONG_OWNER');
  assert.equal(m.terminate(actor(1,9,1)),'CLOSED');
  assert.equal(m.closeScene(1,9),'OK');
  assert.equal(m.snapshot().terminatedActors,0);
  // A terminally sealed table cannot be unsealed by scene reclamation.
  assert.equal(m.grant(actor(2,3,7)),'CLOSED');
});

test('scene closure reclaims bounded capacity while retaining the stronger scene fence',()=>{
  const m=new ActorTerminationReference({maxActors:2});
  assert.equal(m.terminate(actor(1,2,1)),'OK');
  assert.equal(m.terminate(actor(1,2,2)),'OK');
  assert.equal(m.closeScene(1,2),'OK');
  assert.equal(m.snapshot().terminatedActors,0);
  assert.equal(m.terminate(actor(1,2,1)),'CLOSED');
  assert.equal(m.terminate(actor(1,3,1)),'OK');
  assert.equal(m.terminate(actor(1,3,2)),'OK');
  assert.equal(m.snapshot().terminatedActors,2);
  assert.equal(m.snapshot().sealed,false);
});

test('closed-scene tombstone budget also fails closed',()=>{
  const m=new ActorTerminationReference({maxClosedScenes:1});
  assert.equal(m.terminate(actor(1,2,1)),'OK');
  assert.equal(m.closeScene(1,2),'OK');
  assert.equal(m.terminate(actor(1,3,1)),'OK');
  assert.equal(m.closeScene(1,3),'QUOTA');
  assert.equal(m.snapshot().sealed,true);
  assert.equal(m.grant(actor(1,4,2)),'CLOSED');
});

test('invalid principals and event accessors are rejected without running getters',()=>{
  const m=new ActorTerminationReference();
  assert.equal(m.terminate(actor(0,1,1)),'INVALID');
  assert.equal(m.grant({...actor(),extra:1}),'INVALID');
  let invoked=0;
  const forged=actor();
  Object.defineProperty(forged,'actor',{enumerable:true,get(){
    invoked++;throw new Error('untrusted getter');
  }});
  assert.equal(m.terminate(forged),'INVALID');
  assert.equal(invoked,0);
  assert.equal(m.closeScene(0,1),'INVALID');
  assert.equal(m.closeScene(99,99),'STALE');
  const badEvent=event();
  Object.defineProperty(badEvent,'actorCapability',{enumerable:true,get(){
    invoked++;return true;
  }});
  assert.equal(m.admitQueuedEvent(scene(),badEvent),'INVALID');
  assert.equal(invoked,0);
  assert.throws(()=>new ActorTerminationReference({maxActors:0}),RangeError);
  assert.throws(()=>new ActorTerminationReference({maxClosedScenes:65}),RangeError);
});

test('1024 deterministic grant/revoke/close traces never resurrect a terminated actor',()=>{
  const actions=['grant-actor','terminate-actor','grant-peer','close-scene'];
  for(let encoding=0;encoding<1024;encoding++) {
    const m=new ActorTerminationReference({maxActors:2});
    let x=encoding,terminated=false;
    for(let step=0;step<5;step++) {
      const action=actions[x%4];x=Math.floor(x/4);
      if(action==='grant-actor') {
        const granted=m.grant(actor());
        if(terminated) assert.equal(granted,'CLOSED');
      } else if(action==='terminate-actor') {
        if(m.terminate(actor())==='OK') terminated=true;
      } else if(action==='grant-peer') {
        const v=m.grant(actor(1,2,4));
        assert.ok(v==='OK'||v==='CLOSED');
      } else {
        const v=m.closeScene(1,2);
        assert.ok(['OK','CLOSED','STALE'].includes(v));
      }
      if(terminated) {
        assert.equal(m.grant(actor()),'CLOSED');
        assert.notEqual(m.admitQueuedEvent(scene(),event()),'PREFLIGHT_ONLY');
      }
    }
  }
});

test('principal and event proxies are rejected before reflective access',()=>{
  const m=new ActorTerminationReference();
  let invoked=0;
  const reject=()=>{invoked++;throw Error('unexpected proxy access');};
  const p=new Proxy(actor(),{get:reject,getPrototypeOf:reject,ownKeys:reject,getOwnPropertyDescriptor:reject});
  assert.equal(m.grant(p),'INVALID');
  assert.equal(m.terminate(p),'INVALID');
  const e=new Proxy(event(),{get:reject,getPrototypeOf:reject,ownKeys:reject});
  assert.equal(m.admitQueuedEvent(scene(),e),'INVALID');
  assert.equal(invoked,0);
  assert.deepEqual(m.snapshot(),{sealed:false,terminatedActors:0,closedScenes:0});
});

test('hidden principal fields and hostile constructor options are rejected',()=>{
  const ref=new ActorTerminationReference();
  const p={app:1,scene:2,actor:3};
  Object.defineProperty(p,'actor',{value:3,enumerable:false});
  assert.equal(ref.terminate(p),'INVALID');
  assert.equal(ref.grant(p),'INVALID');
  let called=0;
  assert.throws(()=>new ActorTerminationReference({
    get maxActors(){called++;return 8;}
  }),/invalid bounded reference capacity/);
  assert.equal(called,0);
  assert.throws(()=>new ActorTerminationReference(new Proxy({},{
    get(){called++;throw Error('trap');},
    getOwnPropertyDescriptor(){called++;throw Error('trap');},
    ownKeys(){called++;throw Error('trap');}
  })),/invalid bounded reference capacity/);
  assert.equal(called,0);
  assert.equal(new ActorTerminationReference({maxActors:8}).grant({app:1,scene:2,actor:3}),'OK');
});

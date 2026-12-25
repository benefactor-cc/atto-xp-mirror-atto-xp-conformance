import {types} from 'node:util';
/* Host-reference supervisor authority contract.
 * Deliberately NOT a native admission policy, compiler, sandbox or renderer.
 * Its statuses mirror the subset of Runtime #25's trusted supervisor API
 * relevant to queued UI events. All changes here are host-initiated. */
import {admitQueuedEvent} from './event_admission.mjs';

function validId(value) { return Number.isSafeInteger(value) && value > 0; }
function validPrincipal(p) {
  if(!p || typeof p!=='object' || types.isProxy(p) || Array.isArray(p) ||
     Object.getPrototypeOf(p)!==Object.prototype) return false;
  const desc=Object.getOwnPropertyDescriptors(p);
  const names=Reflect.ownKeys(desc);
  return names.length===3 && names.every(k=>typeof k==='string') &&
    ['app','scene','actor'].every(k=>
      Object.hasOwn(desc,k) && Object.hasOwn(desc[k],'value') &&
      desc[k].enumerable && validId(desc[k].value));
}
const sk=(a,s)=>a+':'+s;
const ak=p=>p.app+':'+p.scene+':'+p.actor;

export class ActorTerminationReference {
  #terminated=new Map();
  #knownScenes=new Set();
  #closedScenes=new Set();
  #sealed=false;
  #limit;
  #closeLimit;

  constructor(options={}) {
    if(!options || typeof options!=='object' || types.isProxy(options) ||
       Array.isArray(options) ||
       Object.getPrototypeOf(options)!==Object.prototype)
      throw new RangeError('invalid bounded reference capacity');
    const ds=Object.getOwnPropertyDescriptors(options);
    const names=Reflect.ownKeys(ds);
    if(names.some(name=>typeof name!=='string') || names.length>2 ||
       names.some(name=>name!=='maxActors' && name!=='maxClosedScenes') ||
       names.some(name=>!Object.hasOwn(ds[name],'value') ||
         !ds[name].enumerable))
      throw new RangeError('invalid bounded reference capacity');
    const maxActors=Object.hasOwn(ds,'maxActors')?ds.maxActors.value:128;
    const maxClosedScenes=Object.hasOwn(ds,'maxClosedScenes')?
      ds.maxClosedScenes.value:64;
    if(!validId(maxActors) || maxActors>128 ||
       !validId(maxClosedScenes) || maxClosedScenes>64)
      throw new RangeError('invalid bounded reference capacity');
    this.#limit=maxActors;
    this.#closeLimit=maxClosedScenes;
  }

  /* Record that the host could grant a handle to a live actor. This does
   * not model nonces, slot allocation, generations or pin tickets. */
  grant(principal) {
    if(!validPrincipal(principal)) return 'INVALID';
    const scene=sk(principal.app,principal.scene);
    if(this.#sealed || this.#closedScenes.has(scene) ||
       this.#terminated.has(ak(principal))) return 'CLOSED';
    this.#knownScenes.add(scene);
    return 'OK';
  }

  /* Called by a trusted supervisor only. Never expose this object to a
   * guest; a JS reference model cannot enforce native caller provenance. */
  terminate(principal) {
    if(!validPrincipal(principal)) return 'INVALID';
    const scene=sk(principal.app,principal.scene);
    if(this.#sealed || this.#closedScenes.has(scene)) return 'CLOSED';
    const key=ak(principal);
    if(this.#terminated.has(key)) return 'STALE';
    if(this.#terminated.size===this.#limit) {
      this.#sealed=true;
      return 'QUOTA';
    }
    this.#terminated.set(key,scene);
    this.#knownScenes.add(scene);
    return 'OK';
  }

  closeScene(app,scene) {
    if(!validId(app)||!validId(scene)) return 'INVALID';
    const key=sk(app,scene);
    if(this.#closedScenes.has(key)) return 'CLOSED';
    if(!this.#knownScenes.has(key)) return 'STALE';
    if(this.#closedScenes.size===this.#closeLimit) {
      this.#sealed=true;
      return 'QUOTA';
    }
    this.#closedScenes.add(key);
    for(const [actor,sceneKey] of this.#terminated) {
      if(sceneKey===key) this.#terminated.delete(actor);
    }
    return 'OK';
  }

  /* The preflight result is not a permission grant. Native adapters must
   * revalidate on their own UI thread immediately before delivery. */
  admitQueuedEvent(scene,event) {
    const admission=admitQueuedEvent(scene,event);
    if(admission!=='PREFLIGHT_ONLY') return admission;
    const key=sk(scene.app,scene.scene);
    if(this.#sealed || this.#closedScenes.has(key) ||
       this.#terminated.has(ak({
         app:scene.app,scene:scene.scene,actor:scene.owner
       }))) return 'STALE_OR_WRONG_OWNER';
    return admission;
  }

  snapshot() {
    return Object.freeze({
      sealed:this.#sealed, terminatedActors:this.#terminated.size,
      closedScenes:this.#closedScenes.size
    });
  }
}

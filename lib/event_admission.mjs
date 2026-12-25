import {types} from 'node:util';
/* Cross-target HOST reference for delivery-time queued event admission.
 * Not a native adapter, compiled AttoLang guest, or authorization source. */
function plain(value,keys) {
  if(!value || typeof value!=='object' || types.isProxy(value) || Array.isArray(value) ||
     Object.getPrototypeOf(value)!==Object.prototype) return false;
  const ds=Object.getOwnPropertyDescriptors(value);
  const names=Reflect.ownKeys(ds);
  return names.length===keys.length && names.every(name=>typeof name==='string') &&
    keys.every(key=>Object.hasOwn(ds,key) &&
      Object.hasOwn(ds[key],'value') && ds[key].enumerable);
}
const positive=x=>Number.isSafeInteger(x)&&x>0;
const revision=x=>Number.isSafeInteger(x)&&x>=0;
export function admitQueuedEvent(scene,event) {
  if(!plain(scene,['app','scene','owner','generation','revision','alive','committing']) ||
     !plain(event,['app','scene','owner','generation','revision','uiThread','actorCapability']))
    return 'INVALID';
  const s=scene,e=event;
  if(!positive(s.app)||!positive(s.scene)||!positive(s.owner)||
     !positive(s.generation)||!revision(s.revision)||
     typeof s.alive!=='boolean'||typeof s.committing!=='boolean'||
     !positive(e.app)||!positive(e.scene)||!positive(e.owner)||
     !positive(e.generation)||!revision(e.revision)||
     typeof e.uiThread!=='boolean'||typeof e.actorCapability!=='boolean')
    return 'INVALID';
  if(!e.uiThread) return 'WRONG_UI_THREAD';
  if(!s.alive || s.app!==e.app || s.scene!==e.scene ||
     s.owner!==e.owner || s.generation!==e.generation)
    return 'STALE_OR_WRONG_OWNER';
  if(!e.actorCapability) return 'PERMISSION_DENIED';
  if(s.committing) return 'REENTRANT';
  if(s.revision!==e.revision) return 'REVISION';
  return 'PREFLIGHT_ONLY';
}

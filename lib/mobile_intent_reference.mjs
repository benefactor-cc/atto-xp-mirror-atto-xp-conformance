/* Host REFERENCE oracle only. Does not authenticate actor identities or
 * prove Swift/Kotlin/C guest execution. No platform native APIs here. */
import {types} from 'node:util';
const INTENT_FIELDS=['app','scene','owner','generation','expectedRevision',
                     'encodedBytes','operations'];
const HOST_ID_FIELDS=['app','scene','owner','generation','revision'];
const HOST_FLAGS=['onUIThread','alive','foreground','osPermission',
                  'entitlement','actorGrant'];
const HOST_FIELDS=[...HOST_ID_FIELDS,...HOST_FLAGS];

/* Snapshot exact own data fields once. Proxy traps and accessors are never
 * invoked, and extra/symbol keys cannot ride along on a trusted host record. */
function snapshot(value,fields){
  if(!value || typeof value!=='object' || types.isProxy(value) ||
     Array.isArray(value) || Object.getPrototypeOf(value)!==Object.prototype)
    return null;
  const descriptors=Object.getOwnPropertyDescriptors(value);
  const names=Reflect.ownKeys(descriptors);
  if(names.some(name=>typeof name!=='string') ||
     names.length!==fields.length ||
     fields.some(field=>!Object.hasOwn(descriptors,field)))
    return null;
  const result=Object.create(null);
  for(const field of fields){
    const descriptor=descriptors[field];
    if(!descriptor || !Object.hasOwn(descriptor,'value') ||
       !descriptor.enumerable) return null;
    result[field]=descriptor.value;
  }
  return result;
}

export function assessMobileIntent(intent, host) {
  const i=snapshot(intent,INTENT_FIELDS);
  const h=snapshot(host,HOST_FIELDS);
  if(!i||!h) return 'INVALID';
  if(INTENT_FIELDS.some(k=>!Number.isSafeInteger(i[k]) || i[k] < 0))
    return 'INVALID';
  // The host snapshot is trusted only after validating its explicit data shape.
  // In particular, truthy strings, numbers and accessor properties are not flags.
  if(HOST_FLAGS.some(k=>typeof h[k]!=='boolean')) return 'INVALID';
  if(HOST_ID_FIELDS.some(k=>!Number.isSafeInteger(h[k]) || h[k] < 0))
    return 'INVALID';
  if (!(i.app && i.scene && i.owner && i.generation))
    return 'INVALID';
  if (!h.onUIThread) return 'WRONG_THREAD';
  if (i.app !== h.app || i.scene !== h.scene ||
      i.owner !== h.owner || i.generation !== h.generation)
    return 'STALE_OWNER';
  if (!h.alive || !h.foreground) return 'INACTIVE';
  if (!h.osPermission || !h.entitlement || !h.actorGrant)
    return 'PERMISSION_DENIED';
  if (!i.encodedBytes || i.encodedBytes > 65536 ||
      !i.operations || i.operations > 256)
    return 'QUOTA';
  if (i.expectedRevision !== h.revision)
    return 'STALE_REVISION';
  return 'ADMISSIBLE'; // UI-thread preflight, NOT proof of mutation
}

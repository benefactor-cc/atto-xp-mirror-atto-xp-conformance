/* Independent fixture-byte identity. Does not authenticate Actions runs. */
import {types} from 'node:util';
import {createHash,timingSafeEqual} from 'node:crypto';
const sha=/^[0-9a-f]{64}$/;
const VIEW_PROTOTYPES=new Set([Buffer.prototype,Uint8Array.prototype]);
const INDEX=/^(0|[1-9][0-9]*)$/;
function ownedBytes(bytes){
  if(types.isProxy(bytes)||!ArrayBuffer.isView(bytes)||
     !VIEW_PROTOTYPES.has(Object.getPrototypeOf(bytes))) return null;
  const descriptors=Object.getOwnPropertyDescriptors(bytes);
  const names=Reflect.ownKeys(descriptors);
  const length=names.length;
  if(length===0||length>65536||
     names.some(name=>typeof name!=='string'||
       !INDEX.test(name)||Number(name)>=length)) return null;
  for(let i=0;i<length;i++){
    const cell=descriptors[i];
    if(!cell||!Object.hasOwn(cell,'value')||!cell.enumerable)return null;
  }
  const owned=Buffer.alloc(length);
  owned.set(new Uint8Array(bytes.buffer,bytes.byteOffset,length));
  return owned;
}
export function verifyFixtureBytes(bytes,expectedSha256) {
  const owned=ownedBytes(bytes);
  if (!owned ||
      typeof expectedSha256!=='string' || !sha.test(expectedSha256))
    return Object.freeze({classification:'INVALID'});
  const digest=createHash('sha256').update(owned).digest();
  const expected=Buffer.from(expectedSha256,'hex');
  return Object.freeze({classification:timingSafeEqual(digest,expected) ?
    'FIXTURE_BYTES_MATCH_UNAUTHENTICATED' : 'FIXTURE_DIGEST_MISMATCH'});
}

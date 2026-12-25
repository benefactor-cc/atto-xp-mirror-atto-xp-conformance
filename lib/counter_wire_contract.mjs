/* Executable independent decoder of exact five-byte native counter wire.
 * This is a contract oracle, not oreslang-llvmc or the AttoXP native runtime. */
import {types} from 'node:util';
const VIEW_PROTOTYPES=new Set([Buffer.prototype,Uint8Array.prototype]);
const INDEX=/^(0|[1-9][0-9]*)$/;
function byteViewLength(bytes,message){
  if(types.isProxy(bytes)||!ArrayBuffer.isView(bytes)||
     !VIEW_PROTOTYPES.has(Object.getPrototypeOf(bytes)))
    throw new TypeError(message);
  const descriptors=Object.getOwnPropertyDescriptors(bytes);
  const names=Reflect.ownKeys(descriptors);
  const length=names.length;
  if(length===0||
     names.some(name=>typeof name!=='string'||
       !INDEX.test(name)||Number(name)>=length))
    throw new TypeError(message);
  for(let i=0;i<length;i++){
    const cell=descriptors[i];
    if(!cell||!Object.hasOwn(cell,'value')||!cell.enumerable)
      throw new TypeError(message);
  }
  return length;
}
function denseTuple(item){
  if(types.isProxy(item)||!Array.isArray(item)||
     Object.getPrototypeOf(item)!==Array.prototype||item.length!==2)
    throw new TypeError('invalid declared op');
  const descriptors=Object.getOwnPropertyDescriptors(item);
  const names=Reflect.ownKeys(descriptors);
  if(names.some(name=>typeof name!=='string')||
     names.length!==3||
     !Object.hasOwn(descriptors,'length')||
     !Object.hasOwn(descriptors.length,'value')||
     !Object.hasOwn(descriptors,0)||!Object.hasOwn(descriptors[0],'value')||
     !descriptors[0].enumerable||
     !Object.hasOwn(descriptors,1)||!Object.hasOwn(descriptors[1],'value')||
     !descriptors[1].enumerable)
    throw new TypeError('invalid declared op');
  return [descriptors[0].value,descriptors[1].value];
}
export function evaluateCounterWire(bytes){
  const length=byteViewLength(bytes,'wire shape');
  if(length===0||length>1280||length%5!==0)
    throw new TypeError('wire shape');
  const owned=Buffer.alloc(length);
  owned.set(new Uint8Array(bytes.buffer,bytes.byteOffset,length));
  let count=0;
  for(let i=0;i<owned.length;i+=5){
    const op=owned[i],value=owned.readInt32LE(i+1);
    if(op===1)count+=value;
    else if(op===2)count=value;
    else if(op===3 && value===0)count=0;
    else throw new TypeError('invalid opcode');
    if(!Number.isSafeInteger(count) || count<-1000000 || count>1000000)
      throw new RangeError('counter quota');
  }
  return count;
}
export function encodeDeclaredOps(ops){
  if(types.isProxy(ops)||!Array.isArray(ops)||
     Object.getPrototypeOf(ops)!==Array.prototype||ops.length<1||ops.length>256)
    throw new TypeError('ops quota');
  const descriptors=Object.getOwnPropertyDescriptors(ops);
  const names=Reflect.ownKeys(descriptors);
  if(names.some(name=>typeof name!=='string')||
     names.length!==ops.length+1||
     !Object.hasOwn(descriptors,'length')||
     !Object.hasOwn(descriptors.length,'value'))
    throw new TypeError('ops quota');
  const out=Buffer.alloc(ops.length*5);
  for(let i=0;i<ops.length;i++){
    const cell=descriptors[i];
    if(!cell||!Object.hasOwn(cell,'value')||!cell.enumerable)
      throw new TypeError('invalid declared op');
    const [opcode,value]=denseTuple(cell.value);
    if(!Number.isSafeInteger(opcode) || opcode<0 || opcode>255 ||
       !Number.isSafeInteger(value) ||
       value<-2147483648 || value>2147483647)
      throw new TypeError('invalid declared op');
    out[i*5]=opcode;out.writeInt32LE(value,i*5+1);
  }
  return out;
}

// Finite reference model of a terminal conditional: sampled signed 4-bit inputs,
// return, explicit trap and checked addition. Not a production compiler proof.
import test from 'node:test';
function verifyTerminalBranch() {
 const values=[-8,-7,-1,0,1,6,7],ops=['return','trap','add'],domains=values.flatMap(v=>ops.map(op=>({op,v})));
 const run=(x,a)=>a.op==='trap'?{kind:'trap',trace:[a.v]}:a.op==='return'?{kind:'ok',value:a.v,trace:[a.v]}:x+a.v<-8||x+a.v>7?{kind:'trap',trace:[a.v]}:{kind:'ok',value:x+a.v,trace:[a.v]};
 const spec=(x,y,a,b)=>run(x,x===y?a:b);
 function lower(x,y,a,b,mutant){
   let cmp=x===y;if(mutant==='invert')cmp=!cmp;
   if(mutant==='eager'){
     const left=run(x,a),right=run(x,b),chosen=cmp?left:right;
     return {...chosen,trace:[...left.trace,...right.trace]};
   }
   if(mutant==='unchecked'){
     const arm=cmp?a:b;
     if(arm.op==='add')return {kind:'ok',value:((x+arm.v+8)&15)-8,trace:[arm.v]};
   }
   return run(x,cmp?a:b);
 }
 let count=0,success=0,traps=0;const witnesses={};
 for(const x of values)for(const y of values)for(const a of domains)for(const b of domains){
   const expected=spec(x,y,a,b),actual=lower(x,y,a,b,'');
   if(JSON.stringify(expected)!==JSON.stringify(actual))throw Error('refinement');
   count++;if(actual.kind==='ok')success++;else traps++;
   for(const name of ['invert','eager','unchecked'])if(!witnesses[name]){
     const mutant=lower(x,y,a,b,name);
     if(JSON.stringify(expected)!==JSON.stringify(mutant))witnesses[name]={x,y,a,b,expected,mutant};
   }
 }
 if(Object.keys(witnesses).length!==3||!success||!traps)throw Error('vacuous model');
 return {count,success,traps,witnesses};
}
test('terminal branch reference preserves selected result, trap and evaluation trace',()=>{console.log(JSON.stringify(verifyTerminalBranch()));});

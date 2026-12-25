/* Exact-shape, non-promoting AttoXP receipt check. Never authenticates Actions. */
import {types} from 'node:util';
const H40=/^[a-f0-9]{40}$/, H64=/^[a-f0-9]{64}$/;
const targets=Object.freeze({
  'ios-arm64':{adapter:'uikit',repo:'atto-xp/atto-xp-ios'},
  'android-arm64':{adapter:'android-view',repo:'atto-xp/atto-xp-android'},
});
const stages=['reference-model','abi-link','atto-guest','simulator','physical-device'];
const artifactKinds=[
  'host-reference','native-library','guest-executable',
  'simulator-session','physical-device-session'
];
const results=['PASS','FAIL','UNSUPPORTED','NOT_EXECUTED','INFRA_FAILED'];
function reject(why) { throw new TypeError(why); }
function exact(x,fields) {
  // Reject hostile and revoked proxies before getPrototypeOf/descriptor traps.
  if (!x || typeof x!=='object' || types.isProxy(x) || Array.isArray(x) ||
      Object.getPrototypeOf(x)!==Object.prototype) reject('non-object');
  const descriptors=Object.getOwnPropertyDescriptors(x);
  const actual=Reflect.ownKeys(descriptors);
  if(actual.length!==fields.length ||
     actual.some(name=>typeof name!=='string' || !fields.includes(name)))
    reject('unknown or missing fields');
  for(const name of actual){
    const descriptor=descriptors[name];
    if(!Object.hasOwn(descriptor,'value') || !descriptor.enumerable)
      reject('accessor or hidden field forbidden');
  }
}
function stepNames(steps) {
  if(types.isProxy(steps) || !Array.isArray(steps) ||
     Object.getPrototypeOf(steps)!==Array.prototype ||
     steps.length===0 || steps.length>80) reject('steps list invalid');
  const descriptors=Object.getOwnPropertyDescriptors(steps);
  const names=Reflect.ownKeys(descriptors);
  if(names.some(name=>typeof name!=='string') ||
     names.length!==steps.length+1 ||
     !Object.hasOwn(descriptors,'length') ||
     !Object.hasOwn(descriptors.length,'value') ||
     descriptors.length.value!==steps.length)
    reject('extra or sparse step properties');
  const values=[];
  for(let i=0;i<steps.length;i++){
    const entry=descriptors[i];
    if(!entry || !Object.hasOwn(entry,'value') || !entry.enumerable ||
       !text(entry.value)) reject('accessor, hidden entry or invalid step');
    values.push(entry.value);
  }
  if(new Set(values).size!==values.length) reject('repeated job step');
  return values;
}
const natural=x=>Number.isSafeInteger(x)&&x>0;
// Receipt text can surface in diagnostic tools; reject control and direction-override
// characters rather than allowing forged multiline or bidi-spoofed step names.
const text=x=>typeof x==='string'&&x.length>0&&x.length<=128&&
  !/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(x);
export function parseCanonicalReceipt(raw) {
  if(typeof raw!=='string' || !raw ||
     Buffer.byteLength(raw,'utf8')>16384) reject('invalid receipt size');
  const value=JSON.parse(raw);
  /* Canonical round-trip rejects duplicate object keys, whitespace, aliases
   * and alternate numeric spellings, including in nested objects. */
  if(JSON.stringify(value)!==raw) reject('ambiguous or noncanonical JSON');
  return value;
}
export function assessReceipt(receipt) {
  try { return inspect(receipt); }
  catch(error) {
    return Object.freeze({classification:'INVALID',reason:
      error instanceof Error ? error.message : 'unknown'});
  }
}
function inspect(r) {
  /* Disallow accessor execution even while selecting the schema shape. */
  if(!r || typeof r!=='object' || types.isProxy(r))
    reject('non-object receipt');
  const resultDesc=Object.getOwnPropertyDescriptor(r,'result');
  const stageDesc=Object.getOwnPropertyDescriptor(r,'stage');
  if(!resultDesc || !stageDesc ||
     !Object.hasOwn(resultDesc,'value') ||
     !Object.hasOwn(stageDesc,'value')) reject('accessor discriminator');
  const resultValue=resultDesc.value;
  const stageValue=stageDesc.value;
  exact(r,resultValue==='PASS'?
    ['schema','target','adapter','stage','result','source','execution','artifact','claims',
     ...(stages.indexOf(stageValue)>=2?['compiler']:[]),
     ...(stages.indexOf(stageValue)>=3?['device']:[])]:
    ['schema','target','adapter','stage','result']);
  if(r.schema!=='attolang.atto-xp.receipt/1') reject('wrong schema');
  if(!Object.hasOwn(targets,r.target)) reject('wrong target');
  if(r.adapter!==targets[r.target].adapter) reject('wrong adapter');
  const stageIndex=stages.indexOf(r.stage);
  if(stageIndex<0) reject('wrong stage');
  if(!results.includes(r.result)) reject('wrong result');
  if(r.result!=='PASS') return {classification:'NOT_PROMOTED',stage:r.stage,result:r.result};
  exact(r.source,['repo','head','tree','fixtureSha256']);
  if(r.source.repo!=='atto-xp/atto-xp-conformance' &&
     r.source.repo!==targets[r.target].repo) reject('wrong source repo');
  if(stageIndex>0 && r.source.repo!==targets[r.target].repo)
    reject('target stage requires target source repo');
  if(!H40.test(r.source.head) || !H40.test(r.source.tree) ||
     !H64.test(r.source.fixtureSha256)) reject('missing source digests');
  exact(r.execution,['runId','jobId','attempt','steps','conclusion']);
  if(!natural(r.execution.runId) || !natural(r.execution.jobId) ||
     !natural(r.execution.attempt) || r.execution.conclusion!=='success' ||
     !Array.isArray(r.execution.steps))
    reject('not an executed successful job');
  stepNames(r.execution.steps);
  exact(r.artifact,['sha256','kind']);
  if(!H64.test(r.artifact.sha256) ||
     r.artifact.kind!==artifactKinds[stageIndex])
    reject('artifact kind incompatible with evidence stage');
  exact(r.claims,['abiLinked','guestCompiled','guestExecuted','targetExecuted',
    'hardwareExecuted','negativeTestsPassed']);
  for(const [key,val] of Object.entries(r.claims)) {
    if(typeof val!=='boolean') reject('nonboolean claim '+key);
  }
  if(!r.claims.negativeTestsPassed) reject('missing security negatives');
  const required=[
    stageIndex>=1, stageIndex>=2, stageIndex>=2,
    stageIndex>=3, stageIndex>=4
  ];
  const keys=['abiLinked','guestCompiled','guestExecuted','targetExecuted','hardwareExecuted'];
  for(let i=0;i<keys.length;i++)
    if(r.claims[keys[i]]!==required[i]) reject('stage claim mismatch '+keys[i]);
  if(stageIndex>=2) {
    exact(r.compiler,['backend','sourceCommit','binarySha256']);
    if(r.compiler.backend!=='llvm' || !H40.test(r.compiler.sourceCommit) ||
       !H64.test(r.compiler.binarySha256)) reject('compiler provenance');
  }
  if(stageIndex>=3) {
    exact(r.device,['kind','identifier','osVersion']);
    if(r.device.kind!==(stageIndex===3?'simulator':'physical') ||
       !text(r.device.identifier) || !text(r.device.osVersion))
      reject('device stage confusion');
  }
  /* Even a structurally valid claim NEVER becomes an authenticated pass. */
  return Object.freeze({classification:'REVIEW_REQUIRED',stage:r.stage,result:r.result});
}

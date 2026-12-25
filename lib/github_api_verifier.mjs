/* Read-only GitHub Actions metadata verification. Never fabricates a PASS.
 * Only calls fixed repo-scoped GitHub API endpoints. Checks exact source tree,
 * completed run, exact attempt, completed job and non-skipped job steps.
 * Does NOT authenticate compiler artifacts, signatures or physical devices.
 */
import {types} from 'node:util';
import {assessReceipt} from './receipt_gate.mjs';
import {checkObservedEvidence} from './formal_evidence.mjs';

const H40=/^[0-9a-f]{40}$/;
const H64=/^[0-9a-f]{64}$/;
const repos=new Set(['atto-xp/atto-xp-conformance','atto-xp/atto-xp-ios',
  'atto-xp/atto-xp-android']);
const isPositiveInt=x=>Number.isSafeInteger(x)&&x>0;
const result=(classification,reason)=>Object.freeze({classification,reason});

function ownExact(value,keys){
  if(!value || typeof value!=='object' || types.isProxy(value) ||
      Array.isArray(value) || Object.getPrototypeOf(value)!==Object.prototype)
    return false;
  const props=Object.getOwnPropertyDescriptors(value);
  const names=Reflect.ownKeys(props);
  if(names.some(key=>typeof key!=='string')) return false;
  const actual=names.sort();
  const expected=[...keys].sort();
  return actual.length===expected.length &&
    actual.every((key,index)=>key===expected[index] &&
      Object.hasOwn(props[key],'value') && props[key].enumerable);
}

// Reject nested proxies without triggering their property or prototype hooks.
// Traverse only own DATA descriptors; bounded graphs keep hostile input finite.
function hasReceiptProxy(receipt) {
  const pending=[receipt],seen=new Set();
  while(pending.length){
    const value=pending.pop();
    if(!value || typeof value!=='object') continue;
    if(types.isProxy(value)) return true;
    if(seen.has(value)) return true; // cyclic/aliased input is not canonical JSON
    seen.add(value);
    if(seen.size>64) return true;
    const fields=Object.getOwnPropertyDescriptors(value);
    const names=Reflect.ownKeys(fields);
    if(names.some(name=>typeof name!=='string') || names.length>128) return true;
    for(const name of names){
      const descriptor=fields[name];
      if(Object.hasOwn(descriptor,'value') &&
         descriptor.value && typeof descriptor.value==='object')
        pending.push(descriptor.value);
    }
  }
  return false;
}

/** Provenance /1 has an ambiguous source-set hash; reject it completely. */
export function assessSourceProvenance(p){
  try {
    const keys=['schema','app','compilerBackend','compilerSourceCommit',
      'compilerBinarySha256','sourceHashFormat','sourceSha256','irSha256'];
    if(!ownExact(p,keys) ||
      p.schema!=='attolang.atto-xp.guest-provenance/2' ||
      p.sourceHashFormat!=='atto-xp-source-set-v2' ||
      p.compilerBackend!=='llvm' ||
      typeof p.app!=='string' || !/^[a-zA-Z0-9_.-]{1,128}$/.test(p.app) ||
      !H40.test(p.compilerSourceCommit) ||
      ![p.compilerBinarySha256,p.sourceSha256,p.irSha256].every(x=>H64.test(x)))
      return result('INVALID','missing or ambiguous version-2 source provenance');
    return result('REVIEW_REQUIRED','provenance schema valid; digests not independently verified');
  } catch (_) {return result('INVALID','untrusted provenance object');}
}

export async function verifyGithubObservation({
  receipt,provenance=null,token,request=fetch
}){
  try {
    if(hasReceiptProxy(receipt))
      return result('INVALID','Proxy-backed receipt input forbidden');
    if(assessReceipt(receipt).classification!=='REVIEW_REQUIRED')
      return result('NOT_PROMOTED','receipt is not an eligible executed claim');
    // Own-data shape and nested-proxy checks run before this synchronous clone.
    // No caller-owned mutable receipt object may survive an API await. A
    // malicious request/mock can otherwise rewrite claimed steps/head while
    // the verifier is awaiting run, commit, and job metadata.
    const stableReceipt=structuredClone(receipt);
    if(assessReceipt(stableReceipt).classification!=='REVIEW_REQUIRED')
      return result('INVALID','receipt changed during admission');
    if(['atto-guest','simulator','physical-device'].includes(stableReceipt.stage)) {
      if(assessSourceProvenance(provenance).classification!=='REVIEW_REQUIRED')
        return result('NOT_PROMOTED','native guest evidence requires provenance /2');
      const stableProvenance=structuredClone(provenance);
      if(assessSourceProvenance(stableProvenance).classification!=='REVIEW_REQUIRED')
        return result('INVALID','source provenance changed during admission');
      // Matching valid-looking digests is necessary, never proof of compiler origin.
      if(stableProvenance.compilerSourceCommit!==stableReceipt.compiler.sourceCommit ||
         stableProvenance.compilerBinarySha256!==stableReceipt.compiler.binarySha256)
        return result('NOT_PROMOTED','compiler identity disagrees with source provenance');
    }
    const source=stableReceipt.source,execution=stableReceipt.execution;
    if(!repos.has(source.repo) || !H40.test(source.head) || !H40.test(source.tree) ||
       !isPositiveInt(execution.runId) || !isPositiveInt(execution.jobId) ||
       !isPositiveInt(execution.attempt))
      return result('INVALID','untrusted run identity');
    if(typeof token!=='string' || token.length<10 || token.length>4096 ||
       /[\r\n]/u.test(token))
      return result('NOT_PROMOTED','GitHub API credential required');
    const prefix='https://api.github.com/repos/'+source.repo;
    async function get(path) {
      const response=await request(prefix+path,{
        headers:{Accept:'application/vnd.github+json',
          Authorization:'Bearer '+token,'X-GitHub-Api-Version':'2022-11-28'}
      });
      if(!response || response.ok!==true)
        throw Error('GitHub API returned non-success');
      return response.json();
    }
    const run=structuredClone(await get('/actions/runs/'+execution.runId));
    if(run.id!==execution.runId || run.head_sha!==source.head ||
       run.head_repository?.full_name!==source.repo ||
       run.run_attempt!==execution.attempt ||
       run.status!=='completed' || run.conclusion!=='success')
      return result('INVALID','GitHub run head, origin, attempt or outcome mismatch');

    const commit=structuredClone(await get('/git/commits/'+source.head));
    if(commit.sha!==source.head || commit.tree?.sha!==source.tree)
      return result('INVALID','GitHub commit tree mismatch');

    // Do not silently ignore later pages, failed steps or missing jobs.
    const list=structuredClone(await get('/actions/runs/'+execution.runId+'/attempts/'+
      execution.attempt+'/jobs?per_page=100&page=1'));
    if(!isPositiveInt(list.total_count) ||
       list.total_count>100 || !Array.isArray(list.jobs) ||
       list.jobs.length!==list.total_count)
      return result('INVALID','job inventory missing or truncated');
    const matches=list.jobs.filter(j=>j?.id===execution.jobId);
    if(matches.length!==1)
      return result('INVALID','specified job does not occur exactly once');
    const job=matches[0];
    // No allocated runner or executed steps means the run was never admitted.
    // Preserve INVALID as the non-promoting public classification, but report
    // the admission reason separately from an actually failed executable test.
    if(job.runner_id===0 || job.runner_id===null || job.runner_id===undefined ||
       !Array.isArray(job.steps) || job.steps.length===0)
      return result('INVALID','RUNNER_ADMISSION_FAILED: unassigned runner or zero steps');
    if(job.run_id!==execution.runId || job.run_attempt!==execution.attempt ||
       job.head_sha!==source.head || job.status!=='completed' ||
       job.conclusion!=='success' ||
       // A zero-step, unassigned job is runner admission failure, not execution.
       // Require GitHub's actual runner identity even if step metadata is forged.
       !isPositiveInt(job.runner_id) ||
       typeof job.runner_name!=='string' || !job.runner_name.trim() ||
       !Array.isArray(job.steps) || job.steps.length===0 || job.steps.length>80)
      return result('INVALID','GitHub job metadata invalid');
    const names=[];
    for(let i=0;i<job.steps.length;i++){
      const step=job.steps[i];
      if(!step || typeof step.name!=='string' || !step.name ||
         step.number!==i+1 || step.status!=='completed' ||
         step.conclusion!=='success')
        return result('INVALID','job contains missing, skipped or failed steps');
      names.push(step.name);
    }
    if(new Set(names).size!==names.length)
      return result('INVALID','duplicate job step names');
    const observed={head:run.head_sha,runId:run.id,jobId:job.id,
      attempt:run.run_attempt,conclusion:job.conclusion,steps:names};
    const assessment=checkObservedEvidence(stableReceipt,observed);
    if(assessment.classification!=='REVIEW_REQUIRED')
      return result('INVALID','verified API fields contradict receipt: '+assessment.reason);
    return result('REVIEW_REQUIRED',
      'GitHub run, job, steps and source tree matched via API; artifacts require review');
  } catch (_) {
    return result('INFRA_FAILED','unable to verify GitHub API metadata');
  }
}

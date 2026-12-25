/* Compare receipts to separately acquired, locally provided CI observations.
 * This is a non-promoting structural comparison, never GitHub authentication.
 * Snapshot own data descriptors exactly once, without invoking accessors.
 * Node's isProxy rejects proxies before any user-controlled inspection hooks.
 */
import {types} from 'node:util';
import {assessReceipt} from './receipt_gate.mjs';

const hex40 = /^[0-9a-f]{40}$/;
const isInt = x => Number.isSafeInteger(x) && x > 0;

function snapshotObject(value, expected) {
  if (!value || typeof value !== 'object' || types.isProxy(value) ||
      Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype)
    return null;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const names = Reflect.ownKeys(descriptors);
  if (names.some(key => typeof key !== 'string')) return null;
  const keys = names.sort();
  const want = [...expected].sort();
  if (keys.length !== want.length || keys.some((key,i)=>key!==want[i]))
    return null;
  const result = Object.create(null);
  for (const key of want) {
    const d = descriptors[key];
    if (!d || !Object.hasOwn(d,'value') || !d.enumerable) return null;
    result[key] = d.value;
  }
  return result;
}

function snapshotSteps(value) {
  if (types.isProxy(value) || !Array.isArray(value) ||
      Object.getPrototypeOf(value) !== Array.prototype) return null;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const names = Reflect.ownKeys(descriptors);
  const length = value.length;
  if (length < 1 || length > 80 || names.some(k=>typeof k!=='string') ||
      names.length !== length + 1 ||
      !Object.hasOwn(descriptors,'length') ||
      !Object.hasOwn(descriptors.length,'value') ||
      descriptors.length.value !== length) return null;
  const values = [];
  for(let index=0;index<length;index++) {
    const d = descriptors[index];
    if (!d || !Object.hasOwn(d,'value') || !d.enumerable ||
        typeof d.value !== 'string' || !d.value ||
        d.value.length > 128) return null;
    values.push(d.value);
  }
  if(new Set(values).size !== values.length) return null;
  return values;
}

export function checkObservedEvidence(receipt, observed) {
  try {
    if (types.isProxy(receipt) || types.isProxy(observed))
      return Object.freeze({classification:'INVALID',reason:'proxy input forbidden'});
    if (assessReceipt(receipt).classification !== 'REVIEW_REQUIRED')
      return Object.freeze({classification:'NOT_PROMOTED',reason:'receipt not structurally eligible'});

    const obs = snapshotObject(observed,
      ['head','runId','jobId','attempt','conclusion','steps']);
    if (!obs || !hex40.test(obs.head) || !isInt(obs.runId) ||
        !isInt(obs.jobId) || !isInt(obs.attempt) ||
        obs.conclusion !== 'success')
      return Object.freeze({classification:'INVALID',reason:'invalid observation'});

    const steps = snapshotSteps(obs.steps);
    if (!steps)
      return Object.freeze({classification:'INVALID',reason:'invalid observation steps'});

    // Re-read the receipt via descriptors, rather than relying on mutable getters.
    const root = snapshotObject(receipt,
      ['schema','target','adapter','stage','result','source','execution','artifact','claims',
       ...(['atto-guest','simulator','physical-device'].includes(receipt.stage) ? ['compiler'] : []),
       ...(['simulator','physical-device'].includes(receipt.stage) ? ['device'] : [])]);
    const source = root && snapshotObject(root.source,['repo','head','tree','fixtureSha256']);
    const execution = root && snapshotObject(root.execution,
      ['runId','jobId','attempt','steps','conclusion']);
    const receiptSteps = execution && snapshotSteps(execution.steps);
    if (!source || !execution || !receiptSteps ||
        source.head !== obs.head || execution.runId !== obs.runId ||
        execution.jobId !== obs.jobId || execution.attempt !== obs.attempt ||
        execution.conclusion !== obs.conclusion ||
        receiptSteps.length !== steps.length ||
        receiptSteps.some((step,i)=>step !== steps[i]))
      return Object.freeze({classification:'INVALID',reason:'receipt/observation mismatch'});

    // No automatic promotion, regardless of apparent agreement.
    return Object.freeze({classification:'REVIEW_REQUIRED',
      reason:'structure agrees; CI origin/authenticity still needs independent review'});
  } catch (_) {
    return Object.freeze({classification:'INVALID',reason:'observation rejected'});
  }
}

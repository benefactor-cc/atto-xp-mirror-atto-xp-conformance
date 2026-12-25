import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {verifyFixtureBytes} from '../lib/fixture_digest.mjs';
const source=Buffer.from('pub fnc main(): int { return 42; }\n');
const correct=createHash('sha256').update(source).digest('hex');
test('hashes actual compiler fixture bytes rather than trusting claim alone',()=>{
  assert.equal(verifyFixtureBytes(source,correct).classification,
    'FIXTURE_BYTES_MATCH_UNAUTHENTICATED');
  assert.equal(verifyFixtureBytes(Buffer.from('return 41'),correct).classification,
    'FIXTURE_DIGEST_MISMATCH');
  assert.equal(verifyFixtureBytes(Buffer.from(''),correct).classification,'INVALID');
  assert.equal(verifyFixtureBytes(source,'f'.repeat(63)).classification,'INVALID');
});
test('caps fixture size, refuses exotic/nonbyte inputs',()=>{
  assert.equal(verifyFixtureBytes(new Uint8Array(65537),correct).classification,'INVALID');
  assert.equal(verifyFixtureBytes({length:source.length},correct).classification,'INVALID');
});

test('fixture digest refuses proxies, accessors and subclasses without traps',()=>{
  let traps=0;
  const proxy=new Proxy(source,{get(){traps++;throw Error('get trap');},
    getPrototypeOf(){traps++;throw Error('prototype trap');},
    ownKeys(){traps++;throw Error('ownKeys trap');}});
  assert.equal(verifyFixtureBytes(proxy,correct).classification,'INVALID');
  class Bytes extends Uint8Array {}
  assert.equal(verifyFixtureBytes(new Bytes(source),correct).classification,'INVALID');
  let called=0;const shadow=Buffer.from(source);
  Object.defineProperty(shadow,'byteLength',{enumerable:false,configurable:true,
    get(){called++;return 1;}});
  assert.equal(verifyFixtureBytes(shadow,correct).classification,'INVALID');
  assert.equal(called,0);
  assert.equal(traps,0);
});

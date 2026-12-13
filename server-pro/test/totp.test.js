import {test} from 'node:test';
import assert from 'node:assert/strict';
import {base32,hotp,matchCounter,seal,unseal} from '../src/totp.js';
test('RFC 6238 SHA1 reference vectors',()=>{
  const secret=Buffer.from('12345678901234567890');
  for(const [seconds,code] of [[59,'94287082'],[1111111109,'07081804'],[1111111111,'14050471'],[1234567890,'89005924'],[2000000000,'69279037'],[20000000000,'65353130']])
    assert.equal(hotp(secret,Math.floor(seconds/30),8),code);
  assert.equal(base32(Buffer.from('foo')),'MZXW6');
  assert.equal(matchCounter(secret,'287082',-1,59000),1);
  assert.equal(matchCounter(secret,'287082',1,59000),null);
});
test('encrypted seed is bound to account',()=>{
  const secret=Buffer.alloc(20,7),key=Buffer.alloc(32,3);
  const a=seal(secret,key,'a');assert.notEqual(a,seal(secret,key,'a'));
  assert.deepEqual(unseal(a,key,'a'),secret);
  assert.throws(()=>unseal(a,key,'b'));
});

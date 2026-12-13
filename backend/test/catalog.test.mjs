import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { PLANS, offerFor, newAccessKey, accessKey, deviceInput } from '../src/catalog.mjs';

test('Тарифы: цены растут, стоимость дня снижается, бессрочного платного предложения нет', () => {
  assert.deepEqual(PLANS.map(p => [p.code,p.deviceLimit]), [['STANDART',5],['FAMILY',10]]);
  for (const plan of PLANS) {
    assert.deepEqual(plan.offers.map(o => o.durationDays), [7,14,30,60,90,180,360]);
    for (let i=1;i<plan.offers.length;i++) {
      const current=plan.offers[i], previous=plan.offers[i-1];
      assert.ok(current.amountKopecks > previous.amountKopecks);
      assert.ok(current.amountKopecks/current.durationDays < previous.amountKopecks/previous.durationDays);
    }
    assert.ok(plan.offers.every(o => o.currency==='RUB' && Number.isInteger(o.amountKopecks)));
  }
  assert.equal(offerFor('STANDART',360).amountKopecks,229000);
  assert.equal(offerFor('FAMILY',360).amountKopecks,299000);
  for (const days of [0,-1,7.5,'7',null,365]) assert.throws(() => offerFor('STANDART',days), {status:400});
  assert.throws(() => offerFor('STANDARD',7), {status:400});
});

test('Коды доступа: 24 случайных буквы/цифры; не принимаются пути, пробелы и короткие ключи', () => {
  const keys=new Set(Array.from({length:1000},newAccessKey));
  assert.equal(keys.size,1000);
  for(const key of keys) assert.equal(accessKey(key),key);
  for(const key of ['a'.repeat(24),'A'.repeat(23),'A'.repeat(25),'A'.repeat(23)+'/',null])
    assert.throws(() => accessKey(key),{status:400});
});

test('Привязка устройства требует название, платформу, идентификатор установки и публичный ключ', () => {
  const input={installationId:randomUUID(),name:'Телефон',platform:'android',publicKey:randomBytes(32).toString('base64')};
  assert.equal(deviceInput(input).publicKey,input.publicKey);
  for(const changes of [{name:''},{name:'a'.repeat(81)},{name:'a\n'},{platform:'web'},
    {installationId:'not-a-uuid'},{publicKey:'x'},{publicKey:Buffer.alloc(32).toString('base64')}])
    assert.throws(() => deviceInput({...input,...changes}),{status:400});
});

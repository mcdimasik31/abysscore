import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { PostgresStore } from '../src/store.mjs';
import { createApp } from '../src/app.mjs';
import { digest, newToken } from '../src/security.mjs';

const device = (name='Телефон') => ({installationId:randomUUID(),name,platform:'android',publicKey:randomBytes(32).toString('base64')});
test('Подписки: настоящий HTTP API и PostgreSQL, права, гонки, лимиты и истечение',
 {skip:!process.env.TEST_DATABASE_URL}, async t => {
  const {default:pg}=await import('pg');
  const schema='abysscore_subtest_'+randomUUID().replaceAll('-','');
  const bootstrap=new pg.Pool({connectionString:process.env.TEST_DATABASE_URL});
  await bootstrap.query('CREATE SCHEMA '+schema);
  const pool=new pg.Pool({connectionString:process.env.TEST_DATABASE_URL,
    options:'-c search_path='+schema+',public',max:12});
  t.after(async()=>{ await pool.end(); await bootstrap.query('DROP SCHEMA '+schema+' CASCADE'); await bootstrap.end(); });
  for (const file of ['001_auth.sql','002_subscriptions.sql','003_email_verification.sql']) {
    const sql=(await readFile(new URL('../migrations/'+file,import.meta.url),'utf8')).replace('TO abysscore;','TO '+schema+';');
    await pool.query(sql);
  }
  const store=new PostgresStore(pool);
  const identities={};
  for(const name of ['admin','owner','guest','stranger']) {
    const user=await store.createUser({id:randomUUID(),username:'Test'+name,email:name+'@example.com',passwordHash:'not-used'});
    const token=newToken(); await store.createSession(digest(token),user.id,new Date(Date.now()+3600000));
    identities[name]={user,token};
  }
  await pool.query("INSERT INTO user_roles(user_id,role) VALUES($1,'admin')",[identities.admin.user.id]);
  const server=createServer(await createApp(store));
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  const base='http://127.0.0.1:'+server.address().port;
  const request=async(actor,method,path,body)=>{
    const response=await fetch(base+path,{method,headers:{'Content-Type':'application/json',
      ...(actor?{Authorization:'Bearer '+identities[actor].token}:{})},
      ...(body===undefined?{}:{body:JSON.stringify(body)})});
    return {status:response.status,body:await response.json()};
  };
  const grantBody=(plan='STANDART',actor='owner',extra={})=>({ownerId:identities[actor].user.id,plan,
    durationDays:30,requestId:randomUUID(),device:device(),reason:'Ручная выдача для проверки',...extra});
  const grant=async(plan='STANDART',actor='owner',extra={})=>{
    const response=await request('admin','POST','/v1/admin/subscriptions',grantBody(plan,actor,extra));
    assert.equal(response.status,201,JSON.stringify(response.body)); return response.body;
  };
  const invite=async id=>{
    const response=await request('owner','POST','/v1/subscriptions/'+id+'/invites',{});
    assert.equal(response.status,201,JSON.stringify(response.body)); return response.body;
  };
  t.beforeEach(()=>pool.query('TRUNCATE auth_limits'));

  await t.test('Главная: авторитетное отсутствие подписки, своя установка и короткое разрешение доступа',async()=>{
    const install=device();
    assert.equal((await request(null,'POST','/v1/home',{installationId:install.installationId})).status,401);
    const empty=await request('owner','POST','/v1/home',{installationId:install.installationId});
    assert.equal(empty.status,200); assert.equal(empty.body.subscription,null);
    assert.equal(empty.body.server.countryName,'Германия');
    const created=await request('admin','POST','/v1/admin/subscriptions',grantBody('STANDART','owner',{device:install}));
    assert.equal(created.status,201);
    const own=await request('owner','POST','/v1/home',{installationId:install.installationId});
    assert.equal(own.body.subscription.id,created.body.subscription.id);
    assert.equal(own.body.device.id,created.body.device.id);
    assert.equal(own.body.device.vpnReady,false);
    assert.ok(new Date(own.body.validUntil)-new Date(own.body.serverNow)<=60000);
    assert.equal((await request('stranger','POST','/v1/home',{installationId:install.installationId})).body.subscription,null);
    const other=await request('owner','POST','/v1/home',{installationId:randomUUID()});
    assert.equal(other.body.subscription.id,created.body.subscription.id); assert.equal(other.body.device,null);
    await pool.query("UPDATE subscriptions SET starts_at=clock_timestamp()-interval '31 days',expires_at=clock_timestamp()-interval '1 second' WHERE id=$1",[created.body.subscription.id]);
    assert.equal((await request('owner','POST','/v1/home',{installationId:install.installationId})).body.subscription,null);
  });

  await t.test('Публичный каталог и запрет самостоятельной выдачи подписки',async()=>{
    assert.equal((await request(null,'GET','/v1/plans')).status,200);
    assert.equal((await request(null,'GET','/v1/subscriptions')).status,401);
    const before=Number((await pool.query('SELECT count(*) FROM subscriptions')).rows[0].count);
    const forged=await request('owner','POST','/v1/admin/subscriptions',grantBody('FAMILY','owner',{isAdmin:true,amountKopecks:1}));
    assert.equal(forged.status,403);
    assert.equal(Number((await pool.query('SELECT count(*) FROM subscriptions')).rows[0].count),before);
  });

  await t.test('Ключ привязан к владельцу; его устройство уже занимает первое место, секреты не попадают в списки',async()=>{
    const result=await grant(), id=result.subscription.id;
    assert.match(result.subscriptionKey,/^[A-Z0-9]{24}$/);
    assert.equal(result.subscription.deviceCount,1);
    const row=(await pool.query('SELECT s.*,k.* FROM subscriptions s JOIN access_keys k ON k.key_hash=s.key_hash WHERE s.id=$1',[id])).rows[0];
    assert.equal(row.key_hash,digest(result.subscriptionKey));
    assert.ok(!JSON.stringify(row).includes(result.subscriptionKey));
    const list=await request('owner','GET','/v1/subscriptions');
    assert.equal(list.body.subscriptions.find(s=>s.id===id).deviceCount,1);
    assert.ok(!JSON.stringify(list.body).includes(result.subscriptionKey));
    assert.equal((await request('guest','GET','/v1/subscriptions/'+id+'/devices')).status,404);
    assert.equal((await request('owner','GET','/v1/devices/'+result.device.id+'/access')).body.vpnReady,false);
  });

  await t.test('Одно приглашение при двух одновременных активациях даёт ровно одно устройство',async()=>{
    const s=await grant(), key=await invite(s.subscription.id);
    const results=await Promise.all(['guest','stranger'].map(actor=>request(actor,'POST','/v1/device-invites/redeem',{key:key.key,device:device()})));
    assert.deepEqual(results.map(r=>r.status).sort(),[201,409]);
    const used=results.find(r=>r.status===201).body.device;
    const ownerList=await request('owner','GET','/v1/subscriptions/'+s.subscription.id+'/devices');
    assert.equal(ownerList.body.devices.length,2);
    const added=ownerList.body.devices.find(d=>d.id===used.id);
    assert.equal(added.inviteId,key.id);
    assert.equal(added.activationKeySuffix,key.key.slice(-4));
    assert.equal((await request('owner','POST','/v1/device-invites/redeem',{key:key.key,device:device()})).status,409);
  });

  await t.test('Перегенерация отзывает прежний код, ошибки привязки не поглощают новый',async()=>{
    const s=await grant(), first=await invite(s.subscription.id), second=await invite(s.subscription.id);
    assert.notEqual(first.key,second.key);
    assert.equal((await request('guest','POST','/v1/device-invites/redeem',{key:first.key,device:device()})).status,409);
    const ownDevice=(await pool.query('SELECT installation_id,public_key FROM subscription_devices WHERE id=$1',[s.device.id])).rows[0];
    const duplicate={...device(),installationId:ownDevice.installation_id,publicKey:ownDevice.public_key};
    assert.equal((await request('owner','POST','/v1/device-invites/redeem',{key:second.key,device:duplicate})).status,409);
    assert.equal((await request('guest','POST','/v1/device-invites/redeem',{key:second.key,device:device()})).status,201);
  });

  await t.test('STANDART: конкурирующие запросы на последнее место не превышают лимит 5',async()=>{
    const s=await grant(), id=s.subscription.id;
    for(let i=0;i<3;i++) assert.equal((await request('owner','POST','/v1/subscriptions/'+id+'/devices',device())).status,201);
    const key=await invite(id);
    const race=await Promise.all([
      request('owner','POST','/v1/subscriptions/'+id+'/devices',device()),
      request('guest','POST','/v1/device-invites/redeem',{key:key.key,device:device()})
    ]);
    assert.deepEqual(race.map(r=>r.status).sort(),[201,409]);
    assert.equal(Number((await pool.query('SELECT count(*) FROM subscription_devices WHERE subscription_id=$1 AND revoked_at IS NULL',[id])).rows[0].count),5);
    assert.equal((await request('owner','POST','/v1/subscriptions/'+id+'/invites',{})).status,409);
  });

  await t.test('FAMILY: десятое устройство разрешено, одиннадцатое запрещено; удаление освобождает место',async()=>{
    const s=await grant('FAMILY'), id=s.subscription.id;
    for(let i=0;i<9;i++) assert.equal((await request('owner','POST','/v1/subscriptions/'+id+'/devices',device())).status,201);
    assert.equal((await request('owner','POST','/v1/subscriptions/'+id+'/devices',device())).status,409);
    assert.equal((await request('stranger','DELETE','/v1/subscriptions/'+id+'/devices/'+s.device.id)).status,404);
    assert.equal((await request('owner','DELETE','/v1/subscriptions/'+id+'/devices/'+s.device.id)).status,200);
    assert.equal((await request('owner','GET','/v1/devices/'+s.device.id+'/access')).body.entitled,false);
    const revokes=await pool.query("SELECT * FROM vpn_access_outbox WHERE device_id=$1 AND operation='revoke'",[s.device.id]);
    assert.equal(revokes.rowCount,1);
    assert.equal((await request('owner','POST','/v1/subscriptions/'+id+'/devices',device())).status,201);
    assert.equal((await request('owner','DELETE','/v1/subscriptions/'+id+'/devices/'+s.device.id)).status,200);
    assert.equal((await pool.query("SELECT * FROM vpn_access_outbox WHERE device_id=$1 AND operation='revoke'",[s.device.id])).rowCount,1);
  });

  await t.test('Истёкшая подписка и приглашение не дают доступ; отозванные задания сохраняются и не дублируются',async()=>{
    const s=await grant(), id=s.subscription.id, key=await invite(id);
    await pool.query("UPDATE subscriptions SET starts_at=clock_timestamp()-interval '31 days',expires_at=clock_timestamp()-interval '1 second' WHERE id=$1",[id]);
    assert.equal((await request('owner','GET','/v1/devices/'+s.device.id+'/access')).body.entitled,false);
    assert.equal((await request('guest','POST','/v1/device-invites/redeem',{key:key.key,device:device()})).status,409);
    assert.equal((await request('owner','POST','/v1/subscriptions/'+id+'/invites',{})).status,409);
    assert.ok(await store.expireSubscriptions()>=1);
    assert.equal(await store.expireSubscriptions(),0);
    assert.equal((await pool.query("SELECT * FROM vpn_access_outbox WHERE device_id=$1 AND operation='revoke'",[s.device.id])).rowCount,1);
    const fresh=await grant(), invitation=await invite(fresh.subscription.id);
    await pool.query("UPDATE device_invites SET created_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '1 day' WHERE id=$1",[invitation.id]);
    assert.equal((await request('guest','POST','/v1/device-invites/redeem',{key:invitation.key,device:device()})).status,409);
  });

  await t.test('Только администратор выдаёт бессрочные STANDART и FAMILY любому активному аккаунту',async()=>{
    const catalogue=await request(null,'GET','/v1/plans');
    assert.deepEqual(catalogue.body.lifetime,{issuedByAdminOnly:true,purchasable:false});
    for(const plan of ['STANDART','FAMILY']) {
      const body=grantBody(plan,'owner',{lifetime:true,durationDays:null});
      assert.equal((await request('owner','POST','/v1/admin/subscriptions',body)).status,403);
      const issued=await request('admin','POST','/v1/admin/subscriptions',body);
      assert.equal(issued.status,201);
      const s=issued.body;
      assert.equal(s.subscription.ownerId,identities.owner.user.id);
      assert.equal(s.subscription.lifetime,true);
      assert.equal(s.subscription.expiresAt,null);
      assert.equal(s.subscription.deviceLimit,plan==='STANDART'?5:10);
      assert.equal((await request('owner','GET','/v1/devices/'+s.device.id+'/access')).body.entitled,true);
      const invitation=await invite(s.subscription.id);
      assert.equal((await request(null,'POST','/v1/device-invites/redeem',{key:invitation.key,device:device()})).status,401);
      const joined=await request('guest','POST','/v1/device-invites/redeem',{
        key:invitation.key,userId:identities.owner.user.id,
        device:{...device(),userId:identities.admin.user.id}});
      assert.equal(joined.status,201);
      assert.equal(joined.body.device.userId,identities.guest.user.id);
      assert.equal((await request('guest','GET','/v1/devices/'+joined.body.device.id+'/access')).body.entitled,true);
    }
  });

  await t.test('Снятие роли у получателя или выдавшего администратора не отменяет бессрочную подписку',async()=>{
    const regular=await grant('FAMILY','owner',{lifetime:true,durationDays:null});
    const formerAdmin=await grant('STANDART','admin',{lifetime:true,durationDays:null});
    await pool.query('DELETE FROM user_roles WHERE user_id=$1',[identities.admin.user.id]);
    try {
      assert.equal((await request('owner','GET','/v1/devices/'+regular.device.id+'/access')).body.entitled,true);
      assert.equal((await request('admin','GET','/v1/devices/'+formerAdmin.device.id+'/access')).body.entitled,true);
      assert.equal(await store.expireSubscriptions(),0);
      assert.equal((await request('admin','POST','/v1/admin/subscriptions',grantBody('STANDART','owner',{lifetime:true,durationDays:null}))).status,403);
      assert.equal((await request('admin','POST','/v1/subscriptions/'+formerAdmin.subscription.id+'/invites',{})).status,201);
    } finally {
      await pool.query("INSERT INTO user_roles VALUES($1,'admin') ON CONFLICT DO NOTHING",[identities.admin.user.id]);
    }
  });

  await t.test('Блокировка владельца по-прежнему закрывает бессрочную подписку и ставит отзыв устройств в очередь',async()=>{
    const s=await grant('FAMILY','owner',{lifetime:true,durationDays:null});
    const invitation=await invite(s.subscription.id);
    await pool.query('UPDATE users SET active=false WHERE id=$1',[identities.owner.user.id]);
    try {
      assert.equal((await store.deviceAccess(identities.owner.user.id,s.device.id)).entitled,false);
      assert.equal((await request('guest','POST','/v1/device-invites/redeem',{key:invitation.key,device:device()})).status,409);
      assert.ok(await store.expireSubscriptions()>=1);
      assert.equal((await pool.query("SELECT * FROM vpn_access_outbox WHERE device_id=$1 AND operation='revoke'",[s.device.id])).rowCount,1);
    } finally {
      await pool.query('UPDATE users SET active=true WHERE id=$1',[identities.owner.user.id]);
    }
  });

  await t.test('Выдача и продление повторяются безопасно; цена берётся с сервера, остаток дней сохраняется',async()=>{
    const body=grantBody('STANDART','owner',{durationDays:7,amountKopecks:1});
    const first=await request('admin','POST','/v1/admin/subscriptions',body);
    const repeated=await request('admin','POST','/v1/admin/subscriptions',body);
    assert.equal(first.status,201); assert.equal(repeated.status,201);
    assert.equal(repeated.body.subscription.id,first.body.subscription.id);
    assert.equal(repeated.body.replayed,true);
    assert.equal((await pool.query('SELECT amount_kopecks FROM subscription_grants WHERE request_id=$1',[body.requestId])).rows[0].amount_kopecks,9000);
    assert.equal((await request('admin','POST','/v1/admin/subscriptions',{...body,plan:'FAMILY'})).status,409);
    const id=first.body.subscription.id, renewal={durationDays:7,requestId:randomUUID(),reason:'Продление для проверки'};
    const responses=await Promise.all([1,2].map(()=>request('admin','POST','/v1/admin/subscriptions/'+id+'/renew',renewal)));
    assert.ok(responses.every(r=>r.status===200));
    assert.equal(new Date(responses[0].body.subscription.expiresAt)-new Date(first.body.subscription.expiresAt),7*86400000);
    assert.equal(responses[0].body.subscription.expiresAt,responses[1].body.subscription.expiresAt);
    const rotated=await request('owner','POST','/v1/subscriptions/'+id+'/key/rotate',{});
    assert.equal(rotated.status,200); assert.notEqual(rotated.body.subscriptionKey,first.body.subscriptionKey);
    assert.equal((await request('owner','GET','/v1/devices/'+first.body.device.id+'/access')).body.entitled,true);
  });

  await t.test('Перебор одноразовых ключей ограничен, чужой владелец и главный ключ подписки не подходят',async()=>{
    const s=await grant();
    assert.equal((await request('stranger','POST','/v1/subscriptions/'+s.subscription.id+'/invites',{})).status,404);
    assert.equal((await request('guest','POST','/v1/device-invites/redeem',{key:s.subscriptionKey,device:device()})).status,409);
    let response;
    for(let i=0;i<10;i++) response=await request('guest','POST','/v1/device-invites/redeem',{key:'Z'.repeat(24),device:device()});
    assert.equal(response.status,429);
    assert.equal((await request('stranger','GET','/v1/devices/'+s.device.id+'/access')).status,404);
  });
});

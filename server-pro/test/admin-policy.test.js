import {test} from 'node:test';
import assert from 'node:assert/strict';
import {canManage} from '../src/admin-routes.js';
test('admin role boundaries and mandatory target MFA',()=>{
 const a={id:'a',role:'admin'},s={id:'s',role:'superadmin'},u={id:'u',role:'user',mfa_secret:'encrypted'};
 assert.equal(canManage(a,u,'block'),true);
 assert.equal(canManage(a,s,'block'),false);
 assert.equal(canManage(a,u,'grant_admin'),false);
 assert.equal(canManage(s,u,'grant_admin'),true);
 assert.equal(canManage(s,{...u,mfa_secret:null},'grant_admin'),false);
 assert.equal(canManage(s,a,'remove_admin'),true);
 assert.equal(canManage(s,s,'block'),false);
 assert.equal(canManage(s,{id:'s2',role:'superadmin'},'block'),false);
});

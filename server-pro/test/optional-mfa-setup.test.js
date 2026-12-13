import {test} from 'node:test';
import assert from 'node:assert/strict';
import {passwordOnlyMode,mfaSetupAllowed} from '../src/auth-policy.js';

test('voluntary MFA setup preserves password-only administrative policy',()=>{
 assert.equal(mfaSetupAllowed({}),true);
 assert.equal(mfaSetupAllowed({ABYSSCORE_PASSWORD_ONLY:'true'}),false);
 const voluntary={ABYSSCORE_PASSWORD_ONLY:'true',ABYSSCORE_OPTIONAL_MFA_SETUP:'true'};
 assert.equal(passwordOnlyMode(voluntary),true);
 assert.equal(mfaSetupAllowed(voluntary),true);
 assert.throws(()=>mfaSetupAllowed({ABYSSCORE_OPTIONAL_MFA_SETUP:'invalid'}));
});

import {createPool} from './db.js';
import {validUsername} from './security.js';
import {passwordOnlyMode} from './auth-policy.js';
const passwordOnly=passwordOnlyMode();
const username=process.env.ABYSSCORE_BOOTSTRAP_USERNAME||'';
if(!validUsername(username))throw new Error('Provide an existing username');
const pool=createPool(),client=await pool.connect();
try{
 await client.query('BEGIN');
 await client.query('SELECT pg_advisory_xact_lock(87956008)');
 const exists=await client.query("SELECT id FROM accounts WHERE role='superadmin' LIMIT 1");
 if(exists.rowCount)throw new Error('Superadmin already exists; use offline recovery procedure');
 const {rows:[target]}=await client.query("SELECT id FROM accounts WHERE username=$1 AND role='user' AND NOT disabled AND ($2::boolean OR mfa_secret IS NOT NULL) FOR UPDATE",[username,passwordOnly]);
 if(!target)throw new Error(passwordOnly?'Account must exist, be active and have user role':'Account must be active with TOTP enabled');
 await client.query("UPDATE accounts SET role='superadmin' WHERE id=$1",[target.id]);
 await client.query('DELETE FROM sessions WHERE account_id=$1',[target.id]);
 await client.query("INSERT INTO admin_audit(target_id,action,reason) VALUES($1,'bootstrap','Initial operator bootstrap')",[target.id]);
 await client.query('COMMIT');
 console.log(passwordOnly?'Initial superadmin created. Sign in again; any existing TOTP remains active.':'Initial superadmin created. Sign in again with TOTP.');
}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();await pool.end();}

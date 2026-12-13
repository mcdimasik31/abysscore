import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {reconcile} from '../src/peer-reconcile.js';
const [server,client,desired]=process.argv.slice(2);
const settings={name:'abyss0',command:'wg',provision:true,expectedKey:server,pool:'10.93.7'};
const plan={mode:'wireguard_provision_v1',pool:settings.pool,peers:[{id:'00000000-0000-4000-8000-000000000001',publicKey:client,address:'10.93.7.2/32',desired}]};
const results=await reconcile(settings,plan,promisify(execFile));
if(results.length!==1||results[0].state!==desired)throw new Error('Unexpected peer reconciliation result');

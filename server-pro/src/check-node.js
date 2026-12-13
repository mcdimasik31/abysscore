import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {pathToFileURL} from 'node:url';
import {readSettings} from './node-agent.js';
import {validPool,validPublicKey} from './node-utils.js';
const execute=promisify(execFile);

// Read-only preflight for a NEW, empty dedicated interface, before the agent is started.
export async function checkNewNode(settings,port,run=execute){
 if(settings.command!=='wg'||!/^abyss[a-zA-Z0-9_-]{0,10}$/.test(settings.name)||!validPool(settings.pool)||!validPublicKey(settings.expectedKey)||!Number.isInteger(port)||port<1||port>65535)
  throw new Error('Invalid dedicated node settings');
 const options={timeout:5000,maxBuffer:65536,encoding:'utf8'};
 const read=async(cmd,args)=>(await run(cmd,args,options)).stdout.trim();
 if(await read('wg',['show',settings.name,'public-key'])!==settings.expectedKey)throw new Error('Interface public key mismatch');
 if(await read('wg',['show',settings.name,'peers'])!=='')throw new Error('New interface must be empty');
 if(await read('wg',['show',settings.name,'listen-port'])!==String(port))throw new Error('Interface listen port mismatch');
 const links=JSON.parse(await read('ip',['-j','address','show','dev',settings.name]));
 if(!Array.isArray(links)||links.length!==1||links[0].ifname!==settings.name||!links[0].flags?.includes('UP'))throw new Error('Interface must be up');
 const v4=(links[0].addr_info||[]).filter(x=>x.family==='inet');
 if(v4.length!==1||v4[0].local!==settings.pool+'.1'||v4[0].prefixlen!==24)throw new Error('Interface IPv4 pool mismatch');
 if(await read('sysctl',['-n','net.ipv4.ip_forward'])!=='1')throw new Error('IPv4 forwarding disabled');
 return {interface:true,empty:true,pool:true,port:true,forwarding:true};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{
  const result=await checkNewNode(readSettings(),Number(process.env.NODE_ENDPOINT_PORT));
  console.log(JSON.stringify(result));
 }catch{console.error('Node preflight failed: verify dedicated interface, public key, pool, port, empty peers and forwarding');process.exitCode=1;}
}

import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {webcrypto,pbkdf2Sync,createCipheriv} from 'node:crypto';
import {runInNewContext} from 'node:vm';

const js=readFileSync(new URL('../admin-web/app.js',import.meta.url),'utf8');
const start=js.indexOf('async function otpFromKeyFile(');
const end=js.indexOf("\nfor(const field of document.querySelectorAll('input[name=\"otp\"]'))",start);
assert.ok(start>=0&&end>start);
const parse=runInNewContext(js.slice(start,end)+'\notpFromKeyFile',{
 crypto:webcrypto,location:{origin:'https://example.test'},requireHttps(){},
 TextEncoder,TextDecoder,Date:{now:()=>59000}
});
const clear='ABYSSCORE-TOTP-1\nhttps://example.test\nalice\nGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n';
const password='separate file passphrase';
const file=value=>({size:Buffer.byteLength(value),text:async()=>value});
function encrypted(){
 const header='ABYSSCORE-TOTP-2',salt=Buffer.alloc(16,3),iv=Buffer.alloc(12,5);
 const key=pbkdf2Sync(password,salt,600000,32,'sha256');
 const cipher=createCipheriv('aes-256-gcm',key,iv);
 cipher.setAAD(Buffer.from(header));
 const ciphertext=Buffer.concat([cipher.update(clear),cipher.final(),cipher.getAuthTag()]);
 return [header,salt.toString('hex'),iv.toString('hex'),ciphertext.toString('hex')].join('\n')+'\n';
}
test('browser local TOTP: RFC 6238, encrypted import, wrong password and account',async()=>{
 assert.equal(await parse(file(clear),'alice',''),'287082');
 const data=encrypted();
 assert.equal(await parse(file(data),'Alice',password),'287082');
 await assert.rejects(parse(file(data),'alice','wrong passphrase'));
 await assert.rejects(parse(file(data),'bob',password));
 const damaged=data.slice(0,-2)+(data.at(-2)==='0'?'1':'0')+'\n';
 await assert.rejects(parse(file(damaged),'alice',password));
});

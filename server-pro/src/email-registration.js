import { createHmac, randomInt, randomUUID, timingSafeEqual } from 'node:crypto';

export const CODE_MINUTES = 15;
export const RESEND_SECONDS = 60;
export const MAX_ATTEMPTS = 5;
export const normalizeEmail = value => typeof value === 'string' ? value.trim().toLowerCase() : '';
export function validEmail(value) {
  // Deliberately support conventional ASCII mailboxes; never permit display names,
  // lists of recipients, control characters, or header injection.
  if (typeof value !== 'string' || value.length > 254) return false;
  const [local, domain, extra] = value.split('@');
  return extra === undefined && Boolean(local && domain) && local.length <= 64 &&
    /^[a-z0-9!#$%&'*+/=?^_`{|}~.-]+$/.test(local) && !local.startsWith('.') &&
    !local.endsWith('.') && !local.includes('..') && domain.includes('.') &&
    domain.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part));
}
export const validCode = code => typeof code === 'string' && /^[0-9]{6}$/.test(code);
export const newCode = () => String(randomInt(1000000)).padStart(6,'0');
export const codeDigest = (secret,id,code) => createHmac('sha256',secret).update('registration:'+id+':'+code).digest('hex');
export function equalDigest(a,b) {
  return typeof a === 'string' && typeof b === 'string' && /^[a-f0-9]{64}$/.test(a) && /^[a-f0-9]{64}$/.test(b) &&
    timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));
}
export function registrationEnabled(env=process.env) {
  const flag=env.ABYSSCORE_EMAIL_REGISTRATION??'false';
  if(!['true','false'].includes(flag))throw new Error('Invalid ABYSSCORE_EMAIL_REGISTRATION');
  return flag==='true';
}
export function smtpSettings(env=process.env) {
  const port=Number(env.SMTP_PORT||465),from=normalizeEmail(env.SMTP_FROM);
  if(!env.SMTP_HOST||![465,587].includes(port)||!env.SMTP_USER||!env.SMTP_PASSWORD||!validEmail(from)||
     !/^[a-fA-F0-9]{64}$/.test(env.EMAIL_CODE_SECRET||''))return null;
  return {from,secret:Buffer.from(env.EMAIL_CODE_SECRET,'hex'),transport:{host:env.SMTP_HOST,port,
    secure:port===465,requireTLS:true,auth:{user:env.SMTP_USER,pass:env.SMTP_PASSWORD},
    tls:{minVersion:'TLSv1.2',rejectUnauthorized:true},connectionTimeout:4000,greetingTimeout:4000,
    socketTimeout:6000,dnsTimeout:4000,logger:false,debug:false,disableFileAccess:true,disableUrlAccess:true}};
}
export function verificationMessage(from,to,code) {
  if(!validEmail(from)||!validEmail(to)||!validCode(code))throw new Error('Invalid verification message');
  return {from:{name:'ABYSSCORE',address:from},to:{address:to},subject:'ABYSSCORE — подтверждение почты',
    text:`Здравствуйте!\n\nВаш код подтверждения почты в ABYSSCORE: ${code}\n\nВведите эти 6 цифр в приложении. Код действует 15 минут и используется один раз.\nНикому не сообщайте код. Если вы не регистрировались, просто проигнорируйте письмо.`};
}
export async function createRegistrationMailer(env=process.env) {
  const config=smtpSettings(env);
  if(!config)return null; // Enabled feature fails closed if credentials are absent.
  const {default:nodemailer}=await import('nodemailer');
  const transport=nodemailer.createTransport(config.transport);
  return {secret:config.secret,async sendCode(to,code){
    const info=await transport.sendMail(verificationMessage(config.from,to,code));
    if(!info.accepted?.length||info.rejected?.length)throw new Error('SMTP rejected recipient');
  }};
}

// Register on the existing Fastify instance, preserving its proxy policy, password
// work semaphore, account transaction and session issuance. No parallel users DB.
export function registerEmailRoutes(app,pool,{mailer,hashToken,newToken,validUsername,normalizeUsername,validPassword,
  hashPassword,passwordWork,issue,event,publicAccount,ipKey,object,string,limited}) {
  const idField={type:'string',pattern:'^[A-Za-z0-9_-]{43}$'};
  const codeField={type:'string',pattern:'^[0-9]{6}$'};
  const requestBody=object({username:string(32,3),email:string(254,3),password:string(256),deviceName:string(80)},['username','email','password']);
  const fail=(reply,status,error)=>reply.code(status).send({error});
  const unavailable=reply=>fail(reply,503,'email_unavailable');
  const expired=reply=>fail(reply,410,'verification_expired');
  const ready=mailer&&Buffer.isBuffer(mailer.secret)&&mailer.secret.length>=32&&typeof mailer.sendCode==='function';
  let sending=0;
  async function mailWork(reply,fn){
    if(!ready)return unavailable(reply);
    if(sending>=2)return fail(reply,503,'try_again');
    sending++;
    try{return await fn();}finally{sending--;}
  }
  async function transaction(fn){
    const client=await pool.connect();
    try{await client.query('BEGIN');const value=await fn(client);await client.query('COMMIT');return value;}
    catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
  }
  async function consume(identity,max){
    // Persistent one-hour windows starting from each identity's first request.
    const key=createHmac('sha256',mailer.secret).update('limit:'+identity).digest('hex');
    const result=await pool.query(`INSERT INTO email_registration_limits(identity_hash,attempts,expires_at)
      VALUES($1,1,clock_timestamp()+interval '1 hour') ON CONFLICT(identity_hash) DO UPDATE SET
      attempts=CASE WHEN email_registration_limits.expires_at<=clock_timestamp() THEN 1 ELSE email_registration_limits.attempts+1 END,
      expires_at=CASE WHEN email_registration_limits.expires_at<=clock_timestamp() THEN clock_timestamp()+interval '1 hour' ELSE email_registration_limits.expires_at END
      WHERE email_registration_limits.expires_at<=clock_timestamp() OR email_registration_limits.attempts<$2 RETURNING attempts`,[key,max]);
    return result.rowCount===1;
  }
  async function admit(request,email){return await consume('ip:'+ipKey(request),6)&&await consume('email:'+email,3);}
  async function cleanup(){
    await pool.query(`DELETE FROM email_registration_pending WHERE id_hash IN (SELECT id_hash FROM email_registration_pending WHERE expires_at<clock_timestamp()-interval '1 hour' LIMIT 100 FOR UPDATE SKIP LOCKED)`);
    await pool.query(`DELETE FROM email_registration_limits WHERE identity_hash IN (SELECT identity_hash FROM email_registration_limits WHERE expires_at<clock_timestamp()-interval '1 hour' LIMIT 100 FOR UPDATE SKIP LOCKED)`);
  }
  async function send(to,code){try{await mailer.sendCode(to,code);}catch{const e=new Error('SMTP unavailable');e.emailDelivery=true;throw e;}}
  const stamp=async(client,idHash,digest)=>{
    const {rows:[row]}=await client.query(`UPDATE email_registration_pending SET code_hash=$2,sent_at=clock_timestamp(),expires_at=clock_timestamp()+interval '15 minutes' WHERE id_hash=$1 RETURNING expires_at,clock_timestamp() AS server_now`,[idHash,digest]);
    return {expiresAt:row.expires_at.toISOString(),serverNow:row.server_now.toISOString()};
  };
  const response=(reply,out)=>reply.code(out.status).send(out.body);
  const limitedMail=reply=>{reply.header('Retry-After','3600');return fail(reply,429,'rate_limited');};
  app.post('/v1/auth/register',{schema:{body:requestBody},config:limited(5)},async(request,reply)=>{
    const username=normalizeUsername(request.body.username),email=normalizeEmail(request.body.email),{password,deviceName='Android'}=request.body;
    if(!validUsername(username)||!validPassword(password)||!validEmail(email))return fail(reply,400,'invalid_registration');
    return mailWork(reply,async()=>{
      if(!await admit(request,email))return limitedMail(reply);
      await cleanup();
      const existing=await pool.query('SELECT id FROM accounts WHERE username=$1 OR lower(email)=$2',[username,email]);
      if(existing.rowCount)return fail(reply,409,'registration_unavailable');
      const result=await passwordWork(()=>hashPassword(password));
      if(result.saturated)return fail(reply,503,'try_again');
      const id=newToken(),idHash=hashToken(id),code=newCode(),digest=codeDigest(mailer.secret,id,code);
      try{
        const info=await transaction(async client=>{
          await client.query('INSERT INTO email_registration_pending(id_hash,username,email,password_hash,device_name,code_hash) VALUES($1,$2,$3,$4,$5,$6)',[idHash,username,email,result.value,deviceName.trim()||'Android',digest]);
          await send(email,code);
          return stamp(client,idHash,digest);
        });
        return reply.code(202).send({verificationId:id,...info});
      }catch(e){if(e.emailDelivery)return unavailable(reply);throw e;}
    });
  });
  app.post('/v1/auth/resend-email',{schema:{body:object({verificationId:idField})},config:limited(5)},async(request,reply)=>mailWork(reply,async()=>{
    const id=request.body.verificationId,idHash=hashToken(id);
    // Read first, then charge persistent budgets outside the delivery transaction.
    const {rows:[initial]}=await pool.query(`SELECT email,attempts,expires_at>clock_timestamp() AS valid,sent_at<=clock_timestamp()-interval '60 seconds' AS ready FROM email_registration_pending WHERE id_hash=$1`,[idHash]);
    if(!initial||!initial.valid||initial.attempts>=MAX_ATTEMPTS)return expired(reply);
    if(!initial.ready){reply.header('Retry-After','60');return fail(reply,429,'resend_cooldown');}
    if(!await admit(request,initial.email))return limitedMail(reply);
    try{
      const out=await transaction(async client=>{
        const {rows:[row]}=await client.query('SELECT * FROM email_registration_pending WHERE id_hash=$1 FOR UPDATE',[idHash]);
        const {rows:[now]}=await client.query('SELECT clock_timestamp() AS time');
        if(!row||row.expires_at<=now.time||row.attempts>=MAX_ATTEMPTS)return {status:410,body:{error:'verification_expired'}};
        if(now.time-row.sent_at<RESEND_SECONDS*1000)return {status:429,body:{error:'resend_cooldown'}};
        let code,digest;
        do{code=newCode();digest=codeDigest(mailer.secret,id,code);}while(equalDigest(digest,row.code_hash));
        // A failed send rolls back, so the previous code and expiry remain unchanged.
        await send(row.email,code);
        return {status:202,body:{verificationId:id,...await stamp(client,idHash,digest)}};
      });
      if(out.status===429)reply.header('Retry-After','60');
      return response(reply,out);
    }catch(e){if(e.emailDelivery)return unavailable(reply);throw e;}
  }));
  app.post('/v1/auth/cancel-registration',{schema:{body:object({verificationId:idField})},config:limited(8)},async(request,reply)=>{
    await pool.query('DELETE FROM email_registration_pending WHERE id_hash=$1',[hashToken(request.body.verificationId)]);
    return reply.code(204).send();
  });
  app.post('/v1/auth/verify-email',{schema:{body:object({verificationId:idField,code:codeField})},config:limited(10)},async(request,reply)=>{
    if(!ready)return unavailable(reply);
    const {verificationId:id,code}=request.body,idHash=hashToken(id);
    const out=await transaction(async client=>{
      const {rows:[row]}=await client.query('SELECT * FROM email_registration_pending WHERE id_hash=$1 FOR UPDATE',[idHash]);
      const {rows:[now]}=await client.query('SELECT clock_timestamp() AS time');
      if(!row||row.expires_at<=now.time||row.attempts>=MAX_ATTEMPTS)return {status:410,body:{error:'verification_expired'}};
      if(!equalDigest(row.code_hash,codeDigest(mailer.secret,id,code))){
        await client.query('UPDATE email_registration_pending SET attempts=attempts+1 WHERE id_hash=$1',[idHash]);
        return {status:row.attempts+1>=MAX_ATTEMPTS?410:400,body:{error:row.attempts+1>=MAX_ATTEMPTS?'verification_expired':'invalid_code'}};
      }
      const {rows:[account]}=await client.query(`INSERT INTO accounts(id,username,email,email_verified_at,password_hash) VALUES($1,$2,$3,clock_timestamp(),$4) ON CONFLICT DO NOTHING RETURNING id,username,email,email_verified_at,role,created_at`,[randomUUID(),row.username,row.email,row.password_hash]);
      await client.query('DELETE FROM email_registration_pending WHERE id_hash=$1',[idHash]);
      if(!account)return {status:409,body:{error:'registration_unavailable'}};
      const tokens=await issue(client,account.id,row.device_name);
      await event(client,account.id,'register',row.device_name);
      return {status:200,body:{account:publicAccount(account),...tokens}};
    });
    return response(reply,out);
  });
}

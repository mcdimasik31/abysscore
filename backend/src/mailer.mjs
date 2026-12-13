import nodemailer from 'nodemailer';

export function smtpOptions(env) {
  if (!env.SMTP_HOST) return null;
  const port=Number(env.SMTP_PORT || 465);
  if (![465,587].includes(port) || !env.SMTP_USER || !env.SMTP_PASSWORD ||
      !/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+$/.test(env.SMTP_FROM || '') ||
      !env.EMAIL_CODE_SECRET || Buffer.byteLength(env.EMAIL_CODE_SECRET)<32)
    throw new Error('Проверьте SMTP и EMAIL_CODE_SECRET.');
  return {host:env.SMTP_HOST,port,secure:port===465,requireTLS:true,
    auth:{user:env.SMTP_USER,pass:env.SMTP_PASSWORD},
    tls:{minVersion:'TLSv1.2',rejectUnauthorized:true}, connectionTimeout:5000,
    greetingTimeout:5000,socketTimeout:8000,dnsTimeout:5000,
    logger:false,debug:false,disableFileAccess:true,disableUrlAccess:true};
}
export function verificationMessage(from,to,code) {
  if (!/^[0-9]{6}$/.test(code)) throw new Error('Invalid code');
  return {from:{name:'ABYSSCORE',address:from},to:{address:to},subject:'ABYSSCORE — подтверждение почты',
    text:'Здравствуйте!\n\nВаш код подтверждения почты в ABYSSCORE: '+code+
      '\n\nВведите эти 6 цифр в приложении. Код действует 15 минут и используется один раз.'+
      '\nНикому не сообщайте код. Если вы не регистрировались, просто проигнорируйте письмо.'};
}
export function createMailer(env=process.env) {
  const options=smtpOptions(env);
  if (!options) return null;
  const transport=nodemailer.createTransport(options);
  return {async sendCode(to,code) {
    const info=await transport.sendMail(verificationMessage(env.SMTP_FROM,to,code));
    if (!info.accepted?.length || info.rejected?.length) throw new Error('SMTP rejected recipient');
  }};
}

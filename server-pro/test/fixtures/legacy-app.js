import {makeApp as actual} from '../../src/app.js';
export async function makeApp(pool,options){
 const app=await actual(pool,options),inject=app.inject.bind(app);
 app.inject=async function(...args){
  const response=await inject(...args),input=args[0];
  if(input?.method==='POST'&&input.url==='/v1/auth/register'&&response.statusCode===201){
   await pool.query("INSERT INTO vpn_subscriptions(account_id,plan_code,expires_at) VALUES($1,'pro',now()+interval '1 day') ON CONFLICT DO NOTHING",[response.json().account.id]);
  }
  return response;
 };
 return app;
}

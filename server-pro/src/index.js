import { createPool } from './db.js';
import { makeApp } from './app.js';
import { databaseReady,runtimeSettings } from './runtime.js';

let pool,app,stopping;
function stop(){
  if(!stopping)stopping=(async()=>{
    try{if(app)await app.close();}
    finally{if(pool)await pool.end();}
  })();
  return stopping;
}
async function shutdown(){
  // Bounded shutdown for the supervisor; never print connection strings or request data.
  const timeout=setTimeout(()=>process.exit(1),30000);
  timeout.unref();
  try{await stop();}catch{process.exitCode=1;}
  finally{clearTimeout(timeout);}
}
try{
  const {host,port}=runtimeSettings();
  pool=createPool();
  if(!await databaseReady(pool))throw new Error('Database not ready');
  app=await makeApp(pool);
  process.once('SIGTERM',()=>void shutdown());
  process.once('SIGINT',()=>void shutdown());
  await app.listen({host,port});
  console.log('ABYSSCORE API listening');
}catch{
  console.error('ABYSSCORE startup failed: check configuration, migrations and database');
  process.exitCode=1;
  await shutdown();
}

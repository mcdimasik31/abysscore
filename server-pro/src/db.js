import pg from 'pg';
export function createPool() {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required');
  const pool=new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 8, connectionTimeoutMillis: 5000,
    statement_timeout: 10000, idle_in_transaction_session_timeout: 30000 });
  // Idle clients may emit errors when PostgreSQL restarts. Do not crash or log secrets.
  pool.on('error',()=>console.error('Database idle connection lost'));
  return pool;
}

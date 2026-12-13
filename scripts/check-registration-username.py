#!/usr/bin/env python3
"""Read-only check of one registration username. No email addresses or credentials are printed."""
import argparse
import json
import os
import re
import subprocess

QUERY = """
import fs from 'node:fs';
import pg from 'pg';
const {username}=JSON.parse(fs.readFileSync(0,'utf8'));
const pool=new pg.Pool({connectionString:process.env.DATABASE_URL,max:1,connectionTimeoutMillis:5000});
try {
  const {rows}=await pool.query(
    "SELECT (email IS NOT NULL AND email<>'') AS email_attached, email_verified_at IS NOT NULL AS email_verified, disabled FROM accounts WHERE username=$1",
    [username]);
  const account=rows[0];
  console.log(JSON.stringify(account ? {
    usernameTaken:true,emailAttached:account.email_attached===true,
    emailVerified:account.email_verified===true,disabled:account.disabled===true
  } : {usernameTaken:false}));
} catch {
  process.exitCode=1;
} finally {
  await pool.end();
}
"""


def inspect_username(username,run=subprocess.run):
    username=username.strip().lower()
    if not re.fullmatch(r"[a-z0-9_]{3,32}",username):
        raise ValueError("Invalid username format.")
    result=run(["docker","exec","-i","backend-api-1","node","--input-type=module","-e",QUERY],
        input=json.dumps({"username":username}),capture_output=True,text=True,timeout=15,check=False)
    if result.returncode:
        raise RuntimeError("Account check failed; no data changed.")
    value=json.loads(result.stdout)
    if not isinstance(value,dict) or type(value.get("usernameTaken")) is not bool:
        raise ValueError("Unexpected account check response.")
    allowed=("usernameTaken","emailAttached","emailVerified","disabled")
    return {key:value[key] for key in allowed if key in value and type(value[key]) is bool}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--username",required=True)
    args=parser.parse_args()
    if os.name!="posix" or os.geteuid()!=0:
        print("Run on the VPS through SSH as root.")
        return 2
    try:
        print(json.dumps(inspect_username(args.username),indent=2))
        return 0
    except Exception:
        print('{"error":"Account check failed; no data changed."}')
        return 1


if __name__=="__main__":
    raise SystemExit(main())

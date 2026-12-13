#!/usr/bin/env python3
"""Read-only public GitHub metadata. No credentials, redirects, git fetch or deployment."""
import http.client,json,re,time,os
from pathlib import Path
from analytics import atomic
ROOT="/repos/mcdimasik31/AbyssCore"
OUT=Path("/var/lib/abysscore/metrics")
SHA=re.compile(r"[a-f0-9]{40}")
WORKFLOWS=("Backend Alpha","Infrastructure Smoke","Android Alpha","Android AWG Experimental","Release Candidate")
MAX=2*1024*1024
def sha(value):
    return value if isinstance(value,str) and SHA.fullmatch(value) else None
def clean(value,limit):
    return "".join(c if c.isprintable() else " " for c in value)[:limit] if isinstance(value,str) else ""
def get(path,missing=False):
    conn=http.client.HTTPSConnection("api.github.com",timeout=8)
    try:
        conn.request("GET",ROOT+path,headers={"User-Agent":"ABYSSCORE-update-monitor","Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"})
        r=conn.getresponse()
        if missing and r.status==404:return None
        if r.status!=200:raise ValueError("GitHub status")
        body=r.read(MAX+1)
        if len(body)>MAX:raise ValueError("response oversized")
        return json.loads(body)
    finally:conn.close()
def workflows(raw,head):
    result=[]
    for name in WORKFLOWS:
        runs=[r for r in raw.get("workflow_runs",[]) if r.get("name")==name and r.get("head_sha")==head and r.get("head_branch")=="main" and r.get("event")=="push" and type(r.get("id")) is int]
        if not runs:
            result.append({"name":name,"state":"missing"});continue
        r=max(runs,key=lambda r:(r["id"],r.get("run_attempt",1)))
        state="success" if r.get("status")=="completed" and r.get("conclusion")=="success" else "failed" if r.get("status")=="completed" else "pending"
        result.append({"name":name,"state":state,"id":r["id"]})
    return result
def compare(base,head):
    if not base:return {"relation":"unknown","commits":[]}
    if base==head:return {"relation":"identical","commits":[]}
    raw=get("/compare/"+base+"..."+head+"?per_page=20",missing=True)
    if not raw:return {"relation":"unknown","commits":[]}
    relation=raw.get("status")
    if relation not in ("ahead","behind","diverged","identical"):return {"relation":"unknown","commits":[]}
    commits=[]
    for item in raw.get("commits",[])[:20]:
        key=sha(item.get("sha"))
        if key:commits.append({"sha":key,"title":clean(item.get("commit",{}).get("message","").split("\n",1)[0],160)})
    count=raw.get("ahead_by")
    return {"relation":relation,"ahead":count if type(count) is int and count>=0 else None,"commits":commits}
def running_revision():
    import subprocess
    try:
        p=subprocess.run(["docker","inspect","--type","container","--format",'{{index .Config.Labels "org.opencontainers.image.revision"}}', "backend-api-1"],capture_output=True,text=True,timeout=3,check=True)
        return sha(p.stdout.strip())
    except (OSError,subprocess.SubprocessError):return None
def snapshot(base):
    head=sha(get("/git/ref/heads/main").get("object",{}).get("sha"))
    if not head:raise ValueError("invalid main")
    checks=workflows(get("/actions/runs?event=push&branch=main&head_sha="+head+"&per_page=100"),head)
    delta=compare(base,head)
    release=get("/releases/latest",missing=True)
    stable=None
    if isinstance(release,dict) and release.get("draft") is False and release.get("prerelease") is False:
        stable={"tag":clean(release.get("tag_name"),80),"publishedAt":clean(release.get("published_at"),40)}
    return {"version":1,"checkedAt":int(time.time()),"state":"available","base":base,"head":head,"checks":checks,"comparison":delta,"latestRelease":stable}
def main():
    os.umask(0o077)
    OUT.mkdir(parents=True,exist_ok=True,mode=0o755)
    try: data=snapshot(running_revision())
    except (OSError,ValueError,TypeError,KeyError,AttributeError,http.client.HTTPException):
        data={"version":1,"checkedAt":int(time.time()),"state":"unavailable"}
    atomic(OUT/"updates.json",data,0o644)
    if data["state"]!="available":raise SystemExit("UPDATE CENTER GitHub metadata unavailable")
    print("UPDATE CENTER snapshot recorded",flush=True)
if __name__=="__main__":main()

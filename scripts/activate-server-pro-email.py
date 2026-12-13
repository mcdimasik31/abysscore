#!/usr/bin/env python3
"""Enable vetted SERVER PRO email signup and the approved eight-character password minimum."""
import hashlib
import importlib.util
import json
from pathlib import Path
import urllib.error
import urllib.request

HELPER_BLOB="f5764d3ac69680a60af5f11969b89eccf3682462"


def helper():
    path=Path(__file__).with_name("install-server-pro-email.py")
    data=path.read_bytes().replace(b"\r\n",b"\n")
    digest=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
    if digest!=HELPER_BLOB:
        raise RuntimeError("Installer helper version mismatch; no services changed.")
    spec=importlib.util.spec_from_file_location("email_installer",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def password_source(data):
    before=b"Array.from(value).length >= 12"
    if data.count(before)!=1:
        raise ValueError("Password policy source requires review.")
    return data.replace(before,b"Array.from(value).length >= 8")


def enabled_environment(data,values,merge):
    merged=merge(data.decode("utf-8"),values)
    line="ABYSSCORE_EMAIL_REGISTRATION=false\n"
    if merged.count(line)!=1:
        raise ValueError("Email feature environment requires review.")
    return merged.replace(line,"ABYSSCORE_EMAIL_REGISTRATION=true\n").encode("utf-8")


def activation(base):
    class Activate(base.Installer):
        def __init__(self):
            super().__init__()
            self.check.EXPECTED["production"]=dict(self.check.EXPECTED["candidate"])
            for name,digest in self.check.EXPECTED["candidate"].items():
                if name.startswith(("src/","db/")):
                    base.BUILD_SOURCE[name]=digest
            original=self.check.container_summary
            def summary(info):
                value=original(info)
                if value["environmentFiles"]==[str(base.LIVE/".env")]:
                    value["environmentFiles"]=[]
                return value
            self.check.container_summary=summary

        def preflight(self):
            super().preflight()
            if base.env_map(self.old).get("ABYSSCORE_EMAIL_REGISTRATION")!="false":
                raise base.InstallError("email_already_enabled_or_requires_review")
            self.security=password_source((base.LIVE/"src/security.js").read_bytes())
            self.new_env=enabled_environment(self.old_env,self.values,base.merge_environment)

        def stage(self):
            self.phase("stage_activation")
            base.atomic_write(base.LIVE/"src/security.js",self.security,self.records["src/security.js"]["mode"])
            base.atomic_write(base.LIVE/".env",self.new_env)

        def verify_plan(self):
            self.phase("verify_activation_plan")
            self.after=self.model()
            before=json.loads(json.dumps(self.before));after=json.loads(json.dumps(self.after))
            for model in (before,after):
                model["services"]["api"]["environment"].pop("ABYSSCORE_EMAIL_REGISTRATION",None)
            if before!=after or self.after["services"]["api"]["environment"].get("ABYSSCORE_EMAIL_REGISTRATION")!="true":
                raise base.InstallError("unexpected_activation_plan")

        def build(self):
            self.phase("build_api")
            self.call(self.compose+["build","api"],"build_api",timeout=900,capture=False)

        def migrate(self):
            # Migration 023 was verified during installation. Activation has no schema changes.
            self.phase("verify_existing_schema")
            query="SELECT to_regclass('email_registration_pending') IS NOT NULL AND to_regclass('email_registration_limits') IS NOT NULL"
            result=self.call(["docker","exec",self.db_id,"sh","-c",
                'PGPASSWORD="$POSTGRES_PASSWORD" exec psql --no-password -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -v ON_ERROR_STOP=1 -c "$1"',
                "schema-check",query],"verify_email_schema")
            if result.strip()!=b"t":
                raise base.InstallError("email_schema_missing")

        def verify(self):
            self.phase("verify_activation")
            self.health()
            current=self.inspect("backend-api-1")
            base.assert_effective_environment(self.after["services"]["api"]["environment"],base.env_map(current),
                base.env_map(self.inspect(current["Image"],image=True)))
            code=("const s=await import('./src/security.js');const m=await import('./src/email-registration.js');"
                  "if(process.env.ABYSSCORE_EMAIL_REGISTRATION!=='true'||!s.validPassword('abcdefgh')||"
                  "s.validPassword('abcdefg')||!await m.createRegistrationMailer())process.exit(1);"
                  "console.log('EMAIL_ACTIVATED')")
            output=self.call(["docker","exec","backend-api-1","node","--input-type=module","-e",code],"verify_policy")
            if output.strip()!=b"EMAIL_ACTIVATED":
                raise base.InstallError("activation_not_ready")
            request=urllib.request.Request("http://127.0.0.1:18080/v1/auth/resend-email",
                data=b'{"verificationId":"invalid"}',headers={"Content-Type":"application/json"})
            try:
                urllib.request.urlopen(request,timeout=10)
                raise base.InstallError("unexpected_verification_response")
            except urllib.error.HTTPError as error:
                if error.code!=400:
                    raise base.InstallError("verification_route_not_ready") from None
            if self.call(self.compose+["ps","--quiet","db"],"verify_database_identity").decode().strip()!=self.db_id:
                raise base.InstallError("database_container_changed")

        def finish(self,status,reason=None):
            self.state.update(status=status,phase=status)
            if status=="installed":
                self.state.update(emailRegistrationEnabled=True,passwordMinimum=8,apiHealthy=True)
            if reason:
                self.state["reason"]=reason
            self.phase(status)
    return Activate


def main():
    base=helper()
    base.STATUS=Path("/root/abysscore-email-activation-status.json")
    base.BACKUPS=Path("/root/abysscore-email-activation-backups")
    base.FILES=("src/security.js",)
    base.Installer=activation(base)
    return base.main()


if __name__=="__main__":
    raise SystemExit(main())

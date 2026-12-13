#!/usr/bin/env python3
"""Exercise deployment boundaries and rollback without Docker or a live database."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

FILE = Path(__file__).with_name('install-server-pro-email.py')
spec = importlib.util.spec_from_file_location('install_email', FILE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def mail():
    return dict(SMTP_HOST='smtp.gmail.com', SMTP_PORT='465', SMTP_USER='example@gmail.com',
                SMTP_FROM='example@gmail.com', SMTP_PASSWORD='a'*16, EMAIL_CODE_SECRET='b'*64)


def plan():
    return {'services': {'api': {'environment': {'DATABASE_URL': 'unchanged', 'MFA_ENCRYPTION_KEY': 'unchanged'},
                                 'ports': ['127.0.0.1:18080:8080'], 'volumes': ['metrics:/metrics']},
                         'db': {'image': 'postgres:17-alpine', 'volumes': ['db:/data']}},
            'volumes': {'db': {}, 'metrics': {}}}


class BoundaryTests(unittest.TestCase):
    def test_pinned_checker_matches(self):
        self.assertTrue(module.checker().EXPECTED['candidate'])

    def test_mail_configuration_validates_without_exposing_values(self):
        good = mail()
        self.assertEqual(module.smtp_values(''.join(f'{k}={v}\n' for k,v in good.items())), good)
        for key, value in [('SMTP_HOST','evil.invalid'), ('SMTP_PORT','25'),
                           ('SMTP_PASSWORD','short'), ('EMAIL_CODE_SECRET','bad'),
                           ('SMTP_FROM','someone@gmail.com'), ('SMTP_USER','name\rInjected')]:
            with self.subTest(key=key):
                values = {**good, key:value}
                with self.assertRaisesRegex(module.InstallError, '^smtp_settings_invalid$'):
                    module.smtp_values(''.join(f'{k}={v}\n' for k,v in values.items()))
        with self.assertRaises(module.InstallError):
            module.smtp_values(''.join(f'{k}={v}\n' for k,v in good.items())+'SMTP_PORT=465\n')

    def test_environment_preserves_credentials_and_disables_feature(self):
        old = '# keep comment\nDATABASE_URL="postgres://old"\nMFA_ENCRYPTION_KEY=original\nABYSSCORE_EMAIL_REGISTRATION=true\nSMTP_HOST=old\nexport SMTP_HOST=duplicate\nOTHER=last'
        merged = module.merge_environment(old, mail())
        self.assertIn('# keep comment\nDATABASE_URL="postgres://old"\nMFA_ENCRYPTION_KEY=original\n', merged)
        self.assertIn('OTHER=last\n', merged)
        self.assertEqual(merged.count('SMTP_HOST='),1)
        self.assertIn('ABYSSCORE_EMAIL_REGISTRATION=false\n',merged)
        self.assertEqual(module.merge_environment(merged, mail()),merged)

    def test_only_mail_settings_can_change(self):
        before = plan()
        after = copy.deepcopy(before)
        after['services']['api']['environment'].update(mail(), ABYSSCORE_EMAIL_REGISTRATION='false')
        module.assert_preserved_plan(before, after, mail())
        self.assertEqual(before, plan())
        for edit in ('db','ports','volumes','database','mfa'):
            changed=copy.deepcopy(after)
            if edit=='db': changed['services']['db']['image']='other'
            elif edit=='ports': changed['services']['api']['ports']=[]
            elif edit=='volumes': changed['volumes']['db']={'name':'other'}
            elif edit=='database': changed['services']['api']['environment']['DATABASE_URL']='changed'
            else: changed['services']['api']['environment'].pop('MFA_ENCRYPTION_KEY')
            with self.subTest(edit=edit), self.assertRaisesRegex(module.InstallError,'unexpected_compose_change'):
                module.assert_preserved_plan(before,changed,mail())
        after['services']['api']['environment']['ABYSSCORE_EMAIL_REGISTRATION']='true'
        with self.assertRaisesRegex(module.InstallError,'must_remain_disabled'):
            module.assert_preserved_plan(before,after,mail())

    def test_running_environment_must_be_reproducible(self):
        module.assert_effective_environment({'DB':'existing'},{'DB':'existing','NODE_VERSION':'24'},{'NODE_VERSION':'24'})
        for actual in ({'DB':'changed'}, {'DB':'existing','MFA':'unrecorded'}):
            with self.assertRaises(module.InstallError):
                module.assert_effective_environment({'DB':'existing'},actual,{})

    def test_atomic_failure_keeps_original(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'env'
            path.write_bytes(b'old')
            with patch.object(module.os,'replace',side_effect=OSError('disk error')):
                with self.assertRaises(OSError): module.atomic_write(path,b'new')
            self.assertEqual(path.read_bytes(),b'old')
            self.assertEqual(list(Path(folder).iterdir()),[path])
            module.atomic_write(path,b'new')
            self.assertEqual(path.read_bytes(),b'new')
            if os.name=='posix': self.assertEqual(path.stat().st_mode & 0o777,0o600)

    @unittest.skipUnless(os.name=='posix','POSIX symlink guard')
    def test_symlink_destination_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'target'; target.write_bytes(b'keep')
            link=Path(folder)/'link'; link.symlink_to(target)
            with self.assertRaises(module.InstallError): module.atomic_write(link,b'replace')
            self.assertEqual(target.read_bytes(),b'keep')


class FakeOperations:
    steps=('preflight','backup','stage','verify_plan','build','migrate','restart','verify')
    def __init__(self, fail=None, rollback_error=False):
        self.fail=fail; self.rollback_error=rollback_error; self.events=[]; self.result=None
    def __getattr__(self,name):
        if name not in self.steps: raise AttributeError(name)
        def action():
            self.events.append(name)
            if name==self.fail: raise module.InstallError(name+'_failed')
        return action
    def rollback(self):
        self.events.append('rollback')
        if self.rollback_error: raise OSError('private details')
    def finish(self,status,reason=None): self.result=(status,reason)


class RecoveryTests(unittest.TestCase):
    def test_success_and_phase_order(self):
        ops=FakeOperations()
        self.assertEqual(module.execute_install(ops),0)
        self.assertEqual(ops.events,list(ops.steps))
        self.assertEqual(ops.result,('installed',None))

    def test_failures_before_backup_do_not_touch_services(self):
        for step in ('preflight','backup'):
            ops=FakeOperations(fail=step)
            self.assertEqual(module.execute_install(ops),1)
            self.assertNotIn('rollback',ops.events)
            self.assertEqual(ops.result[0],'failed_before_changes')

    def test_every_failure_after_staging_attempts_rollback(self):
        for step in FakeOperations.steps[2:]:
            with self.subTest(step=step):
                ops=FakeOperations(fail=step)
                self.assertEqual(module.execute_install(ops),1)
                self.assertEqual(ops.events[-1],'rollback')
                self.assertEqual(ops.result,('rolled_back',step+'_failed'))
                self.assertNotIn('verify',ops.events if step!='verify' else [])

    def test_failed_rollback_is_reported_for_manual_recovery(self):
        ops=FakeOperations(fail='verify',rollback_error=True)
        module.execute_install(ops)
        self.assertEqual(ops.result,('manual_recovery','verify_failed'))

    def test_rollback_restores_files_and_image_without_database_restore(self):
        for changed in (False,True):
            with self.subTest(api_changed=changed), tempfile.TemporaryDirectory() as folder:
                root=Path(folder); live=root/'live'; saved=root/'backup'
                (saved/'source').mkdir(parents=True); live.mkdir()
                (saved/'source'/'.env').write_bytes(b'old credentials')
                (live/'.env').write_bytes(b'new credentials')
                (live/'email.js').write_bytes(b'new module')
                ops=module.Installer.__new__(module.Installer)
                ops.folder=saved; ops.api_changed=changed; ops.compose=['docker','compose']
                ops.old={'Image':'sha256:old','Config':{'Image':'backend-api'}}
                ops.records={'.env':{'existed':True,'mode':0o600},'email.js':{'existed':False},
                             'compose.server-pro.yaml':{'existed':True,'mode':0o644}}
                calls=[]
                ops.phase=lambda _:None
                ops.health=lambda:calls.append(['health'])
                ops.call=lambda args,*a,**k:calls.append(args)
                with patch.object(module,'LIVE',live): ops.rollback()
                self.assertEqual((live/'.env').read_bytes(),b'old credentials')
                self.assertFalse((live/'email.js').exists())
                self.assertEqual(any('up' in c for c in calls),changed)
                self.assertFalse(any('pg_restore' in c for c in calls))
                self.assertFalse(any('db' in c or 'down' in c for c in calls))
                self.assertEqual(calls[-1],['health'])


if __name__=='__main__':
    unittest.main()

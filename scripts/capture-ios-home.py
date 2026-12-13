#!/usr/bin/env python3
"""Capture real iOS Simulator Debug fixtures, with no account, token or VPN connection."""
import json
from pathlib import Path
import subprocess
import time

def run(*args,check=True):return subprocess.run(args,check=check,capture_output=True,text=True)
data=json.loads(run('xcrun','simctl','list','devices','available','--json').stdout)
devices=[device for group in data['devices'].values() for device in group if device.get('isAvailable') and 'iPhone' in device['name']]
assert devices,'No iPhone Simulator available'
selected=next((d for d in devices if 'SE (3rd' in d['name']),devices[0])['udid']
run('xcrun','simctl','boot',selected,check=False)
run('xcrun','simctl','bootstatus',selected,'-b')
run('xcrun','simctl','install',selected,'ios/build/Build/Products/Debug-iphonesimulator/ABYSSCORE.app')
out=Path('ios-previews');out.mkdir(exist_ok=True)
for subscribed in (True,False):
    for dark in (False,True):
        run('xcrun','simctl','terminate',selected,'app.abysscore.vpn',check=False)
        args=['xcrun','simctl','launch',selected,'app.abysscore.vpn','--home-preview']
        if not subscribed:args+=['--empty']
        if dark:args+=['--dark']
        run(*args)
        time.sleep(3)
        name=('home' if subscribed else 'no-subscription')+('-dark' if dark else '-light')+'.png'
        run('xcrun','simctl','io',selected,'screenshot',str(out/name))
for dark in (False,True):
    run('xcrun','simctl','terminate',selected,'app.abysscore.vpn',check=False)
    args=['xcrun','simctl','launch',selected,'app.abysscore.vpn','--email-preview']
    if dark:args+=['--dark']
    run(*args)
    time.sleep(4)
    name='email-verification'+('-dark' if dark else '-light')+'.png'
    run('xcrun','simctl','io',selected,'screenshot',str(out/name))
for login in (False,True):
    for dark in (False,True):
        run('xcrun','simctl','terminate',selected,'app.abysscore.vpn',check=False)
        args=['xcrun','simctl','launch',selected,'app.abysscore.vpn','--auth-preview']
        if login:args+=['--login']
        if dark:args+=['--dark']
        run(*args)
        time.sleep(4)
        name=('login' if login else 'registration')+('-dark' if dark else '-light')+'.png'
        run('xcrun','simctl','io',selected,'screenshot',str(out/name))
for dark in (False,True):
    run('xcrun','simctl','terminate',selected,'app.abysscore.vpn',check=False)
    args=['xcrun','simctl','launch',selected,'app.abysscore.vpn','--devices-preview']
    if dark:args+=['--dark']
    run(*args)
    time.sleep(3)
    run('xcrun','simctl','io',selected,'screenshot',str(out/('devices'+('-dark' if dark else '-light')+'.png')))
for dark in (False,True):
    run('xcrun','simctl','terminate',selected,'app.abysscore.vpn',check=False)
    args=['xcrun','simctl','launch',selected,'app.abysscore.vpn','--purchase-preview']
    if dark:args+=['--dark']
    run(*args)
    time.sleep(3)
    run('xcrun','simctl','io',selected,'screenshot',str(out/('purchase'+('-dark' if dark else '-light')+'.png')))
run('xcrun','simctl','shutdown',selected)
print('Home, email, registration and login iOS Simulator previews captured.')

#!/usr/bin/env python3
"""Capture actual Debug UI and verify that the subscription gate cannot be dismissed."""
import glob
from pathlib import Path
import re
import subprocess
import time
import xml.etree.ElementTree as ET

out=Path('ui-previews'); out.mkdir(exist_ok=True)
def adb(*args):
    return subprocess.check_output(['adb',*args])
def hierarchy():
    adb('shell','uiautomator','dump','/sdcard/abysscore-ui.xml')
    return adb('exec-out','cat','/sdcard/abysscore-ui.xml').decode('utf8')
def wait_for(value):
    for _ in range(12):
        xml=hierarchy()
        if value in xml:return xml
        time.sleep(0.5)
    raise AssertionError('Expected UI content: '+value)
def tap(xml,description):
    node=next(node for node in ET.fromstring(xml).iter('node') if node.get('content-desc')==description or node.get('text')==description)
    x1,y1,x2,y2=map(int,re.findall(r'\d+',node.get('bounds')))
    adb('shell','input','tap',str((x1+x2)//2),str((y1+y2)//2))
def capture(name):
    (out/(name+'.png')).write_bytes(adb('exec-out','screencap','-p'))

adb('install','-r',glob.glob('apk/**/*.apk',recursive=True)[0])
for subscribed in (True,False):
    for dark in (False,True):
        name=('home' if subscribed else 'no-subscription')+('-dark' if dark else '-light')
        adb('shell','am','force-stop','app.abysscore.vpn')
        adb('shell','am','start','-n','app.abysscore.vpn/.HomePreviewActivity',
            '--es','scenario','active' if subscribed else 'empty','--ez','dark',str(dark).lower())
        xml=wait_for('Включить VPN' if subscribed else 'Купить подписку')
        time.sleep(0.7)
        capture(name)
        if not subscribed:
            adb('shell','input','keyevent','4')
            wait_for('Купить подписку')
            adb('shell','input','tap','10','350')
            xml=wait_for('Купить подписку')
            tap(xml,'Купить подписку')
            wait_for('Покупка подписки')
            adb('shell','input','keyevent','4')
            wait_for('Купить подписку')
        else:
            tap(xml,'Включить VPN')
            time.sleep(0.5)
            # Preview must never start a real VPN service, even with fixtures.
            services=adb('shell','dumpsys','activity','services','app.abysscore.vpn').decode('utf8')
            assert 'VpnConnectionService' not in services
print('Four UI captures, non-dismissible gate, purchase return and read-only previews: OK')

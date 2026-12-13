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
    xml=''
    for _ in range(24):
        try:
            xml=hierarchy()
            root=ET.fromstring(xml)
        except (ET.ParseError, subprocess.CalledProcessError):
            # Window transitions can briefly expose no accessibility root.
            time.sleep(0.5)
            continue
        # A fresh emulator displays Android's one-time immersive-mode tutorial above the app.
        if any(node.get('resource-id')=='android:id/immersive_cling_title' for node in root.iter('node')):
            button=next(node for node in root.iter('node') if node.get('resource-id')=='android:id/ok')
            x1,y1,x2,y2=map(int,re.findall(r'\d+',button.get('bounds')))
            adb('shell','input','tap',str((x1+x2)//2),str((y1+y2)//2))
            time.sleep(0.5)
            continue
        if any(value in (node.get('content-desc','')+' '+node.get('text','')) for node in root.iter('node')):return xml
        time.sleep(0.5)
    capture('failure')
    (out/'failure.xml').write_text(xml,encoding='utf8')
    print(xml,flush=True)
    print(adb('logcat','-d','-s','AndroidRuntime:E').decode('utf8',errors='replace')[-16000:],flush=True)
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
        time.sleep(2)
        capture(name)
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

for dark in (False,True):
    adb('shell','am','force-stop','app.abysscore.vpn')
    adb('shell','am','start','-n','app.abysscore.vpn/.HomePreviewActivity','--es','scenario','email','--ez','dark',str(dark).lower())
    xml=wait_for('Подтвердить почту')
    capture('email-verification'+('-dark' if dark else '-light'))
    adb('shell','input','keyevent','4')
    xml=wait_for('Подтвердить почту')
    tap(xml,'Код подтверждения почты из 6 цифр')
    adb('shell','input','text','012345')
    xml=wait_for('Подтвердить почту')
    tap(xml,'Подтвердить почту')
    xml=wait_for('Подтвердить почту')
    adb('shell','input','keyevent','4') # hide numeric keyboard, preserving the dialog
    xml=wait_for('Отменить регистрацию')
    tap(xml,'Отменить регистрацию')
    wait_for('РЕГИСТРАЦИЯ')
for login in (False,True):
    for dark in (False,True):
        scenario='login' if login else 'registration'
        adb('shell','am','force-stop','app.abysscore.vpn')
        adb('shell','am','start','-n','app.abysscore.vpn/.HomePreviewActivity',
            '--es','scenario',scenario,'--ez','dark',str(dark).lower())
        xml=wait_for('АВТОРИЗАЦИЯ' if login else 'РЕГИСТРАЦИЯ')
        root=ET.fromstring(xml)
        fields=[n for n in root.iter('node') if n.get('class')=='android.widget.EditText']
        assert len(fields)==(2 if login else 3),scenario
        bounds=[list(map(int,re.findall(r'\d+',n.get('bounds')))) for n in fields]
        assert len({(b[0],b[2]) for b in bounds})==1,(scenario,bounds)
        capture(scenario+('-dark' if dark else '-light'))
for dark in (False,True):
    adb('shell','am','force-stop','app.abysscore.vpn')
    adb('shell','am','start','-n','app.abysscore.vpn/.HomePreviewActivity','--es','scenario','devices','--ez','dark',str(dark).lower())
    xml=wait_for('Занято 2 из 10')
    root=ET.fromstring(xml)
    assert any(n.get('text')=='Создать приглашение' and n.get('enabled')=='false' for n in root.iter('node')) or any(n.get('text')=='Перевыпустить ключ' and n.get('enabled')=='false' for n in root.iter('node'))
    capture('devices'+('-dark' if dark else '-light'))
for dark in (False,True):
    adb('shell','am','force-stop','app.abysscore.vpn')
    adb('shell','am','start','-n','app.abysscore.vpn/.HomePreviewActivity','--es','scenario','purchase','--ez','dark',str(dark).lower())
    xml=wait_for('FAMILY')
    capture('purchase'+('-dark' if dark else '-light'))
    root=ET.fromstring(xml)
    family=next(n.get('text') for n in root.iter('node') if 'FAMILY' in n.get('text',''))
    tap(xml,family)
    wait_for('490 ₽')
    capture('purchase-family'+('-dark' if dark else '-light'))
print('Home gate, aligned auth fields, read-only device and purchase previews: OK')

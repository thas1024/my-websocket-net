import pathlib,subprocess,time,json,os,signal,shutil
r=pathlib.Path('/root/wsnet-network-resilience-20261110');info=r/'h2-recovery-bounded-target-info.json'
if info.exists():
 old=json.loads(info.read_text());p=pathlib.Path('/proc')/str(old['pid'])/'cmdline'
 if p.exists():
  cmd=p.read_bytes();assert b'/root/wsnet-network-resilience-20261110/h2-recovery-bounded-target.py' in cmd;os.kill(old['pid'],signal.SIGTERM)
 shutil.copyfile(info,r/'h2-recovery-bounded-target-preflight-info.json');info.unlink()
 if (r/'h2-recovery-bounded-target-result.json').exists():shutil.copyfile(r/'h2-recovery-bounded-target-result.json',r/'h2-recovery-bounded-target-preflight-result.json');(r/'h2-recovery-bounded-target-result.json').unlink()
f=(r/'h2-recovery-bounded-target.log').open('w');subprocess.Popen(['python3',str(r/'h2-recovery-bounded-target.py')],stdin=subprocess.DEVNULL,stdout=f,stderr=f,start_new_session=True)
for i in range(80):
 try:v=json.loads(info.read_text());assert v['port'];print('TARGET_READY');break
 except (OSError,ValueError):time.sleep(.05)
else:raise SystemExit(1)

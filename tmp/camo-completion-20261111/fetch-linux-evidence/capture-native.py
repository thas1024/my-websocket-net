import json,os,pathlib,signal,subprocess,sys,time
r=pathlib.Path('/root/wsnet-fetch-native-20261111')
if sys.argv[1]=='start':
 r.mkdir(exist_ok=False)
 for iface,name,port in [('eth0','actual-front',8443),('lo','upstream-loopback',18443)]:
  subprocess.Popen([sys.executable,__file__,'worker',iface,name,str(port)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
 for i in range(50):
  if len(list(r.glob('*.pid')))==2:break
  time.sleep(.1)
 assert len(list(r.glob('*.pid')))==2;print('CAPTURE_STARTED')
elif sys.argv[1]=='worker':
 iface,name,port=sys.argv[2:]
 with (r/(name+'.log')).open('w') as log:
  p=subprocess.Popen(['tcpdump','-i',iface,'-s','0','-U','-w',str(r/(name+'.pcap')),'tcp','port',port],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT);(r/(name+'.pid')).write_text(str(p.pid))
  try:code=p.wait(timeout=480)
  except subprocess.TimeoutExpired:p.send_signal(signal.SIGINT);code=p.wait(timeout=10)
  (r/(name+'.exit')).write_text(str(code))
elif sys.argv[1]=='stop':
 for f in r.glob('*.pid'):
  p=int(f.read_text());cmd=pathlib.Path('/proc')/str(p)/'cmdline'
  if cmd.exists():
   data=cmd.read_bytes();assert b'tcpdump' in data and str(r/(f.stem+'.pcap')).encode() in data;os.kill(p,signal.SIGINT)
 for i in range(50):
  if len(list(r.glob('*.exit')))==2:break
  time.sleep(.1)
 print(json.dumps({f.name:f.read_text() for f in r.glob('*.exit')}))

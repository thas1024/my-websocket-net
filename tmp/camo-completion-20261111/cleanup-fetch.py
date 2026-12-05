import pathlib,json,os,signal,time
result=[]
for name,script in [('wsnet-fetch-http-target-20261111','http-target.py'),('wsnet-fetch-http-target-release-20261111','http-target-release.py')]:
 root=pathlib.Path('/root')/name;info=json.loads((root/'info.json').read_text());pid=info['pid'];cmd=pathlib.Path('/proc')/str(pid)/'cmdline';args=cmd.read_bytes().split(b'\0') if cmd.exists() else []
 expected=('/root/wsnet-fetch-headers-20261111/'+script).encode();owned=expected in args
 if owned:os.kill(pid,signal.SIGTERM)
 result.append({'target':name,'owned_process_stopped':owned,'already_exited':not args,'unrelated_pid_not_touched':bool(args) and not owned})
time.sleep(.3)
for row in result:
 p=pathlib.Path('/root')/row['target']/'result.json';data=json.loads(p.read_text());row['requests']=data['requests']
print(json.dumps(result))

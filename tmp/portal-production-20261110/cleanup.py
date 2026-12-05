import pathlib,os,signal,json
r=pathlib.Path('/root/wsnet-network-resilience-20261110');pid=int((r/'portal-target.pid').read_text());p=pathlib.Path('/proc')/str(pid)/'cmdline';result={'pid':pid,'status':'already-exited'}
if p.exists():
 cmd=p.read_bytes();assert b'/root/wsnet-network-resilience-20261110/target.py' in cmd, 'target identity mismatch';os.kill(pid,signal.SIGTERM);result['status']='task-target-stopped'
print(json.dumps(result))

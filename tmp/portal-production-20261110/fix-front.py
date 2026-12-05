import pathlib,hashlib,json,subprocess,shutil,time
p=pathlib.Path('/proc/2717411/root/www/sites/wsnet.thas.cc/proxy/root.conf');s=p.read_text();assert 'proxy_read_timeout' not in s and s.count('proxy_pass http://127.0.0.1:18443;')==1
stamp=time.strftime('%Y%m%d-%H%M%S');b=p.with_name('root.conf.bak-'+stamp);shutil.copy2(p,b);new=s.replace('proxy_pass http://127.0.0.1:18443;','proxy_pass http://127.0.0.1:18443;\n    proxy_read_timeout 960s;');p.write_text(new)
r=pathlib.Path('/root/wsnet-network-resilience-20261110');result={'before_sha256':hashlib.sha256(s.encode()).hexdigest(),'backup':str(b),'setting':'proxy_read_timeout 960s;'}
try:
 for name,args in [('syntax',['-t']),('reload',['-s','reload'])]:
  task=subprocess.run(['docker','exec','openresty','/usr/local/openresty/bin/openresty']+args,capture_output=True,text=True);(r/('portal-'+name+'.log')).write_text(task.stdout+task.stderr);result[name]=task.returncode;assert task.returncode==0,name
 result['after_sha256']=hashlib.sha256(p.read_bytes()).hexdigest()
except Exception:
 shutil.copy2(b,p);result['restored']=True;raise
finally:(r/'portal-front-change.json').write_text(json.dumps(result,indent=2))
print(json.dumps(result))

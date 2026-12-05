import pathlib,subprocess,json,hashlib,shutil,time
p=pathlib.Path('/proc/2717411/root/www/sites/wsnet.thas.cc/proxy/root.conf');old=p.read_text();assert old.count('location ^~ / {')==1 and 'location = /api/stream' not in old and 'proxy_read_timeout 960s;' in old
stamp=time.strftime('%Y%m%d-%H%M%S');b=p.with_name('root.conf.bak-stream-'+stamp);shutil.copy2(p,b)
block=old.replace('location ^~ / {','location = /api/stream {',1).replace('    proxy_pass http://127.0.0.1:18443;','    proxy_buffering off;\n    proxy_buffer_size 16k;\n    proxy_buffers 8 16k;\n    proxy_busy_buffers_size 32k;\n    proxy_pass http://127.0.0.1:18443;',1);p.write_text(old+'\n\n'+block+'\n');r=pathlib.Path('/root/wsnet-network-resilience-20261110');result={'backup':str(b),'before_sha256':hashlib.sha256(old.encode()).hexdigest(),'location':'/api/stream','buffer':'16k','buffering':'off','stamp':stamp}
try:
 for name,args in [('syntax',['-t']),('reload',['-s','reload'])]:
  t=subprocess.run(['docker','exec','openresty','/usr/local/openresty/bin/openresty']+args,capture_output=True,text=True);(r/('stream-buffer-'+name+'.log')).write_text(t.stdout+t.stderr);result[name]=t.returncode;assert t.returncode==0,name
 result['after_sha256']=hashlib.sha256(p.read_bytes()).hexdigest()
except Exception:
 shutil.copy2(b,p);result['restored']=True;raise
finally:(r/'stream-buffer-change.json').write_text(json.dumps(result,indent=2))
print(json.dumps(result))

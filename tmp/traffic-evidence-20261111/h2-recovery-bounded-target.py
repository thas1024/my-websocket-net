import signal,subprocess,ipaddress,pathlib,socket,threading,time,json,hashlib,struct,os
signal.alarm(90);r=pathlib.Path('/root/wsnet-network-resilience-20261110');addresses=json.loads(subprocess.check_output(['ip','-6','-j','address','show','dev','eth0','scope','global']));address=next(a['local'] for interface in addresses for a in interface['addr_info'] if a['scope']=='global' and ipaddress.ip_address(a['local']).is_global);route=subprocess.check_output(['ip','-6','route','get',address],text=True);assert 'local' in route and 'dev lo' in route;listener=socket.socket(socket.AF_INET6);listener.bind((address,0));listener.listen(1);listener.settimeout(60);result={'pid':os.getpid(),'port':listener.getsockname()[1],'address':address,'route':route};(r/'h2-recovery-bounded-target-info.json').write_text(json.dumps(result));
def chunk(i,n,salt):return struct.pack('!I',i)+bytes((j+i*salt)%256 for j in range(n-4))
try:
 c,peer=listener.accept();assert ipaddress.ip_address(peer[0])==ipaddress.ip_address(address),'unexpected target source';c.settimeout(20);result['connections']=1;result['peer']=peer;result['started']=time.time()
 def receive():
  try:
   data=b''
   while True:
    b=c.recv(65536)
    if not b:break
    data+=b
   expected=b''.join(chunk(i,4096,37) for i in range(128));result['upload_bytes']=len(data);result['upload_equal']=data==expected;result['upload_sha256']=hashlib.sha256(data).hexdigest()
  except Exception as e:result['upload_error']=repr(e)
 t=threading.Thread(target=receive);t.start();sent=0
 for i in range(256):b=chunk(i,8192,13);c.sendall(b);sent+=len(b);result["download_sent"]=sent;time.sleep(.125)
 result['download_sent']=sent;t.join(22);assert not t.is_alive(),'upload worker failed to exit';c.close();result['ended']=time.time();result['passed']=result.get('upload_equal') is True
except Exception as e:result.update(passed=False,error=repr(e))
finally:listener.close();(r/'h2-recovery-bounded-target-result.json').write_text(json.dumps(result,indent=2))

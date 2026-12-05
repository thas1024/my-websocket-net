import socket,threading,time,pathlib,os
root=pathlib.Path('/root/wsnet-network-resilience-20261110');(root/'portal-target.pid').write_text(str(os.getpid()));s=socket.socket();s.bind(('127.0.0.1',28085));s.listen();s.settimeout(1);end=time.time()+240
print('ready',flush=True)
def handle(c):
 try:
  for i in range(45):c.sendall(b'Z'*32);time.sleep(.2)
 except OSError:pass
 finally:c.close()
while time.time()<end:
 try:c,_=s.accept();threading.Thread(target=handle,args=(c,),daemon=True).start()
 except socket.timeout:pass

import base64,hashlib,http.server,ipaddress,json,pathlib,signal,socket,subprocess,sys,time,os
r=pathlib.Path('/root/wsnet-fetch-http-target-release-20261111');r.mkdir(exist_ok=False)
interfaces=json.loads(subprocess.check_output(['ip','-6','-j','address','show','dev','eth0','scope','global']));address=next(a['local'] for i in interfaces for a in i['addr_info'] if a['scope']=='global' and ipaddress.ip_address(a['local']).is_global);route=subprocess.check_output(['ip','-6','route','get',address],text=True);assert 'local' in route and 'dev lo' in route;events=[]
class Handler(http.server.BaseHTTPRequestHandler):
 protocol_version='HTTP/1.1'
 def setup(self):
  super().setup();self.connection.settimeout(10)
 def log_message(self,*args):pass
 def respond(self,status,body,content_type):
  assert ipaddress.ip_address(self.client_address[0])==ipaddress.ip_address(address)
  self.send_response(status);self.send_header('Content-Length',str(len(body)));self.send_header('Content-Type',content_type);self.send_header('Connection','close');self.end_headers();self.wfile.write(body);self.close_connection=True
 def do_GET(self):
  body=bytes(97+i%26 for i in range(262144)) if self.path=='/range/262144' else b'<h1>Example Domain</h1>'
  self.respond(200,body,'application/octet-stream');events.append({'at':time.time(),'method':'GET','path':self.path,'bytes':len(body)})
 def do_POST(self):
  n=int(self.headers.get('Content-Length','0'));assert n==65536;body=self.rfile.read(n);assert body==bytes((i*37+11)%256 for i in range(65536))
  reply=json.dumps({'data':'data:application/octet-stream;base64,'+base64.urlsafe_b64encode(body).decode()}).encode();self.respond(200,reply,'application/json');events.append({'at':time.time(),'method':'POST','bytes':n,'sha256':hashlib.sha256(body).hexdigest()})
class Server(http.server.ThreadingHTTPServer):
 address_family=socket.AF_INET6
 daemon_threads=True
 def verify_request(self,request,client_address):return ipaddress.ip_address(client_address[0])==ipaddress.ip_address(address)
server=Server((address,0),Handler);(r/'info.json').write_text(json.dumps({'pid':os.getpid(),'address':address,'port':server.server_address[1],'route':route}))
def stop(*args):raise SystemExit(0)
signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGALRM,stop);signal.alarm(240)
try:server.serve_forever(poll_interval=.25)
finally:server.server_close();(r/'result.json').write_text(json.dumps({'events':events,'requests':len(events),'pid':os.getpid()},indent=2))

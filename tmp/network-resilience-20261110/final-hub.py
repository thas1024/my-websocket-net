import pathlib,re,urllib.request,base64,json,hashlib
p=pathlib.Path('/etc/wsnet/server.toml');block=re.search(r'(?ms)^\[server\.admin\]\s*\n(.*?)(?=^\[|\Z)',p.read_text()).group(1);keyfile=re.search(r'key_file\s*=\s*"([^"]+)"',block).group(1);key=pathlib.Path(keyfile).read_text().strip();req=urllib.request.Request('http://192.168.100.71:18444/api/state');req.add_header('Authorization','Basic '+base64.b64encode((':'+key).encode()).decode())
with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=5) as response:v=json.load(response)
print(json.dumps({'online':v.get('online'),'running_exe_sha256':hashlib.sha256(pathlib.Path('/proc/1654901/exe').read_bytes()).hexdigest()}))

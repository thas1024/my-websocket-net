import json,pathlib,re
p=pathlib.Path('/proc/2717411/root/www/sites/wsnet.thas.cc/log/access.log')
rows=[]
with p.open('rb') as f:
 f.seek(0,2);f.seek(max(0,f.tell()-8000000))
 for b in f:
  s=b.decode('utf8','replace')
  if '/api/events ' not in s or not re.search(r'09/Nov/2026:17:16:(3[4-9]|4[0-4])',s):continue
  t=re.search(r'\[([^\]]+)\]',s)
  rows.append(dict(time=t[1] if t else None,quote_count=s.count('"'),tail=s.rsplit('"',1)[-1].strip()))
print(json.dumps(rows[-40:]))
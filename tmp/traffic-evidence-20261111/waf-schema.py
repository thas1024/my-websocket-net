import pathlib,sqlite3,json,re
root=pathlib.Path('/proc/2717411/root/usr/local/openresty/1pwaf/data/db/waf')
for name in ['block_ips','attack_logs']:
 con=sqlite3.connect('file:'+str(root/(name+'.db'))+'?mode=ro',uri=True)
 tables=con.execute("select name from sqlite_master where type='table'").fetchall();result=[]
 for (table,) in tables:
  if table=='sqlite_sequence':continue
  assert re.fullmatch(r'[A-Za-z0-9_]+',table),table
  columns=[x[1] for x in con.execute('pragma table_info("'+table+'")')];result.append({'table':table,'columns':columns})
 print(json.dumps({'db':name,'schema':result}))
 con.close()

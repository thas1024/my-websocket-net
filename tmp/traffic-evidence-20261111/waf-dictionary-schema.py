import pathlib,sqlite3,json,re
root=pathlib.Path('/proc/2717411/root/usr/local/openresty/1pwaf/data/db/waf')
for name in ['ips','rules','rule_types','hosts','websites','nginx_logs','match_values']:
 c=sqlite3.connect('file:'+str(root/(name+'.db'))+'?mode=ro',uri=True)
 for (t,) in c.execute("select name from sqlite_master where type='table' and name!='sqlite_sequence'"):
  assert re.fullmatch(r'[A-Za-z0-9_]+',t)
  print(json.dumps({'db':name,'table':t,'columns':[x[1] for x in c.execute('pragma table_info("'+t+'")')]}))
 c.close()

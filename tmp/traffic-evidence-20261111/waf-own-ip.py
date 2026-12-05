import pathlib,sqlite3,json,hashlib
root=pathlib.Path('/proc/2717411/root/usr/local/openresty/1pwaf/data/db/waf')
def connect(n):
 c=sqlite3.connect('file:'+str(root/(n+'.db'))+'?mode=ro',uri=True);c.row_factory=sqlite3.Row;return c
def value(db,i):
 c=connect(db);r=c.execute('select value from '+db+' where id=?',(i,)).fetchone();c.close();return r['value'] if r else None
c=connect('ips');row=c.execute('select id from ips where value=?',('106.42.212.42',)).fetchone();c.close();assert row;ip_id=row['id'];c=connect('block_ips');blocks=[dict(x) for x in c.execute('select * from block_ips where ip_id=? order by id desc limit 5',(ip_id,))];c.close();c=connect('attack_logs');attacks=[]
for row in c.execute('select * from attack_logs where ip_id=? order by id desc limit 8',(ip_id,)):
 a=dict(row);a.update(rule=value('rules',a['rule_id']),rule_type=value('rule_types',a['rule_type_id']),host=value('hosts',a['host_id']));match=value('match_values',a['match_value_id']);a['match_length']=len(match or '');a['match_sha256']=hashlib.sha256((match or '').encode()).hexdigest();attacks.append(a)
c.close();result={'ip':'106.42.212.42','ip_id':ip_id,'blocks':blocks,'attacks':attacks};pathlib.Path('/root/wsnet-network-resilience-20261110/waf-own-ip-finding.json').write_text(json.dumps(result,indent=2));print(json.dumps(result))

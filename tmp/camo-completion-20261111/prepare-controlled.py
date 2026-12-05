import pathlib,shutil
b=pathlib.Path.cwd();r=b/'tmp/camo-completion-20261111'
s=(b/'tmp/traffic-evidence-20261111/active/business-curl.py').read_text(encoding='utf-8').replace('out=pathlib.Path(__file__).parent','out=pathlib.Path(__file__).parent\ninfo=json.loads((out/"target-info.json").read_text())\ntargetbase="http://["+info["address"]+"]:"+str(info["port"])').replace('"https://httpbingo.org/range/262144"','targetbase+"/range/262144"').replace('"https://httpbingo.org/post"','targetbase+"/post"').replace('"http://example.com/"','targetbase+"/"').replace('curl SOCKS5 hostname, system TLS verification','curl SOCKS5 to Hub-local source-restricted IPv6 HTTP fixture; outer production TLS/H2')
(r/'controlled-business.py').write_text(s,encoding='utf-8')
base=(r/'h2-fetch-run.py').read_text(encoding='utf-8').replace("base/'tmp/traffic-evidence-20261111/active/business-curl.py'","root.parent/'controlled-business.py'")
for name,endpoint in [('h2-fetch-local','wsnet-h2-fetch-local-20261111'),('direct-fetch-local','wsnet-fetch-direct-local-20261111')]:
 d=r/name;d.mkdir(exist_ok=False);shutil.copyfile(r/'h2-fetch/client.toml',d/'client.toml')
 s=base.replace('tmp/camo-completion-20261111/h2-fetch',f'tmp/camo-completion-20261111/{name}').replace('wsnet-h2-fetch-20261111',endpoint)
 if name=='h2-fetch-local':
  s=s.replace('h2-fetch-proxy.cjs','h2-fetch-local-proxy.cjs')
 else:
  start=s.index(' proxy=start(');end=s.index(' client=start(',start);s=s[:start]+" env=dict(normal_env);listener={'kind':'direct-native'}\n"+s[end:];s=s.replace("str(root/'client.toml')","str(original)").replace('for p in processes[1:]:','for p in processes:')
 (r/(name+'-run.py')).write_text(s,encoding='utf-8')
s=(r/'h2-fetch-proxy.cjs').read_text(encoding='utf-8').replace("'h2-fetch'","'h2-fetch-local'");(r/'h2-fetch-local-proxy.cjs').write_text(s,encoding='utf-8')

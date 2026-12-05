import pathlib,shutil
base=pathlib.Path.cwd();r=base/'tmp/camo-completion-20261111';old=base/'tmp/traffic-evidence-20261111';d=r/'h2-fetch';d.mkdir(exist_ok=False)
for n in ['server.pem','server-key.pem']:shutil.copyfile(old/n,r/n)
shutil.copyfile(old/'h2-forward/client.toml',d/'client.toml')
s=(old/'h2-forward-proxy.cjs').read_text(encoding='utf-8').replace("'h2-forward'","'h2-fetch'");(r/'h2-fetch-proxy.cjs').write_text(s,encoding='utf-8')
s=(old/'h2-forward-run.py').read_text(encoding='utf-8').replace('tmp/traffic-evidence-20261111/h2-forward','tmp/camo-completion-20261111/h2-fetch').replace("exe=pathlib.Path('C:/Users/Administrator/wsnet/wsnet.exe');original=exe.parent/'client.toml'","exe=base/'target/debug/wsnet.exe';original=pathlib.Path('C:/Users/Administrator/wsnet/client.toml');installed_exe=original.parent/'wsnet.exe'").replace('h2-forward-proxy.cjs','h2-fetch-proxy.cjs').replace('wsnet-h2-observe-20261111','wsnet-h2-fetch-20261111').replace("root.parent/'active/business-curl.py'","base/'tmp/traffic-evidence-20261111/active/business-curl.py'").replace("restored=start([str(exe),'run','--config',str(original)]","restored=start([str(installed_exe),'run','--config',str(original)]")
(r/'h2-fetch-run.py').write_text(s,encoding='utf-8')

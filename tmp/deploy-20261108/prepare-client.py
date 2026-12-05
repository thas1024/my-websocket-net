import datetime
import hashlib
import json
import pathlib
import re
import shutil

r=pathlib.Path.cwd()
install=pathlib.Path("C:/Users/Administrator/wsnet")
stamp=datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
manifest={}
for name in ("wsnet.exe", "client.toml"):
    src=install/name
    backup=install/(name+".bak-"+stamp)
    assert not backup.exists()
    shutil.copy2(src,backup)
    manifest[name]=dict(backup=str(backup), oldSha256=hashlib.sha256(backup.read_bytes()).hexdigest())
config=(install/"client.toml").read_text(encoding="utf-8-sig")
pattern=r'(?ms)^\[\[router\.rules\]\]\s*\n.*?(?=^\[|\Z)'
blocks=re.findall(pattern,config)
assert len(blocks)==1 and 'exit = "netease-mac/service-netease-mac"' in blocks[0]
config=re.sub(pattern,"# Acceptance deployment: use [router] final = \"server\" (Hub exit).\n\n",config)
assert 'final = "server"' in config and not re.search(r"(?m)^\s*exit\s*=",config)
(install/"client.toml").write_text(config,encoding="utf-8")
shutil.copy2(r/"release/wsnet-0.2.0-x86_64-pc-windows-gnu.exe",install/"wsnet.exe")
for name in manifest:
    manifest[name]["newSha256"]=hashlib.sha256((install/name).read_bytes()).hexdigest()
manifest["stamp"]=stamp
(r/"tmp/deploy-20261108/client-install.json").write_text(json.dumps(manifest,indent=2))
print(json.dumps(manifest))

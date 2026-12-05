from pathlib import Path
import json,hashlib,tarfile
p=Path.cwd();out=p/'tmp/network-resilience-20261110/linux';out.mkdir()
ledger=p/'docs/DEVELOPMENT-PLAN.md';s=ledger.read_text(encoding='utf-8');marker='### 2026-11-10 远端断流处理方案';s=s.replace(marker,marker+'\n\n接续授权：用户“继续完成剩余内容”授权补持续阻断/新Open拒绝/资源释放验证、同源Linux质量门与验证性部署及远端验收；仍单执行者，保持阈值、证据与NO-GO边界，wreq-util暂缓。遇严重红点停止相关下游，先定因修复。新增证据在本批 continuous/、linux/，未运行不计通过。',1);ledger.write_text(s,encoding='utf-8')
prior=json.loads((p/'tmp/fix-20261109/v2/source-manifest.json').read_text());files=[]
with tarfile.open(out/'source.tar.gz','w:gz') as t:
 for old in prior['files']:
  f=p/old['path'];files.append(dict(path=old['path'],sha256=hashlib.sha256(f.read_bytes()).hexdigest()));t.add(f,arcname=old['path'])
manifest=dict(files=files);(out/'source-manifest.json').write_text(json.dumps(manifest,indent=2));print(hashlib.sha256((out/'source.tar.gz').read_bytes()).hexdigest())

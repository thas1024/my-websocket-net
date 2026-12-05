from pathlib import Path
import hashlib,json,tarfile,tomllib,subprocess
base=Path.cwd();out=base/'tmp/wreq-integration-20261112'
paths=set(subprocess.check_output([str((base/'../.tools/git/cmd/git.exe').resolve()),'ls-files','-z']).decode().split('\0'))
paths.update(str(p.relative_to(base)).replace('\\','/') for folder in ['crates','bins'] for p in (base/folder).rglob('*') if p.is_file())
paths=sorted(p for p in paths if p and (p.startswith(('crates/','bins/','web/','scripts/')) or p in ['Cargo.toml','Cargo.lock','README.md','LICENSE-MIT','LICENSE-APACHE']) and (base/p).is_file())
manifest={p:hashlib.sha256((base/p).read_bytes()).hexdigest() for p in paths}
(out/'source-manifest.json').write_text(json.dumps(manifest,indent=2))
old=tomllib.loads((out/'before/Cargo.lock').read_text())['package'];old={(p['name'],p['version']) for p in old}
new=tomllib.loads((base/'Cargo.lock').read_text())['package']
registry=base/'../.tools/cargo/registry/src/mirrors.ustc.edu.cn-38d0e5eb5da2abae'
with tarfile.open(out/'linux-input.tar.gz','w:gz') as archive:
    for p in paths:archive.add(base/p,arcname='source/'+p)
    archive.add(out/'source-manifest.json',arcname='source-manifest.json')
    for p in new:
        if (p['name'],p['version']) not in old and p.get('source','').startswith('registry+'):
            cargo=base/'../.tools/cargo'
            name=p['name'];n=len(name)
            index=(f'1/{name}' if n==1 else f'2/{name}' if n==2 else f'3/{name[0]}/{name}' if n==3 else f'{name[:2]}/{name[2:4]}/{name}')
            cache=cargo/'registry/cache/mirrors.ustc.edu.cn-38d0e5eb5da2abae'/(name+'-'+p['version']+'.crate')
            metadata=cargo/'registry/index/mirrors.ustc.edu.cn-38d0e5eb5da2abae/.cache'/index
            assert cache.is_file() and metadata.is_file(),name
            archive.add(cache,arcname='cache-supply/crates/'+cache.name)
            archive.add(metadata,arcname='cache-supply/index/'+index)

receipt={'files':len(manifest),'archive_sha256':hashlib.sha256((out/'linux-input.tar.gz').read_bytes()).hexdigest(),'bytes':(out/'linux-input.tar.gz').stat().st_size}
(out/'linux-package.json').write_text(json.dumps(receipt,indent=2));print(json.dumps(receipt))

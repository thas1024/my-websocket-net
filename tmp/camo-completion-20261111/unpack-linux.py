import pathlib,tarfile,json,hashlib
r=pathlib.Path(__file__).parent;root=r/'linux-evidence';root.mkdir(exist_ok=False)
with tarfile.open(r/'linux-evidence.tar.gz') as archive:
 for m in archive.getmembers():
  assert (root/m.name).resolve().is_relative_to(root.resolve()) and not m.issym() and not m.islnk()
 archive.extractall(root)
result=json.loads((root/'result.json').read_text());assert all(result[k]==0 for k in ['build','lint','probe']) and result['source_unchanged']
for name in ['src/main.rs','src/ws_probe.rs','profile.rs','Cargo.toml','Cargo.lock']:
 a=root/'lab'/name;b=pathlib.Path.cwd()/'tools/tls-persona-lab'/name;assert a.read_bytes()==b.read_bytes(),name
print(json.dumps({'linux':result,'same_Rust_manifest_lock':True}))

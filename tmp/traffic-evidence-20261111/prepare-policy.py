import pathlib,shutil
r=pathlib.Path(__file__).parent
d=r/'h2-recovery-policy';d.mkdir(exist_ok=False)
shutil.copyfile(r/'h2-recovery-bounded/client.toml',d/'client.toml')
for suffix in ['run.py','target.py','proxy.cjs']:
 s=(r/('h2-recovery-bounded-'+suffix)).read_text(encoding='utf-8').replace('h2-recovery-bounded','h2-recovery-policy').replace('recover-bounded','recover-policy')
 if suffix=='run.py':
  s=s.replace('range(128):sock.sendall(chunk(i,4096,37));time.sleep(.04)','range(32):sock.sendall(chunk(i,16384,37));time.sleep(.5)').replace('chunk(i,8192,13) for i in range(256)','chunk(i,16384,13) for i in range(128)').replace('upload_bytes=128*4096','upload_bytes=32*16384')
 if suffix=='target.py':
  s=s.replace('chunk(i,4096,37) for i in range(128)','chunk(i,16384,37) for i in range(32)').replace('range(256):b=chunk(i,8192,13)','range(128):b=chunk(i,16384,13)').replace('time.sleep(.125)','time.sleep(.5)')
 (r/('h2-recovery-policy-'+suffix)).write_text(s,encoding='utf-8')
s=(r/'start-recovery-bounded-target.py').read_text(encoding='utf-8').replace('h2-recovery-bounded','h2-recovery-policy')
(r/'start-recovery-policy-target.py').write_text(s,encoding='utf-8')
p=pathlib.Path.cwd()/'docs/DEVELOPMENT-PLAN.md';s=p.read_text(encoding='utf-8');needle='### 2026-11-11 流量证据接续\n'
s=s.replace(needle,needle+'\n受控恢复续证：较低带宽用例仍触发生产CC（同URI100次/10s，封禁600s），WAF只读日志证实封禁发生在eject前0.608s，后续444/RST_STREAM不能归为载体恢复源码故障。保留FAIL，规则不变，等自动解封；普通Client08:30:43已重认证。新增独立policy剖面：下行16KiB/500ms共2MiB、上行16KiB/500ms共512KiB，单连接/一次切断/256KiB注入点/全字节/半关闭/同认证断言不变，降低请求频率以隔离CC条件，不变更旧用例、产品限额或防护。\n',1);p.write_text(s,encoding='utf-8')

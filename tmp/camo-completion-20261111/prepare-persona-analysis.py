import pathlib
r=pathlib.Path.cwd();s=(r/'tools/tls-lab/analyze.py').read_text(encoding='utf-8')
s=s.replace('Browser is actual Edge157; candidates explicitly use Chrome137 or Chrome152.','Browser is actual Edge157; candidate is independently authored observed Edge157 TLS/H2, without wreq-util presets. No ordinary-header or product WS parity claimed.')
(r/'tools/tls-persona-lab/analyze.py').write_text(s,encoding='utf-8')

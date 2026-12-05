import pathlib
r=pathlib.Path.cwd();p=r/'tools/tls-lab/run.py';s=p.read_text(encoding='utf-8')
s=s.replace('from curl_cffi import requests, CurlOpt, __version__ as curl_version','')
s=s[:s.index('def curl_suite(')]+s[s.index('def main():'):]
s=s.replace('        results["curl"]=curl_suite(ready)\n','').replace('debug/wsnet-tls-lab.exe','debug/wsnet-tls-persona-lab.exe')
(r/'tools/tls-persona-lab/run.py').write_text(s,encoding='utf-8')

import pathlib
b=pathlib.Path.cwd();r=b/'tmp/camo-completion-20261111';old=b/'tmp/traffic-evidence-20261111'
s=(old/'decode-h2.py').read_text(encoding='utf-8').replace("/'h2-forward'","/'h2-fetch-local'").replace("'content-length',':status'","'content-length',':status','origin','referer','accept-language','sec-fetch-user','upgrade-insecure-requests'")
s=s.replace("start,end=business['started'],business['ended'];","start,end=business['started'],business['ended'];assert business['passed'];")
(r/'decode-fetch-h2.py').write_text(s,encoding='utf-8')
s=(old/'tls-metrics-buffer.py').read_text(encoding='utf-8').replace("/'active-buffer'","/'direct-fetch-local'").replace('wsnet-active-buffer-20261111/actual-front.pcap','wsnet-fetch-native-20261111/actual-front.pcap');(r/'tls-metrics-fetch.py').write_text(s,encoding='utf-8')
s=(old/'extract-upstream.py').read_text(encoding='utf-8').replace('wsnet-active-20261111/upstream-loopback.pcap','wsnet-fetch-native-20261111/upstream-loopback.pcap');(r/'extract-fetch-upstream.py').write_text(s,encoding='utf-8')

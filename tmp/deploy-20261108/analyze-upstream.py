"""Sanitized request headers on nginx -> Hub plaintext loopback.
These are translated HTTP/1.1 headers, NOT original client h2 HEADERS/HPACK.
No response concurrency inference; upgraded sockets become opaque.
"""
import collections
import ipaddress
import json
import pathlib
import re
import struct
import sys

root=pathlib.Path(sys.argv[1])
rows=[]
audits=[]
for filename in ("upstream-loopback.pcap","upstream-loopback-part2.pcap"):
    data=(root/filename).read_bytes()
    assert data[:4]==b"\xd4\xc3\xb2\xa1"
    assert struct.unpack_from("<I",data,20)[0]==1
    offset=24
    streams=collections.defaultdict(list)
    while offset+16<=len(data):
        sec,usec,n,orig=struct.unpack_from("<IIII",data,offset)
        offset+=16
        packet=data[offset:offset+n]
        offset+=n
        assert n==orig
        if len(packet)<54 or packet[12:14]!=b"\x08\x00":continue
        ip=packet[14:]
        if ip[9]!=6:continue
        tcp=ip[(ip[0]&15)*4:int.from_bytes(ip[2:4],"big")]
        src,dst,seq=struct.unpack_from("!HHI",tcp)
        if dst!=18443:continue
        payload=tcp[(tcp[12]>>4)*4:]
        if payload:streams[(src,dst)].append((seq,sec+usec/1e6,payload))
    for key,chunks in streams.items():
        chunks.sort(key=lambda x:x[0])
        expect=chunks[0][0]
        buf=bytearray()
        spans=[]
        gap=False
        for seq,t,payload in chunks:
            if seq>expect:gap=True;break
            overlap=expect-seq
            if overlap>=len(payload):continue
            buf.extend(payload[overlap:])
            expect=seq+len(payload)
            spans.append((len(buf),t))
        audit=dict(file=filename,source_port=key[0],bytes=len(buf),sequence_gap=gap)
        audits.append(audit)
        if gap:continue
        pos=0
        while pos<len(buf):
            head_end=buf.find(b"\r\n\r\n",pos)
            if head_end<0:break
            first=bytes(buf[pos:head_end]).split(b"\r\n",1)[0].decode("latin1")
            if not re.match(r"^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) \S+ HTTP/1\.[01]$",first):
                audit["opaque_or_midstream_tail"]=True
                break
            lines=bytes(buf[pos:head_end]).decode("latin1").split("\r\n")
            headers={}
            for line in lines[1:]:
                k,sep,v=line.partition(":")
                if sep:headers[k.lower()]=v.strip()
            method,url,version=first.split(" ")
            t=next(t for end,t in spans if end>=head_end+4)
            row=dict(file=filename,source_port=key[0],time=t,method=method,path=url.split("?")[0],
                     upstream_http_version=version,header_names=list(headers),
                     user_agent=headers.get("user-agent"),host=headers.get("host"),
                     content_length=headers.get("content-length"),
                     cookie_present="cookie" in headers,authorization_present="authorization" in headers,
                     upgrade=headers.get("upgrade"),complete_body=False)
            rows.append(row)
            pos=head_end+4
            if "chunked" in headers.get("transfer-encoding","").lower():
                while True:
                    e=buf.find(b"\r\n",pos)
                    if e<0:pos=len(buf);break
                    size=int(buf[pos:e].split(b";")[0],16)
                    pos=e+2
                    if size==0:
                        if buf[pos:pos+2]==b"\r\n":pos+=2;row["complete_body"]=True
                        else:
                            e=buf.find(b"\r\n\r\n",pos)
                            if e>=0:pos=e+4;row["complete_body"]=True
                            else:pos=len(buf)
                        break
                    if pos+size+2>len(buf):pos=len(buf);break
                    assert buf[pos+size:pos+size+2]==b"\r\n"
                    pos+=size+2
            else:
                n=int(headers.get("content-length","0"))
                row["complete_body"]=pos+n<=len(buf)
                pos+=n
            if headers.get("upgrade","").lower()=="websocket":
                audit["upgraded_tail_not_http"]=True
                break
(root/"upstream-requests-sanitized.jsonl").write_text("".join(json.dumps(r)+"\n" for r in rows))
result=dict(requests=len(rows),method_paths=dict(collections.Counter(r["method"]+" "+r["path"] for r in rows)),
            user_agents=dict(collections.Counter(r["user_agent"] for r in rows)),audit=audits,
            limitations=["nginx translated upstream HTTP1.1, not original h2 header order/HPACK",
                        "No response parser or in-flight concurrency verdict","No credential header values exported"])
(root/"upstream-analysis.json").write_text(json.dumps(result,indent=2))
print(json.dumps({k:result[k] for k in ("requests","method_paths","user_agents")}))

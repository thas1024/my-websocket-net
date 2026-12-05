import collections
import datetime
import json
import pathlib
import re

# The listener PID and its open log path were observed through ss and /proc/fd.
path = pathlib.Path("/proc/2717411/root/www/sites/wsnet.thas.cc/log/access.log")
start = 1794214074.826
end = 1794214317.0238473
counts = collections.Counter()
with path.open("rb") as data:
    data.seek(0, 2)
    data.seek(max(0, data.tell() - 4 * 1024 * 1024))
    for raw in data:
        line = raw.decode("utf8", "replace")
        stamp = re.search(r"\[(\d{2}/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]", line)
        request = re.search(r'"(GET|POST) ([^ ]+) (HTTP/[^"]+)" (\d{3})', line)
        if not stamp or not request:
            continue
        at = datetime.datetime.strptime(stamp[1], "%d/%b/%Y:%H:%M:%S %z").timestamp()
        method, target, protocol, status = request.groups()
        target = target.split("?", 1)[0]
        if start <= at <= end and target in ("/api/events", "/api/stream", "/ws", "/m"):
            counts[(method, target, protocol, status)] += 1
result = dict(kind="sanitized-front-access-protocol-counts", window_start=start, window_end=end,
              source=str(path), requests=[dict(method=k[0], path=k[1], protocol=k[2], status=k[3], count=v)
                                         for k, v in sorted(counts.items())],
              limitations="No original h2 HEADERS/HPACK or concurrency inference from translated upstream.")
print(json.dumps(result))

import hashlib,json,re
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()
def fp(x):return isinstance(x,str) and re.fullmatch(r"[0-9a-f]{64}",x) is not None
def ref(x):return isinstance(x,str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,20}:[A-Za-z0-9._:/-]{1,180}",x) is not None

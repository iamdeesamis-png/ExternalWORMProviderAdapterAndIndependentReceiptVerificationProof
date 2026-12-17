"""Synthetic Repo42 anchor rows, isolated from upstream writes."""
import sys,hashlib,importlib,tempfile
from pathlib import Path
from datetime import datetime,timezone,timedelta
def repo42_rows(repo42_root,repo42_fixtures,store_path,count=2,now=None):
 root=Path(repo42_root).resolve();sys.path.insert(0,str(root))
 try:
  from cpp.registry import load_registry
  from cpp.anchor import AnchorProtocol
  from cpp.worm import LocalWORMStore
  registry=load_registry(repo42_fixtures);store=LocalWORMStore(store_path)
  protocol=AnchorProtocol(store,registry,"OP:repo42-synthetic-submitter",max_age=3600,max_gap=1)
  now=now or datetime.now(timezone.utc)
  for i in range(1,count+1):
   head=hashlib.sha256(f"repo43-synthetic-journal-{i}".encode()).hexdigest()
   anchor=protocol.build_record("LOG:repo43-synthetic",i,head,now.isoformat())
   signatures=registry.cosign(anchor,[w["private_key_path"] for w in registry.entries])
   protocol.submit(anchor,signatures)
  return registry,store.entries()
 finally:
  if str(root) in sys.path:sys.path.remove(str(root))
def create_fixture_provider(root,witness_registry,roles=None,now=None):
 from .crypto import OpenSSL
 from .mock import MockWORMProvider
 from .adapter import ExternalWORMAdapter
 root=Path(root);fixtures=root/"fixtures"/"synthetic";crypto=OpenSSL()
 roles=roles or {"writer":"WRITER:synthetic","retention_admin":"RETENTION_ADMIN:synthetic",
  "provider_admin":"PROVIDER_ADMIN:synthetic","auditors":["AUDITOR:synthetic-a","AUDITOR:synthetic-b"]}
 provider=MockWORMProvider("WORM:synthetic-provider","ACCOUNT:synthetic-provider",
  roles,crypto,fixtures/"provider-private.pem",fixtures/"provider-public.pem",
  minimum_retention_seconds=30*86400,witness_registry=witness_registry)
 attestation=provider.attestation(valid_from=(now-timedelta(minutes=1)).isoformat(),
  valid_until=(now+timedelta(days=365)).isoformat())
 adapter=ExternalWORMAdapter(provider,attestation,crypto,fixtures/"provider-public.pem",
  provider.fingerprint,roles,witness_registry,minimum_retention_seconds=30*86400)
 return provider,adapter,crypto,attestation,roles

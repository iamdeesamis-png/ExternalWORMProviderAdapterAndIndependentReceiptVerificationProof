"""Synthetic local WORM provider. Failure injection is test-only; no external provider exists."""
from datetime import datetime,timezone,timedelta
from .canonical import digest,ref
from .contract import ProviderContract
from .errors import ContractError,AuthorizationError,RetentionError
class MockWORMProvider:
 def __init__(self,provider_reference,account_reference,roles,crypto,private_key,public_key,
  algorithm="Ed25519",minimum_retention_seconds=30*86400,witness_registry=None):
  self.provider_reference=provider_reference;self.account_reference=account_reference
  self.roles=roles;self.crypto=crypto;self.private_key=private_key;self.public_key=public_key
  self.algorithm=algorithm;self.minimum_retention_seconds=minimum_retention_seconds
  self.witness_registry=witness_registry
  self._receipts={};self._sequence=0;self._audit=[];self._split_views={}
  self.fingerprint=crypto.fingerprint(public_key)
  self.capabilities={"append_only":True,"object_lock":True,"compliance_retention":True,
   "signed_receipts":True,"signed_head_listing":True,"independent_audit_read":True,
   "receipt_recovery":True,"retention_metadata":True,"object_lock_proof":True,
   "no_single_admin_override":True,"object_lock_mode":"COMPLIANCE",
   "retention_min_seconds":minimum_retention_seconds,
   "provider_admin_can_delete":False,"retention_admin_can_delete":False,
   "writer_can_delete":False,"retention_admin_can_shorten":False,
   "single_admin_can_override":False}
 def attestation(self,valid_from=None,valid_until=None):
  a={"schema":"WORMProviderCapabilityAttestation/1","provider_reference":self.provider_reference,
   "account_reference":self.account_reference,"roles":self.roles,"capabilities":self.capabilities,
   "algorithm":self.algorithm,"key_fingerprint":self.fingerprint,
   "valid_from":valid_from or datetime.now(timezone.utc).isoformat(),
   "valid_until":valid_until or (datetime.now(timezone.utc)+timedelta(days=365)).isoformat(),
   "synthetic":True}
  payload=ProviderContract.attestation_payload(a);a["payload"]=payload
  a["signature"]=self.crypto.envelope(self.algorithm,self.private_key,self.public_key,payload)
  return a
 def _authorize_writer(self,actor):
  if actor!=self.roles.get("writer"):raise AuthorizationError("ONLY_WRITER_MAY_PUT")
 def _authorize_auditor(self,verifier):
  ProviderContract().authorize_auditor(verifier,self.roles)
 def put_anchor(self,repo42_store_receipt,retention_until,actor_reference):
  self._authorize_writer(actor_reference)
  if not isinstance(repo42_store_receipt,dict):raise ContractError("REPO42_STORE_RECEIPT_REQUIRED")
  row_body={k:v for k,v in repo42_store_receipt.items() if k!="store_digest"}
  if repo42_store_receipt.get("store_digest")!=digest(row_body):raise ContractError("REPO42_STORE_RECEIPT_DIGEST_INVALID")
  anchor=repo42_store_receipt.get("anchor");witness_receipt=repo42_store_receipt.get("quorum_receipt")
  if not isinstance(anchor,dict) or anchor.get("schema")!="Repo42ExternalAnchor/1":
   raise ContractError("REPO42_ANCHOR_SCHEMA_REQUIRED")
  if not isinstance(witness_receipt,list) or len(witness_receipt)<2:
   raise ContractError("REPO42_WITNESS_QUORUM_RECEIPT_REQUIRED")
  if self.witness_registry is None:raise ContractError("REPO42_WITNESS_REGISTRY_NOT_CONFIGURED")
  quorum=self.witness_registry.verify_quorum(anchor,witness_receipt,2)
  if not quorum["valid"]:raise ContractError("REPO42_WITNESS_QUORUM_INVALID")
  try:
   until=datetime.fromisoformat(retention_until.replace("Z","+00:00"));now=datetime.now(timezone.utc)
   if until.tzinfo is None or (until-now).total_seconds()<self.minimum_retention_seconds:
    raise RetentionError("RETENTION_PERIOD_BELOW_ATTESTED_MINIMUM")
  except RetentionError:raise
  except Exception as e:raise RetentionError("RETENTION_TIMESTAMP_INVALID") from e
  for old in self._receipts.values():
   oa=old["payload"]["anchor"]
   if oa["log_id"]==anchor["log_id"] and oa["sequence"]>=anchor["sequence"]:
    raise ContractError("ANCHOR_SEQUENCE_REPLAY_OR_REGRESSION")
  prior=[r for r in self._receipts.values() if r["payload"]["anchor"]["log_id"]==anchor["log_id"]]
  if prior and anchor.get("previous_anchor_receipt")!=prior[-1]["payload"]["repo42_receipt_digest"]:
   raise ContractError("REPO42_PREDECESSOR_RECEIPT_MISMATCH")
  if not isinstance(repo42_store_receipt.get("store_sequence"),int) or isinstance(repo42_store_receipt.get("store_sequence"),bool) or repo42_store_receipt["store_sequence"]<1:
   raise ContractError("REPO42_STORE_SEQUENCE_INVALID")
  if self._receipts:
   last=self._receipts[max(self._receipts,key=lambda k:self._receipts[k]["payload"]["provider_sequence"])]["payload"]
   last_source=last["repo42_store_receipt"]
   if repo42_store_receipt["store_sequence"]!=last_source["store_sequence"]+1:
    raise ContractError("REPO42_STORE_SEQUENCE_MISMATCH")
   if repo42_store_receipt.get("previous_store_digest")!=last["repo42_receipt_digest"]:
    raise ContractError("REPO42_STORE_CHAIN_PREDECESSOR_MISMATCH")
  self._sequence+=1;receipt_ref=f"RECEIPT:mock-{self._sequence:08d}"
  object_ref=f"OBJECT:mock-{self._sequence:08d}";created=now.isoformat()
  metadata={"mode":"COMPLIANCE","immutable":True,"created_at":created,
   "retain_until":until.isoformat(),"shorten_allowed":False,"delete_allowed":False,
   "retention_admin_reference":self.roles["retention_admin"]}
  lock={"mode":"COMPLIANCE","locked":True,"object_reference":object_ref,
   "anchor_digest":digest(anchor),"version_reference":f"VERSION:mock-{self._sequence:08d}",
   "retain_until":until.isoformat(),"metadata_digest":digest(metadata)}
  previous=self._receipts[max(self._receipts,key=lambda k:self._receipts[k]["payload"]["provider_sequence"])]["payload"]["receipt_digest"] if self._receipts else None
  body={"schema":"WORMProviderReceiptPayload/1","provider_reference":self.provider_reference,
   "account_reference":self.account_reference,"receipt_reference":receipt_ref,
   "object_reference":object_ref,"provider_sequence":self._sequence,
   "previous_receipt_digest":previous,"anchor":anchor,"anchor_digest":digest(anchor),
   "repo42_store_receipt":repo42_store_receipt,"repo42_receipt_digest":repo42_store_receipt["store_digest"],
   "repo42_witness_receipt":witness_receipt,"witness_receipt_digest":digest(witness_receipt),
   "retention_metadata":metadata,"object_lock_proof":lock,
   "submitter_reference":actor_reference,"created_at":created}
  body["receipt_digest"]=digest(body)
  env=self.crypto.envelope(self.algorithm,self.private_key,self.public_key,body)
  receipt={"schema":"WORMProviderReceipt/1","payload":body,"signature":env,"synthetic":True}
  self._receipts[receipt_ref]=receipt
  self._audit.append({"event":"PUT_ANCHOR","receipt_reference":receipt_ref,"actor_reference":actor_reference})
  return receipt
 def get_receipt(self,receipt_reference,verifier_reference):
  self._authorize_auditor(verifier_reference)
  import copy
  r=self._receipts.get(receipt_reference)
  return None if r is None else copy.deepcopy(r)
 def list_heads(self,verifier_reference):
  self._authorize_auditor(verifier_reference);heads=[]
  for r in self._receipts.values():
   p=r["payload"];a=p["anchor"]
   heads.append({"log_id":a["log_id"],"sequence":a["sequence"],"anchor_digest":p["anchor_digest"],
    "receipt_reference":p["receipt_reference"],"receipt_digest":p["receipt_digest"]})
  heads.sort(key=lambda x:(x["log_id"],x["sequence"]))
  if verifier_reference in self._split_views:heads=self._split_views[verifier_reference]
  payload={"schema":"WORMProviderHeadList/1","provider_reference":self.provider_reference,
   "account_reference":self.account_reference,"observer_reference":verifier_reference,
   "snapshot_sequence":self._sequence,"heads":heads,
   "latest_receipt_digest":heads[-1]["receipt_digest"] if heads else None,
   "observed_at":datetime.now(timezone.utc).isoformat(),"synthetic":True}
  return {"payload":payload,"signature":self.crypto.envelope(self.algorithm,self.private_key,self.public_key,payload),
   "synthetic":True}
 def inject_failure(self,kind,receipt_reference=None,verifier_reference=None):
  """Test harness only. Never exposed by WORMProvider protocol."""
  if kind=="delete":
   if receipt_reference not in self._receipts:raise KeyError(receipt_reference)
   del self._receipts[receipt_reference]
  elif kind=="shorten_retention":
   r=self._receipts[receipt_reference];p=r["payload"]
   p["retention_metadata"]["retain_until"]=datetime.now(timezone.utc).isoformat()
   p["object_lock_proof"]["retain_until"]=p["retention_metadata"]["retain_until"]
  elif kind=="forge_receipt":self._receipts[receipt_reference]["payload"]["anchor_digest"]="f"*64
  elif kind=="split_view":
   base=[]
   for r in self._receipts.values():
    p=r["payload"];a=p["anchor"]
    base.append({"log_id":a["log_id"],"sequence":a["sequence"],"anchor_digest":p["anchor_digest"],
     "receipt_reference":p["receipt_reference"],"receipt_digest":p["receipt_digest"]})
   if not base:base=[{"log_id":"LOG:split","sequence":1,"anchor_digest":"f"*64,
    "receipt_reference":"RECEIPT:split","receipt_digest":"e"*64}]
   else:base[-1]=dict(base[-1],anchor_digest="f"*64)
   self._split_views[verifier_reference]=base
  else:raise ValueError("UNKNOWN_TEST_FAILURE_INJECTION")
 def admin_mutation(self,action,actor_reference,receipt_reference):
  if action in ("DELETE","SHORTEN_RETENTION"):
   raise AuthorizationError("SINGLE_ADMIN_CANNOT_DELETE_OR_SHORTEN_COMPLIANCE_OBJECT_LOCK")
  raise AuthorizationError("ADMIN_MUTATION_NOT_IN_PROVIDER_CONTRACT")
 def audit_log(self):return list(self._audit)

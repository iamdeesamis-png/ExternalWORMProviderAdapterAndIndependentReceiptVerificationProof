"""Reconstruct Repo42 anchor chain from provider-signed receipts alone."""
from .canonical import digest
from .errors import RecoveryError
class ReceiptRecovery:
 def __init__(self,receipt_verifier,witness_registry):self.verifier=receipt_verifier;self.registry=witness_registry
 def recover(self,receipts,verifier_reference,now=None):
  if not isinstance(receipts,list) or not receipts:raise RecoveryError("NO_PROVIDER_RECEIPTS")
  if any(not isinstance(r,dict) or not isinstance(r.get("payload"),dict) for r in receipts):
   raise RecoveryError("PROVIDER_RECEIPT_MALFORMED")
  rows=sorted(receipts,key=lambda r:r.get("payload",{}).get("provider_sequence",-1))
  recovered=[];previous_digest=None;last_by_log={};last_provider_sequence=0
  last_repo42_sequence=None;last_repo42_digest=None;history_complete_from_genesis=True
  for r in rows:
   p=r.get("payload",{});a=p.get("anchor",{})
   result=self.verifier.verify(r,a,verifier_reference,now,submitter_reference=p.get("submitter_reference"))
   if not result["valid"]:raise RecoveryError("RECEIPT_VERIFICATION_FAILED:"+",".join(result["errors"]))
   if p.get("receipt_digest")!=digest({k:v for k,v in p.items() if k!="receipt_digest"}):
    raise RecoveryError("RECEIPT_DIGEST_INVALID")
   if p.get("provider_sequence")!=last_provider_sequence+1:
    raise RecoveryError("PROVIDER_RECEIPT_SEQUENCE_GAP")
   if p.get("previous_receipt_digest")!=previous_digest:
    raise RecoveryError("PROVIDER_RECEIPT_CHAIN_BREAK")
   q=self.registry.verify_quorum(a,p.get("repo42_witness_receipt",[]),2)
   if not q["valid"]:raise RecoveryError("REPO42_WITNESS_QUORUM_INVALID")
   source=p.get("repo42_store_receipt",{})
   if source.get("store_digest")!=digest({k:v for k,v in source.items() if k!="store_digest"}):
    raise RecoveryError("REPO42_SOURCE_RECEIPT_DIGEST_INVALID")
   if last_repo42_sequence is not None:
    if source.get("store_sequence")!=last_repo42_sequence+1 or source.get("previous_store_digest")!=last_repo42_digest:
     raise RecoveryError("REPO42_SOURCE_STORE_CHAIN_BREAK")
   last_repo42_sequence=source.get("store_sequence");last_repo42_digest=source.get("store_digest")
   if a["log_id"] in last_by_log:
    prior=last_by_log[a["log_id"]]
    if a["sequence"]<=prior["sequence"] or a.get("previous_anchor_receipt")!=prior["repo42_receipt"]:
     raise RecoveryError("REPO42_ANCHOR_PREDECESSOR_BREAK")
   elif a.get("previous_anchor_receipt") is not None:
    history_complete_from_genesis=False
   last_by_log[a["log_id"]]={"sequence":a["sequence"],"repo42_receipt":source["store_digest"]}
   recovered.append({"anchor":a,"provider_receipt_reference":p["receipt_reference"],
    "provider_receipt_digest":p["receipt_digest"],"anchor_digest":p["anchor_digest"]})
   previous_digest=p["receipt_digest"];last_provider_sequence=p["provider_sequence"]
  return {"valid":True,"decision":"PASS_SYNTHETIC_ONLY","recovered_anchors":len(recovered),
   "anchors":recovered,"source":"PROVIDER_SIGNED_RECEIPTS_ONLY",
   "history_complete_from_genesis":history_complete_from_genesis,
   "bootstrap_predecessor_reference":recovered[0]["anchor"].get("previous_anchor_receipt"),
   "production_recovery_verified":False}

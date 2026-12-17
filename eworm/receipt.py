"""Independent verification of provider receipt signature, retention and object-lock proof."""
from datetime import datetime,timezone
from .canonical import digest,ref,fp
from .contract import ProviderContract
from .errors import ReceiptError,RetentionError,AuthorizationError
class ReceiptVerifier:
 def __init__(self,crypto,provider_public_key,pinned_fingerprint,attestation,roles,
  witness_registry=None,minimum_retention_seconds=86400):
  self.crypto=crypto;self.public_key=provider_public_key;self.pinned=pinned_fingerprint
  self.attestation=attestation;self.roles=roles;self.witness_registry=witness_registry
  self.minimum_retention_seconds=minimum_retention_seconds
 def verify(self,receipt,expected_anchor,verifier_reference,now=None,submitter_reference=None):
  now=now or datetime.now(timezone.utc);errors=[]
  try:
   ProviderContract().authorize_auditor(verifier_reference,self.roles,submitter_reference)
  except AuthorizationError as e:errors.append(str(e))
  att=ProviderContract.validate_attestation(self.attestation,self.crypto,self.public_key,self.pinned,now)
  errors.extend(att["errors"])
  if self.roles!=self.attestation.get("roles"):errors.append("VERIFIER_ROLE_MAP_MISMATCH")
  if not isinstance(receipt,dict) or receipt.get("schema")!="WORMProviderReceipt/1":
   return {"valid":False,"decision":"BLOCK","errors":list(dict.fromkeys(errors+["RECEIPT_SCHEMA_INVALID"]))}
  body=receipt.get("payload")
  if not isinstance(body,dict):return {"valid":False,"decision":"BLOCK","errors":list(dict.fromkeys(errors+["RECEIPT_PAYLOAD_INVALID"]))}
  if body.get("anchor")!=expected_anchor:errors.append("RECEIPT_ANCHOR_BINDING_MISMATCH")
  if body.get("anchor_digest")!=digest(expected_anchor):errors.append("RECEIPT_ANCHOR_DIGEST_MISMATCH")
  if body.get("provider_reference")!=self.attestation.get("provider_reference"):errors.append("RECEIPT_PROVIDER_MISMATCH")
  if body.get("account_reference")!=self.attestation.get("account_reference"):errors.append("RECEIPT_ACCOUNT_MISMATCH")
  if not ref(body.get("receipt_reference")) or not ref(body.get("object_reference")):errors.append("RECEIPT_REFERENCE_INVALID")
  lock=body.get("object_lock_proof",{})
  meta=body.get("retention_metadata",{})
  if not isinstance(lock,dict):lock={};errors.append("OBJECT_LOCK_PROOF_MALFORMED")
  if not isinstance(meta,dict):meta={};errors.append("RETENTION_METADATA_MALFORMED")
  if lock.get("locked") is not True or lock.get("mode")!="COMPLIANCE":errors.append("OBJECT_LOCK_PROOF_INVALID")
  if lock.get("object_reference")!=body.get("object_reference") or lock.get("anchor_digest")!=body.get("anchor_digest"):
   errors.append("OBJECT_LOCK_ANCHOR_BINDING_INVALID")
  if lock.get("metadata_digest")!=digest(meta) or lock.get("retain_until")!=meta.get("retain_until"):
   errors.append("OBJECT_LOCK_RETENTION_METADATA_BINDING_INVALID")
  if body.get("receipt_digest")!=digest({k:v for k,v in body.items() if k!="receipt_digest"}):
   errors.append("RECEIPT_DIGEST_INVALID")
  source=body.get("repo42_store_receipt",{})
  if not isinstance(source,dict):source={};errors.append("REPO42_SOURCE_RECEIPT_MALFORMED")
  if source.get("anchor")!=expected_anchor or source.get("store_digest")!=body.get("repo42_receipt_digest"):
   errors.append("REPO42_SOURCE_RECEIPT_BINDING_INVALID")
  if source.get("store_digest")!=digest({k:v for k,v in source.items() if k!="store_digest"}):
   errors.append("REPO42_SOURCE_RECEIPT_DIGEST_INVALID")
  witness_receipt=body.get("repo42_witness_receipt")
  if body.get("witness_receipt_digest")!=digest(witness_receipt):
   errors.append("REPO42_WITNESS_RECEIPT_DIGEST_INVALID")
  if self.witness_registry is None:errors.append("REPO42_WITNESS_REGISTRY_NOT_CONFIGURED")
  elif not isinstance(witness_receipt,list):errors.append("REPO42_WITNESS_RECEIPT_MALFORMED")
  else:
   q=self.witness_registry.verify_quorum(expected_anchor,witness_receipt,2)
   if not q["valid"]:errors.append("REPO42_WITNESS_QUORUM_INVALID")
  if meta.get("mode")!="COMPLIANCE" or meta.get("immutable") is not True:errors.append("RETENTION_METADATA_NOT_IMMUTABLE")
  if meta.get("shorten_allowed") is not False or meta.get("delete_allowed") is not False:
   errors.append("RETENTION_POLICY_PERMITS_MUTATION")
  if meta.get("retention_admin_reference")!=self.roles.get("retention_admin"):
   errors.append("RETENTION_ADMIN_BINDING_MISMATCH")
  try:
   created=datetime.fromisoformat(meta["created_at"].replace("Z","+00:00"))
   until=datetime.fromisoformat(meta["retain_until"].replace("Z","+00:00"))
   if created.tzinfo is None or until.tzinfo is None:raise ValueError()
   if until<=now:errors.append("RETENTION_EXPIRED")
   if (until-created).total_seconds()<self.minimum_retention_seconds:errors.append("RETENTION_DURATION_TOO_SHORT")
  except Exception:errors.append("RETENTION_TIMESTAMP_INVALID")
  env=receipt.get("signature",{})
  if not isinstance(env,dict):env={};errors.append("RECEIPT_SIGNATURE_MALFORMED")
  if env.get("payload")!=body:errors.append("RECEIPT_SIGNATURE_PAYLOAD_MISMATCH")
  if not self.crypto.verify_envelope(env,self.public_key,self.pinned):errors.append("PROVIDER_RECEIPT_SIGNATURE_INVALID")
  if receipt.get("synthetic") is not True:errors.append("SYNTHETIC_RECEIPT_MARKER_REQUIRED")
  return {"valid":not errors,"decision":"PASS_SYNTHETIC_ONLY" if not errors else "BLOCK",
   "receipt_reference":body.get("receipt_reference"),"anchor_digest":body.get("anchor_digest"),
   "verifier_reference":verifier_reference,"errors":list(dict.fromkeys(errors)),
   "production_receipt_verified":False}

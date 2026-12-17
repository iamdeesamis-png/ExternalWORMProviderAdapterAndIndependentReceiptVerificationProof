"""WORM provider contract, capability attestation and role-separation policy."""
from typing import Protocol,runtime_checkable
from datetime import datetime,timezone
from .canonical import canonical,digest,ref,fp
from .errors import ContractError,AttestationError,AuthorizationError
@runtime_checkable
class WORMProvider(Protocol):
 def put_anchor(self,repo42_store_receipt:dict,retention_until:str,actor_reference:str)->dict:...
 def get_receipt(self,receipt_reference:str,verifier_reference:str)->dict|None:...
 def list_heads(self,verifier_reference:str)->dict:...
class ProviderContract:
 REQUIRED=("append_only","object_lock","compliance_retention","signed_receipts",
  "signed_head_listing","independent_audit_read","receipt_recovery","retention_metadata",
  "object_lock_proof","no_single_admin_override")
 @staticmethod
 def validate_roles(roles):
  errors=[]
  if not isinstance(roles,dict):return {"valid":False,"errors":["ROLE_MAP_INVALID"]}
  for k in ("writer","retention_admin","provider_admin"):
   if not ref(roles.get(k)):errors.append("ROLE_REFERENCE_INVALID:"+k)
  auditors=roles.get("auditors")
  if not isinstance(auditors,list) or len(auditors)<2 or any(not ref(x) for x in auditors):
   errors.append("TWO_INDEPENDENT_AUDITORS_REQUIRED");auditors=[]
  vals=[roles.get("writer"),roles.get("retention_admin"),roles.get("provider_admin"),*auditors]
  if len(set(vals))!=len(vals):errors.append("ACCOUNT_ADMIN_ROLE_COLLISION")
  return {"valid":not errors,"errors":errors}
 @classmethod
 def validate_attestation(cls,attestation,crypto,provider_public_key,pinned_fingerprint,now=None):
  errors=[]
  if not isinstance(attestation,dict) or attestation.get("schema")!="WORMProviderCapabilityAttestation/1":
   return {"valid":False,"errors":["ATTESTATION_SCHEMA_INVALID"]}
  if not ref(attestation.get("provider_reference")):errors.append("PROVIDER_REFERENCE_INVALID")
  if not ref(attestation.get("account_reference")):errors.append("PROVIDER_ACCOUNT_REFERENCE_INVALID")
  roles=cls.validate_roles(attestation.get("roles"));errors.extend(roles["errors"])
  caps=attestation.get("capabilities")
  if not isinstance(caps,dict):caps={}
  for k in cls.REQUIRED:
   if caps.get(k) is not True:errors.append("PROVIDER_CAPABILITY_MISSING:"+k)
  if caps.get("object_lock_mode")!="COMPLIANCE":errors.append("COMPLIANCE_OBJECT_LOCK_REQUIRED")
  if caps.get("retention_min_seconds",0)<86400:errors.append("RETENTION_MINIMUM_TOO_SHORT")
  for k in ("provider_admin_can_delete","retention_admin_can_delete","writer_can_delete","retention_admin_can_shorten","single_admin_can_override"):
   if caps.get(k) is not False:errors.append("UNSAFE_ADMIN_CAPABILITY:"+k)
  if attestation.get("synthetic") is not True:errors.append("SYNTHETIC_ATTESTATION_REQUIRED_FOR_THIS_BUILD")
  if attestation.get("algorithm") not in ("Ed25519","ECDSA-P256-SHA256"):errors.append("ATTESTATION_ALGORITHM_INVALID")
  if attestation.get("key_fingerprint")!=pinned_fingerprint or not fp(pinned_fingerprint):
   errors.append("PROVIDER_KEY_PIN_MISMATCH")
  try:
   env=attestation["signature"]
   if not crypto.verify_envelope(env,provider_public_key,pinned_fingerprint):errors.append("PROVIDER_ATTESTATION_SIGNATURE_INVALID")
   if env.get("payload")!=attestation.get("payload"):errors.append("ATTESTATION_PAYLOAD_BINDING_INVALID")
   if attestation["payload"]!=cls.attestation_payload(attestation):errors.append("ATTESTATION_CONTENT_BINDING_INVALID")
  except Exception:errors.append("ATTESTATION_SIGNATURE_MALFORMED")
  now=now or datetime.now(timezone.utc)
  try:
   start=datetime.fromisoformat(attestation["valid_from"].replace("Z","+00:00"))
   end=datetime.fromisoformat(attestation["valid_until"].replace("Z","+00:00"))
   if start.tzinfo is None or end.tzinfo is None or not start<=now<=end:errors.append("ATTESTATION_NOT_CURRENT")
  except Exception:errors.append("ATTESTATION_VALIDITY_INVALID")
  return {"valid":not errors,"errors":list(dict.fromkeys(errors))}
 @staticmethod
 def attestation_payload(a):
  return {"schema":a["schema"],"provider_reference":a["provider_reference"],
   "account_reference":a["account_reference"],"roles":a["roles"],"capabilities":a["capabilities"],
   "algorithm":a["algorithm"],"key_fingerprint":a["key_fingerprint"],
   "valid_from":a["valid_from"],"valid_until":a["valid_until"],"synthetic":a["synthetic"]}
 def authorize_writer(self,actor,roles):
  if actor!=roles.get("writer"):raise AuthorizationError("ONLY_DESIGNATED_WRITER_MAY_SUBMIT")
 def authorize_auditor(self,verifier,roles,submitter=None):
  if verifier not in roles.get("auditors",[]):raise AuthorizationError("ONLY_REGISTERED_INDEPENDENT_AUDITOR_MAY_VERIFY")
  if verifier in (roles.get("writer"),roles.get("retention_admin"),roles.get("provider_admin"),submitter):
   raise AuthorizationError("VERIFIER_NOT_INDEPENDENT_OF_SUBMITTER_OR_PROVIDER_ADMIN")

"""Signed witness key revocation and rotation evidence validation."""
from datetime import datetime,timezone
from .canonical import digest,fp,ref
from .errors import RevocationError
def status_payload(e):
 return {k:e[k] for k in ("schema","witness_reference","key_fingerprint","status",
  "effective_at","expires_at","sequence","previous_evidence_digest",
  "replacement_key_fingerprint","synthetic","issuer_reference")}
def validate_key_status(evidence,crypto,issuer_public_key,issuer_fingerprint,
 witness_reference,key_fingerprint,now=None):
 errors=[]
 if not isinstance(evidence,dict) or evidence.get("schema")!="WitnessKeyStatusEvidence/1":
  return {"valid":False,"errors":["KEY_STATUS_SCHEMA_INVALID"]}
 if not ref(evidence.get("witness_reference")) or evidence.get("witness_reference")!=witness_reference:
  errors.append("WITNESS_REFERENCE_MISMATCH")
 if evidence.get("key_fingerprint")!=key_fingerprint or not fp(key_fingerprint):errors.append("KEY_FINGERPRINT_MISMATCH")
 if evidence.get("status") not in ("ACTIVE","REVOKED","ROTATED"):errors.append("KEY_STATUS_UNKNOWN")
 if evidence.get("synthetic") is not True:errors.append("SYNTHETIC_KEY_STATUS_REQUIRED")
 if not ref(evidence.get("issuer_reference")):errors.append("KEY_STATUS_ISSUER_INVALID")
 if evidence.get("status")=="REVOKED":errors.append("WITNESS_KEY_REVOKED")
 if evidence.get("status")=="ROTATED":
  if not fp(evidence.get("replacement_key_fingerprint")):errors.append("ROTATION_REPLACEMENT_KEY_INVALID")
  errors.append("WITNESS_KEY_ROTATED")
 try:
  now=now or datetime.now(timezone.utc)
  start=datetime.fromisoformat(evidence["effective_at"].replace("Z","+00:00"))
  end=datetime.fromisoformat(evidence["expires_at"].replace("Z","+00:00"))
  if start.tzinfo is None or end.tzinfo is None or not start<=now<=end:errors.append("KEY_STATUS_EVIDENCE_NOT_CURRENT")
 except Exception:errors.append("KEY_STATUS_TIME_INVALID")
 try:
  payload=status_payload(evidence);env=evidence["signature"]
  if env.get("payload")!=payload or not crypto.verify_envelope(env,issuer_public_key,issuer_fingerprint):
   errors.append("KEY_STATUS_ISSUER_SIGNATURE_INVALID")
 except Exception:errors.append("KEY_STATUS_SIGNATURE_MALFORMED")
 return {"valid":not errors,"status":evidence.get("status"),"errors":list(dict.fromkeys(errors)),
  "production_revocation_verified":False}
def make_synthetic_key_status(crypto,issuer_private,issuer_public,issuer_ref,witness_ref,key_fp,status,
 now=None,replacement=None,sequence=1,previous=None):
 now=now or datetime.now(timezone.utc)
 e={"schema":"WitnessKeyStatusEvidence/1","witness_reference":witness_ref,
  "key_fingerprint":key_fp,"status":status,"effective_at":now.isoformat(),
  "expires_at":(now.replace(year=now.year+1)).isoformat(),"sequence":sequence,
  "previous_evidence_digest":previous,"replacement_key_fingerprint":replacement,
  "synthetic":True,"issuer_reference":issuer_ref}
 e["signature"]=crypto.envelope("Ed25519",issuer_private,issuer_public,status_payload(e))
 return e

def validate_key_rotation(evidence,crypto,issuer_public_key,issuer_fingerprint,
 witness_reference,old_fingerprint,new_fingerprint,now=None):
 errors=[]
 if not isinstance(evidence,dict) or evidence.get("schema")!="WitnessKeyStatusEvidence/1":
  return {"valid":False,"errors":["KEY_ROTATION_SCHEMA_INVALID"]}
 if evidence.get("status")!="ROTATED":errors.append("KEY_ROTATION_STATUS_REQUIRED")
 if evidence.get("synthetic") is not True:errors.append("SYNTHETIC_KEY_ROTATION_REQUIRED")
 if not ref(evidence.get("issuer_reference")):errors.append("KEY_ROTATION_ISSUER_INVALID")
 if evidence.get("witness_reference")!=witness_reference:errors.append("KEY_ROTATION_WITNESS_MISMATCH")
 if evidence.get("key_fingerprint")!=old_fingerprint or not fp(old_fingerprint):errors.append("KEY_ROTATION_OLD_KEY_MISMATCH")
 if evidence.get("replacement_key_fingerprint")!=new_fingerprint or not fp(new_fingerprint):errors.append("KEY_ROTATION_NEW_KEY_MISMATCH")
 try:
  now=now or datetime.now(timezone.utc)
  start=datetime.fromisoformat(evidence["effective_at"].replace("Z","+00:00"))
  end=datetime.fromisoformat(evidence["expires_at"].replace("Z","+00:00"))
  if start.tzinfo is None or end.tzinfo is None or not start<=now<=end:errors.append("KEY_ROTATION_EVIDENCE_NOT_CURRENT")
 except Exception:errors.append("KEY_ROTATION_TIME_INVALID")
 try:
  payload=status_payload(evidence);env=evidence["signature"]
  if env.get("payload")!=payload or not crypto.verify_envelope(env,issuer_public_key,issuer_fingerprint):
   errors.append("KEY_ROTATION_ISSUER_SIGNATURE_INVALID")
 except Exception:errors.append("KEY_ROTATION_SIGNATURE_MALFORMED")
 return {"valid":not errors,"decision":"PASS_SYNTHETIC_ONLY" if not errors else "BLOCK",
  "old_key_usable":False,"replacement_key_fingerprint":new_fingerprint,
  "production_rotation_verified":False,"errors":list(dict.fromkeys(errors))}

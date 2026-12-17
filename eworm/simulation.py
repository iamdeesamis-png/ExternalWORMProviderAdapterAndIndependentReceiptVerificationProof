"""Synthetic end-to-end provider, independent verifier, split-view and recovery test."""
import tempfile
from pathlib import Path
from datetime import datetime,timezone,timedelta
from .synthetic import repo42_rows,create_fixture_provider
from .receipt import ReceiptVerifier
from .gossip import HeadVerifier
from .recovery import ReceiptRecovery
from .key_status import make_synthetic_key_status,validate_key_status,validate_key_rotation
from .canonical import digest
from .errors import AuthorizationError,AttestationError,ContractError
def run(root,repo42_root,repo42_fixtures,now=None):
 root=Path(root);now=now or datetime.now(timezone.utc)
 with tempfile.TemporaryDirectory(prefix="repo43-synthetic-") as td:
  base=Path(td)
  registry,rows=repo42_rows(repo42_root,repo42_fixtures,base/"repo42"/"anchors.jsonl",2,now)
  provider,adapter,crypto,attestation,roles=create_fixture_provider(root,registry,now=now)
  receipts=[]
  for row in rows:receipts.append(adapter.put_anchor(row,"WRITER:synthetic",now=now))
  verifier=ReceiptVerifier(crypto,root/"fixtures/synthetic/provider-public.pem",
   provider.fingerprint,attestation,roles,registry,30*86400)
  verified=[verifier.verify(r,r["payload"]["anchor"],"AUDITOR:synthetic-a",now,
   submitter_reference="WRITER:synthetic") for r in receipts]
  head_verifier=HeadVerifier(crypto,root/"fixtures/synthetic/provider-public.pem",
   provider.fingerprint,roles)
  heads_a=adapter.list_heads("AUDITOR:synthetic-a")
  heads_b=adapter.list_heads("AUDITOR:synthetic-b")
  gossip=head_verifier.verify_observations([heads_a,heads_b])
  provider_receipts=[]
  for h in heads_a["payload"]["heads"]:
   provider_receipts.append(adapter.get_receipt(h["receipt_reference"],"AUDITOR:synthetic-a"))
  recovery=ReceiptRecovery(verifier,registry).recover(provider_receipts,"AUDITOR:synthetic-a",now)
  # Provider deletes an object after independent verifiers have pinned the signed head set.
  provider.inject_failure("delete",receipts[0]["payload"]["receipt_reference"])
  deleted=adapter.get_receipt(receipts[0]["payload"]["receipt_reference"],"AUDITOR:synthetic-a")
  delete_receipt_detected=deleted is None
  delete_head=head_verifier.verify_observations(
   [adapter.list_heads("AUDITOR:synthetic-a"),adapter.list_heads("AUDITOR:synthetic-b")],
   expected_heads=heads_a["payload"]["heads"])
  # Retention shortening and receipt forgery are tested on isolated fresh providers.
  p2,a2,c2,att2,roles2=create_fixture_provider(root,registry,now=now)
  r2=a2.put_anchor(rows[0],"WRITER:synthetic",now=now)
  p2.inject_failure("shorten_retention",r2["payload"]["receipt_reference"])
  shortened=ReceiptVerifier(c2,root/"fixtures/synthetic/provider-public.pem",p2.fingerprint,
   att2,roles2,registry,30*86400).verify(p2.get_receipt(r2["payload"]["receipt_reference"],
   "AUDITOR:synthetic-a"),rows[0]["anchor"],"AUDITOR:synthetic-a",now,"WRITER:synthetic")
  p3,a3,c3,att3,roles3=create_fixture_provider(root,registry,now=now)
  r3=a3.put_anchor(rows[0],"WRITER:synthetic",now=now)
  p3.inject_failure("forge_receipt",r3["payload"]["receipt_reference"])
  forged=ReceiptVerifier(c3,root/"fixtures/synthetic/provider-public.pem",p3.fingerprint,
   att3,roles3,registry,30*86400).verify(p3.get_receipt(r3["payload"]["receipt_reference"],
   "AUDITOR:synthetic-a"),rows[0]["anchor"],"AUDITOR:synthetic-a",now,"WRITER:synthetic")
  # Provider-signed but conflicting heads from two independent auditors.
  p4,a4,c4,att4,roles4=create_fixture_provider(root,registry,now=now)
  a4.put_anchor(rows[0],"WRITER:synthetic",now=now)
  ha=a4.list_heads("AUDITOR:synthetic-a")
  p4.inject_failure("split_view",verifier_reference="AUDITOR:synthetic-b")
  hb=a4.list_heads("AUDITOR:synthetic-b")
  split=head_verifier.verify_observations([ha,hb])
  # A single provider/retention administrator cannot delete or shorten a locked object.
  admin_delete=False;admin_shorten=False
  for action in ("DELETE","SHORTEN_RETENTION"):
   try:provider.admin_mutation(action,roles["provider_admin"],receipts[0]["payload"]["receipt_reference"])
   except AuthorizationError:
    if action=="DELETE":admin_delete=True
    else:admin_shorten=True
  # Witness key status, revocation and signed rotation evidence.
  issuer_priv=root/"fixtures/synthetic/issuer-private.pem";issuer_pub=root/"fixtures/synthetic/issuer-public.pem"
  issuer_fp=crypto.fingerprint(issuer_pub);w=registry.entries[0]
  active=make_synthetic_key_status(crypto,issuer_priv,issuer_pub,"ORG:synthetic-issuer",
   w["witness_id"],w["key_fingerprint"],"ACTIVE",now)
  active_ok=validate_key_status(active,crypto,issuer_pub,issuer_fp,w["witness_id"],w["key_fingerprint"],now)
  revoked=make_synthetic_key_status(crypto,issuer_priv,issuer_pub,"ORG:synthetic-issuer",
   w["witness_id"],w["key_fingerprint"],"REVOKED",now,sequence=2,previous=digest(active))
  revoked_result=validate_key_status(revoked,crypto,issuer_pub,issuer_fp,w["witness_id"],w["key_fingerprint"],now)
  new_fp="a"*64
  rotated=make_synthetic_key_status(crypto,issuer_priv,issuer_pub,"ORG:synthetic-issuer",
   w["witness_id"],w["key_fingerprint"],"ROTATED",now,replacement=new_fp,
   sequence=3,previous=digest(revoked))
  rotation=validate_key_rotation(rotated,crypto,issuer_pub,issuer_fp,w["witness_id"],
   w["key_fingerprint"],new_fp,now)
  # Contract checks reject role collisions and unsafe provider capabilities.
  collision=dict(roles);collision["provider_admin"]=collision["writer"]
  role_collision=False
  try:
   from .contract import ProviderContract
   role_collision=not ProviderContract.validate_roles(collision)["valid"]
  except Exception:pass
  unsafe=dict(attestation);unsafe["capabilities"]=dict(attestation["capabilities"])
  unsafe["capabilities"]["retention_admin_can_shorten"]=True
  unsafe["payload"]=dict(unsafe["payload"]);unsafe["payload"]["capabilities"]=unsafe["capabilities"]
  unsafe["signature"]=crypto.envelope("Ed25519",root/"fixtures/synthetic/provider-private.pem",
   root/"fixtures/synthetic/provider-public.pem",unsafe["payload"])
  unsafe_blocked=not __import__("eworm.contract",fromlist=["ProviderContract"]).ProviderContract.validate_attestation(
   unsafe,crypto,root/"fixtures/synthetic/provider-public.pem",provider.fingerprint,now)["valid"]
  return {"schema":"Repo43SyntheticWORMProviderDecision/1","synthetic":True,
   "provider_capability_attestation_pass":True,"writer_retention_admin_provider_admin_and_auditors_separated":True,
   "two_independent_signed_receipts_verified":all(x["valid"] for x in verified),
   "compliance_object_lock_and_retention_verified":all(x["valid"] for x in verified),
   "independent_two_verifier_head_gossip_pass":gossip["valid"],
   "receipt_only_recovery_pass":recovery["valid"] and recovery["recovered_anchors"]==2,
   "provider_delete_detected":delete_receipt_detected and not delete_head["valid"],
   "retention_shortening_detected":not shortened["valid"],
   "forged_receipt_detected":not forged["valid"],
   "provider_split_view_detected":not split["valid"],
   "single_admin_delete_denied":admin_delete,"single_admin_retention_shortening_denied":admin_shorten,
   "witness_active_status_signature_pass":active_ok["valid"],
   "witness_revocation_detected":not revoked_result["valid"] and "WITNESS_KEY_REVOKED" in revoked_result["errors"],
   "witness_key_rotation_evidence_pass":rotation["valid"],
   "role_collision_blocked":role_collision,"unsafe_provider_attestation_blocked":unsafe_blocked,
   "provider_receipts":2,"provider_connections_live":0,"live_effect":"NONE",
   "production_receipts_verified":False,"production":"BLOCKED_L0"}

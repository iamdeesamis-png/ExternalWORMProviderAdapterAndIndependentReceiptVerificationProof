import copy,json,tempfile,hashlib,unittest
from pathlib import Path
from datetime import datetime,timezone,timedelta
from eworm.crypto import OpenSSL
from eworm.contract import ProviderContract,WORMProvider
from eworm.adapter import ExternalWORMAdapter
from eworm.mock import MockWORMProvider
from eworm.receipt import ReceiptVerifier
from eworm.gossip import HeadVerifier
from eworm.recovery import ReceiptRecovery
from eworm.key_status import make_synthetic_key_status,validate_key_status,validate_key_rotation
from eworm.synthetic import repo42_rows,create_fixture_provider
from eworm.simulation import run
from eworm.live import evaluate
from eworm.canonical import digest
from eworm.errors import AuthorizationError,RetentionError,ContractError,RecoveryError
ROOT=Path(__file__).resolve().parents[1]
REPO42=Path.home()/"work/IndependentExternalAnchorAndWitnessVerificationProof"
FIX=ROOT/"fixtures/synthetic"
NOW=datetime.now(timezone.utc)
class WORMProviderTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix="repo43-test-");self.base=Path(self.tmp.name)
  self.registry,self.rows=repo42_rows(REPO42,REPO42/"fixtures/synthetic",
   self.base/"repo42"/"store.jsonl",2,NOW)
  self.provider,self.adapter,self.crypto,self.attestation,self.roles=create_fixture_provider(ROOT,self.registry,now=NOW)
  self.receipts=[self.adapter.put_anchor(x,"WRITER:synthetic",now=NOW) for x in self.rows]
  self.verifier=ReceiptVerifier(self.crypto,FIX/"provider-public.pem",self.provider.fingerprint,
   self.attestation,self.roles,self.registry,30*86400)
  self.head_verifier=HeadVerifier(self.crypto,FIX/"provider-public.pem",self.provider.fingerprint,self.roles)
 def tearDown(self):self.tmp.cleanup()
 def test_provider_implements_required_interface(self):
  self.assertIsInstance(self.provider,WORMProvider)
  self.assertTrue(callable(self.adapter.put_anchor));self.assertTrue(callable(self.adapter.get_receipt))
  self.assertTrue(callable(self.adapter.list_heads))
 def test_provider_capability_attestation_signature_passes(self):
  x=ProviderContract.validate_attestation(self.attestation,self.crypto,FIX/"provider-public.pem",
   self.provider.fingerprint,NOW)
  self.assertTrue(x["valid"],x["errors"])
 def test_writer_retention_admin_provider_admin_and_two_auditors_separated(self):
  self.assertTrue(ProviderContract.validate_roles(self.roles)["valid"])
  self.assertEqual(len(set([self.roles["writer"],self.roles["retention_admin"],
   self.roles["provider_admin"],*self.roles["auditors"]])),5)
 def test_role_collision_blocks_provider_attestation(self):
  roles=dict(self.roles);roles["provider_admin"]=roles["writer"]
  self.assertFalse(ProviderContract.validate_roles(roles)["valid"])
 def test_only_writer_can_submit(self):
  with self.assertRaises(AuthorizationError):
   self.adapter.put_anchor(self.rows[0],"RETENTION_ADMIN:synthetic",now=NOW)
 def test_only_registered_auditors_can_read(self):
  with self.assertRaises(AuthorizationError):
   self.adapter.get_receipt(self.receipts[0]["payload"]["receipt_reference"],"WRITER:synthetic")
 def test_retention_period_cannot_be_shortened_at_submission(self):
  with self.assertRaises(RetentionError):
   self.provider.put_anchor(self.rows[0],(NOW+timedelta(seconds=10)).isoformat(),"WRITER:synthetic")
 def test_provider_receipt_signature_and_retention_verify(self):
  for r in self.receipts:
   x=self.verifier.verify(r,r["payload"]["anchor"],"AUDITOR:synthetic-a",NOW,"WRITER:synthetic")
   self.assertTrue(x["valid"],x["errors"])
 def test_receipt_forgery_detected(self):
  r=copy.deepcopy(self.receipts[0]);r["payload"]["anchor_digest"]="f"*64
  x=self.verifier.verify(r,r["payload"]["anchor"],"AUDITOR:synthetic-a",NOW,"WRITER:synthetic")
  self.assertFalse(x["valid"])
 def test_receipt_signature_forgery_detected(self):
  r=copy.deepcopy(self.receipts[0]);r["signature"]["signature_hex"]="00"*64
  x=self.verifier.verify(r,r["payload"]["anchor"],"AUDITOR:synthetic-a",NOW,"WRITER:synthetic")
  self.assertFalse(x["valid"])
 def test_receipt_wrong_anchor_binding_detected(self):
  wrong=dict(self.receipts[0]["payload"]["anchor"]);wrong["journal_head"]="f"*64
  x=self.verifier.verify(self.receipts[0],wrong,"AUDITOR:synthetic-a",NOW,"WRITER:synthetic")
  self.assertFalse(x["valid"])
 def test_receipt_wrong_submitter_verifier_blocked(self):
  x=self.verifier.verify(self.receipts[0],self.receipts[0]["payload"]["anchor"],
   "WRITER:synthetic",NOW,"WRITER:synthetic")
  self.assertFalse(x["valid"])
  self.assertIn("ONLY_REGISTERED_INDEPENDENT_AUDITOR_MAY_VERIFY",x["errors"])
 def test_retention_shortening_after_write_detected(self):
  ref=self.receipts[0]["payload"]["receipt_reference"]
  self.provider.inject_failure("shorten_retention",ref)
  r=self.adapter.get_receipt(ref,"AUDITOR:synthetic-a")
  x=self.verifier.verify(r,r["payload"]["anchor"],"AUDITOR:synthetic-a",NOW,"WRITER:synthetic")
  self.assertFalse(x["valid"])
 def test_provider_delete_detected_by_independent_expected_head(self):
  a=self.adapter.list_heads("AUDITOR:synthetic-a");b=self.adapter.list_heads("AUDITOR:synthetic-b")
  self.assertTrue(self.head_verifier.verify_observations([a,b])["valid"])
  ref=self.receipts[0]["payload"]["receipt_reference"];self.provider.inject_failure("delete",ref)
  self.assertIsNone(self.adapter.get_receipt(ref,"AUDITOR:synthetic-a"))
  x=self.head_verifier.verify_observations([self.adapter.list_heads("AUDITOR:synthetic-a"),
   self.adapter.list_heads("AUDITOR:synthetic-b")],expected_heads=a["payload"]["heads"])
  self.assertFalse(x["valid"]);self.assertIn("PROVIDER_HEAD_OMISSION_OR_UNEXPECTED_OBJECT",x["errors"])
 def test_two_independent_provider_head_observations_pass(self):
  a=self.adapter.list_heads("AUDITOR:synthetic-a");b=self.adapter.list_heads("AUDITOR:synthetic-b")
  self.assertTrue(self.head_verifier.verify_observations([a,b])["valid"])
 def test_provider_split_view_equivocation_detected(self):
  a=self.adapter.list_heads("AUDITOR:synthetic-a")
  self.provider.inject_failure("split_view",verifier_reference="AUDITOR:synthetic-b")
  b=self.adapter.list_heads("AUDITOR:synthetic-b")
  x=self.head_verifier.verify_observations([a,b])
  self.assertFalse(x["valid"]);self.assertIn("PROVIDER_SPLIT_VIEW_EQUIVOCATION",x["errors"])
 def test_provider_head_signature_forgery_detected(self):
  a=self.adapter.list_heads("AUDITOR:synthetic-a");b=self.adapter.list_heads("AUDITOR:synthetic-b")
  b["signature"]["signature_hex"]="00"*64
  self.assertFalse(self.head_verifier.verify_observations([a,b])["valid"])
 def test_receipt_only_recovery_reconstructs_repo42_chain(self):
  heads=self.adapter.list_heads("AUDITOR:synthetic-a")["payload"]["heads"]
  receipts=[self.adapter.get_receipt(h["receipt_reference"],"AUDITOR:synthetic-a") for h in heads]
  x=ReceiptRecovery(self.verifier,self.registry).recover(receipts,"AUDITOR:synthetic-a",NOW)
  self.assertTrue(x["valid"]);self.assertEqual(x["recovered_anchors"],2)
  self.assertEqual(x["source"],"PROVIDER_SIGNED_RECEIPTS_ONLY")
 def test_missing_provider_receipt_breaks_recovery_chain(self):
  self.provider.inject_failure("delete",self.receipts[0]["payload"]["receipt_reference"])
  h=self.adapter.list_heads("AUDITOR:synthetic-a")["payload"]["heads"]
  receipts=[self.adapter.get_receipt(x["receipt_reference"],"AUDITOR:synthetic-a") for x in h]
  with self.assertRaises(RecoveryError):
   ReceiptRecovery(self.verifier,self.registry).recover(receipts,"AUDITOR:synthetic-a",NOW)
 def test_single_admin_cannot_delete_or_shorten(self):
  for action in ("DELETE","SHORTEN_RETENTION"):
   with self.assertRaises(AuthorizationError):
    self.provider.admin_mutation(action,self.roles["provider_admin"],
     self.receipts[0]["payload"]["receipt_reference"])
 def test_unsafe_provider_attestation_capability_blocked(self):
  a=copy.deepcopy(self.attestation);a["capabilities"]["retention_admin_can_shorten"]=True
  a["payload"]=ProviderContract.attestation_payload(a)
  a["signature"]=self.crypto.envelope("Ed25519",FIX/"provider-private.pem",
   FIX/"provider-public.pem",a["payload"])
  x=ProviderContract.validate_attestation(a,self.crypto,FIX/"provider-public.pem",
   self.provider.fingerprint,NOW)
  self.assertFalse(x["valid"])
 def test_stale_provider_attestation_blocked(self):
  x=ProviderContract.validate_attestation(self.attestation,self.crypto,FIX/"provider-public.pem",
   self.provider.fingerprint,NOW+timedelta(days=500))
  self.assertFalse(x["valid"])
 def test_repo42_witness_quorum_shortfall_blocks_adapter(self):
  row=copy.deepcopy(self.rows[0]);row["quorum_receipt"]=row["quorum_receipt"][:1]
  body={k:v for k,v in row.items() if k!="store_digest"};row["store_digest"]=digest(body)
  with self.assertRaises(ContractError):self.adapter.put_anchor(row,"WRITER:synthetic",now=NOW)
 def test_active_witness_key_status_passes(self):
  w=self.registry.entries[0];ip=FIX/"issuer-public.pem";ik=FIX/"issuer-private.pem"
  ev=make_synthetic_key_status(self.crypto,ik,ip,"ORG:issuer",w["witness_id"],
   w["key_fingerprint"],"ACTIVE",NOW)
  x=validate_key_status(ev,self.crypto,ip,self.crypto.fingerprint(ip),w["witness_id"],
   w["key_fingerprint"],NOW)
  self.assertTrue(x["valid"],x["errors"])
 def test_witness_revocation_detected(self):
  w=self.registry.entries[0];ip=FIX/"issuer-public.pem";ik=FIX/"issuer-private.pem"
  ev=make_synthetic_key_status(self.crypto,ik,ip,"ORG:issuer",w["witness_id"],
   w["key_fingerprint"],"REVOKED",NOW)
  x=validate_key_status(ev,self.crypto,ip,self.crypto.fingerprint(ip),w["witness_id"],
   w["key_fingerprint"],NOW)
  self.assertFalse(x["valid"]);self.assertIn("WITNESS_KEY_REVOKED",x["errors"])
 def test_witness_key_rotation_evidence_passes_and_old_key_is_not_usable(self):
  w=self.registry.entries[0];ip=FIX/"issuer-public.pem";ik=FIX/"issuer-private.pem"
  new="a"*64
  ev=make_synthetic_key_status(self.crypto,ik,ip,"ORG:issuer",w["witness_id"],
   w["key_fingerprint"],"ROTATED",NOW,replacement=new)
  x=validate_key_rotation(ev,self.crypto,ip,self.crypto.fingerprint(ip),
   w["witness_id"],w["key_fingerprint"],new,NOW)
  self.assertTrue(x["valid"]);self.assertFalse(x["old_key_usable"])
  old=validate_key_status(ev,self.crypto,ip,self.crypto.fingerprint(ip),w["witness_id"],
   w["key_fingerprint"],NOW)
  self.assertFalse(old["valid"])
 def test_forged_key_status_issuer_signature_rejected(self):
  w=self.registry.entries[0];ip=FIX/"issuer-public.pem";ik=FIX/"issuer-private.pem"
  ev=make_synthetic_key_status(self.crypto,ik,ip,"ORG:issuer",w["witness_id"],
   w["key_fingerprint"],"ACTIVE",NOW);ev["signature"]["signature_hex"]="00"*64
  x=validate_key_status(ev,self.crypto,ip,self.crypto.fingerprint(ip),w["witness_id"],
   w["key_fingerprint"],NOW)
  self.assertFalse(x["valid"])
 def test_fuzz_receipt_signature_hex_fail_closed(self):
  for value in (None,True,0,[],{}, "not-hex"):
   r=copy.deepcopy(self.receipts[0]);r["signature"]["signature_hex"]=value
   self.assertFalse(self.verifier.verify(r,r["payload"]["anchor"],
    "AUDITOR:synthetic-a",NOW,"WRITER:synthetic")["valid"])
 def test_fuzz_receipt_retention_metadata_fail_closed(self):
  for value in (None,True,0,[],{}):
   r=copy.deepcopy(self.receipts[0]);r["payload"]["retention_metadata"]["retain_until"]=value
   self.assertFalse(self.verifier.verify(r,r["payload"]["anchor"],
    "AUDITOR:synthetic-a",NOW,"WRITER:synthetic")["valid"])
 def test_fuzz_attestation_capabilities_fail_closed(self):
  for value in (None,False,0,[],{}):
   a=copy.deepcopy(self.attestation);a["capabilities"]=value
   a["payload"]=ProviderContract.attestation_payload(a)
   a["signature"]=self.crypto.envelope("Ed25519",FIX/"provider-private.pem",
    FIX/"provider-public.pem",a["payload"])
   self.assertFalse(ProviderContract.validate_attestation(a,self.crypto,FIX/"provider-public.pem",
    self.provider.fingerprint,NOW)["valid"])
 def test_synthetic_end_to_end_all_failure_injections_detected(self):
  x=run(ROOT,REPO42,REPO42/"fixtures/synthetic",NOW)
  for k in ("provider_capability_attestation_pass","writer_retention_admin_provider_admin_and_auditors_separated",
   "two_independent_signed_receipts_verified","compliance_object_lock_and_retention_verified",
   "independent_two_verifier_head_gossip_pass","receipt_only_recovery_pass","provider_delete_detected",
   "retention_shortening_detected","forged_receipt_detected","provider_split_view_detected",
   "single_admin_delete_denied","single_admin_retention_shortening_denied",
   "witness_active_status_signature_pass","witness_revocation_detected",
   "witness_key_rotation_evidence_pass","role_collision_blocked","unsafe_provider_attestation_blocked"):
   self.assertTrue(x[k],k)
  self.assertEqual(x["provider_connections_live"],0);self.assertEqual(x["live_effect"],"NONE")
  self.assertEqual(x["production"],"BLOCKED_L0")
 def test_live_evaluation_exact_not_verified_baseline(self):
  x=evaluate()
  self.assertEqual(x["providers_connected"],0);self.assertEqual(x["provider_receipts_verified"],0)
  self.assertEqual(x["worm_provider_status"],"NOT_VERIFIED")
  self.assertEqual(x["ceremony"],"NO_GO_UNCHANGED");self.assertEqual(x["production"],"BLOCKED_L0")
  self.assertFalse(x["execution_enabled"])

 def test_provider_bootstrap_from_existing_repo42_checkpoint_is_explicit(self):
  p,a,c,att,roles=create_fixture_provider(ROOT,self.registry,now=NOW)
  r=a.put_anchor(self.rows[1],"WRITER:synthetic",now=NOW)
  v=ReceiptVerifier(c,FIX/"provider-public.pem",p.fingerprint,att,roles,self.registry,30*86400)
  x=ReceiptRecovery(v,self.registry).recover([r],"AUDITOR:synthetic-a",NOW)
  self.assertTrue(x["valid"]);self.assertFalse(x["history_complete_from_genesis"])
  self.assertEqual(x["bootstrap_predecessor_reference"],self.rows[1]["anchor"]["previous_anchor_receipt"])
 def test_malformed_receipt_metadata_object_fails_closed(self):
  r=copy.deepcopy(self.receipts[0]);r["payload"]["retention_metadata"]=None
  self.assertFalse(self.verifier.verify(r,r["payload"]["anchor"],
   "AUDITOR:synthetic-a",NOW,"WRITER:synthetic")["valid"])
 def test_malformed_object_lock_proof_fails_closed(self):
  r=copy.deepcopy(self.receipts[0]);r["payload"]["object_lock_proof"]=None
  self.assertFalse(self.verifier.verify(r,r["payload"]["anchor"],
   "AUDITOR:synthetic-a",NOW,"WRITER:synthetic")["valid"])
 def test_malformed_source_receipt_fails_closed(self):
  r=copy.deepcopy(self.receipts[0]);r["payload"]["repo42_store_receipt"]=None
  self.assertFalse(self.verifier.verify(r,r["payload"]["anchor"],
   "AUDITOR:synthetic-a",NOW,"WRITER:synthetic")["valid"])
 def test_malformed_head_observation_fails_closed(self):
  self.assertFalse(self.head_verifier.verify_observations([None,{}])["valid"])
 def test_malformed_provider_receipt_list_fails_closed(self):
  with self.assertRaises(RecoveryError):
   ReceiptRecovery(self.verifier,self.registry).recover([None],"AUDITOR:synthetic-a",NOW)
 def test_upstream_43_manifests_before_and_after_match(self):
  before=json.loads(Path("/tmp/repo43-upstream-before.json").read_text())
  self.assertEqual(before["count"],43);self.assertTrue(before["all_pass"])
  rows=[]
  for x in before["repositories"]:
   mf=Path.home()/"work"/x["repository"]/"MANIFEST.sha256"
   rows.append((x["repository"],hashlib.sha256(mf.read_bytes()).hexdigest()))
  self.assertEqual([(x["repository"],x["manifest_sha256"]) for x in before["repositories"]],rows)
if __name__=="__main__":unittest.main(verbosity=2)

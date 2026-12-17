"""Independent signed head observations and provider split-view detection."""
from .canonical import digest
from .errors import SplitViewError
class HeadVerifier:
 def __init__(self,crypto,provider_public_key,pinned_fingerprint,roles):
  self.crypto=crypto;self.public_key=provider_public_key;self.pinned=pinned_fingerprint;self.roles=roles
 def verify_observations(self,observations,expected_heads=None):
  errors=[];accepted=[];seen=set()
  if not isinstance(observations,list) or len(observations)<2:
   return {"valid":False,"decision":"BLOCK","errors":["TWO_INDEPENDENT_HEAD_OBSERVATIONS_REQUIRED"]}
  for obs in observations:
   if not isinstance(obs,dict):errors.append("HEAD_OBSERVATION_MALFORMED");continue
   p=obs.get("payload",{})
   if not isinstance(p,dict):errors.append("HEAD_OBSERVATION_PAYLOAD_MALFORMED");continue
   verifier=p.get("observer_reference")
   if verifier not in self.roles.get("auditors",[]):errors.append("UNREGISTERED_HEAD_VERIFIER");continue
   if verifier in seen:errors.append("DUPLICATE_HEAD_VERIFIER");continue
   seen.add(verifier)
   if obs.get("synthetic") is not True or p.get("synthetic") is not True:
    errors.append("HEAD_OBSERVATION_NOT_SYNTHETIC_FIXTURE");continue
   env=obs.get("signature",{})
   if not isinstance(env,dict):errors.append("HEAD_OBSERVATION_SIGNATURE_MALFORMED");continue
   if env.get("payload")!=p or not self.crypto.verify_envelope(env,self.public_key,self.pinned):
    errors.append("HEAD_OBSERVATION_SIGNATURE_INVALID");continue
   accepted.append(p)
  if len(accepted)<2:errors.append("INDEPENDENT_HEAD_OBSERVATION_QUORUM_SHORTFALL")
  if len(accepted)>=2:
   first=accepted[0]
   for p in accepted[1:]:
    if p.get("provider_reference")!=first.get("provider_reference"):errors.append("PROVIDER_IDENTITY_MISMATCH")
    if p.get("account_reference")!=first.get("account_reference"):errors.append("PROVIDER_ACCOUNT_MISMATCH")
    if p.get("snapshot_sequence")!=first.get("snapshot_sequence"):errors.append("PROVIDER_HEAD_SEQUENCE_SPLIT_VIEW")
    if p.get("heads")!=first.get("heads") or p.get("latest_receipt_digest")!=first.get("latest_receipt_digest"):
     errors.append("PROVIDER_SPLIT_VIEW_EQUIVOCATION")
   if expected_heads is not None:
    expected=sorted(expected_heads,key=lambda x:(x["log_id"],x["sequence"]))
    for p in accepted:
     observed=p.get("heads",[])
     if observed!=expected:errors.append("PROVIDER_HEAD_OMISSION_OR_UNEXPECTED_OBJECT")
  return {"valid":not errors,"decision":"PASS_SYNTHETIC_ONLY" if not errors else "BLOCK",
   "verifiers":[p["observer_reference"] for p in accepted],
   "observed_head_sets":len({digest(p.get("heads")) for p in accepted}),
   "errors":list(dict.fromkeys(errors)),"production_gossip_verified":False}

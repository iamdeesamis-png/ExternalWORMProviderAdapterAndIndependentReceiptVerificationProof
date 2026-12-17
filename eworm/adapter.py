"""Provider adapter implementing put-anchor, get-receipt and list-heads contract."""
from datetime import datetime,timezone,timedelta
from .contract import ProviderContract,WORMProvider
from .canonical import digest
from .errors import AttestationError,ContractError
class ExternalWORMAdapter:
 def __init__(self,provider,attestation,crypto,provider_public_key,pinned_fingerprint,
  roles,witness_registry,minimum_retention_seconds=30*86400):
  if not isinstance(provider,WORMProvider):raise ContractError("WORM_PROVIDER_INTERFACE_INCOMPLETE")
  self.provider=provider;self.attestation=attestation;self.crypto=crypto
  self.provider_public_key=provider_public_key;self.pinned=pinned_fingerprint
  self.roles=roles;self.witness_registry=witness_registry
  self.minimum_retention_seconds=minimum_retention_seconds
  check=ProviderContract.validate_attestation(attestation,crypto,provider_public_key,pinned_fingerprint)
  if not check["valid"]:raise AttestationError("PROVIDER_ATTESTATION_BLOCKED:"+",".join(check["errors"]))
  if attestation["roles"]!=roles:raise AttestationError("PROVIDER_ROLE_BINDING_MISMATCH")
 def put_anchor(self,repo42_store_receipt,actor_reference,retention_until=None,now=None):
  ProviderContract().authorize_writer(actor_reference,self.roles)
  if not isinstance(repo42_store_receipt,dict):raise ContractError("REPO42_STORE_RECEIPT_REQUIRED")
  body={k:v for k,v in repo42_store_receipt.items() if k!="store_digest"}
  if repo42_store_receipt.get("store_digest")!=digest(body):raise ContractError("REPO42_STORE_RECEIPT_DIGEST_INVALID")
  anchor=repo42_store_receipt.get("anchor");signatures=repo42_store_receipt.get("quorum_receipt")
  q=self.witness_registry.verify_quorum(anchor,signatures,2)
  if not q["valid"]:raise ContractError("REPO42_WITNESS_QUORUM_INVALID:"+",".join(q["errors"]))
  now=now or datetime.now(timezone.utc)
  until=retention_until or (now+timedelta(seconds=self.minimum_retention_seconds+120)).isoformat()
  return self.provider.put_anchor(repo42_store_receipt,until,actor_reference)
 def get_receipt(self,receipt_reference,verifier_reference):
  return self.provider.get_receipt(receipt_reference,verifier_reference)
 def list_heads(self,verifier_reference):
  return self.provider.list_heads(verifier_reference)

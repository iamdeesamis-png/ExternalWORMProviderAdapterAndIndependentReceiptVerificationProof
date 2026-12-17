"""OpenSSL CLI adapter. Repository fixtures are synthetic test-only keys."""
import hashlib,shutil,subprocess,tempfile
from pathlib import Path
from .canonical import canonical
from .errors import ReceiptError
class OpenSSL:
 def __init__(self,executable=None,timeout=5):
  self.executable=executable or shutil.which("openssl");self.timeout=timeout
 def run(self,args):
  if not self.executable:raise ReceiptError("OPENSSL_UNAVAILABLE")
  try:r=subprocess.run([self.executable,*args],capture_output=True,timeout=self.timeout,check=False)
  except Exception as e:raise ReceiptError("OPENSSL_EXECUTION_FAILURE") from e
  return r.returncode==0
 def fingerprint(self,pub):
  try:r=subprocess.run([self.executable,"pkey","-pubin","-in",str(pub),"-outform","DER"],capture_output=True,timeout=self.timeout,check=False)
  except Exception as e:raise ReceiptError("PUBLIC_KEY_FINGERPRINT_FAILURE") from e
  if r.returncode:raise ReceiptError("PUBLIC_KEY_FINGERPRINT_FAILURE")
  return hashlib.sha256(r.stdout).hexdigest()
 def sign(self,algorithm,private_key,payload):
  if algorithm not in ("Ed25519","ECDSA-P256-SHA256"):raise ReceiptError("ALGORITHM_NOT_ALLOWED")
  with tempfile.TemporaryDirectory(prefix="repo43-sign-") as td:
   d=Path(td);m=d/"message";s=d/"signature";m.write_bytes(payload)
   if algorithm=="Ed25519":args=["pkeyutl","-sign","-inkey",str(private_key),"-rawin","-in",str(m),"-out",str(s)]
   else:args=["dgst","-sha256","-sign",str(private_key),"-out",str(s),str(m)]
   if not self.run(args):raise ReceiptError("SIGNATURE_CREATION_FAILED")
   return s.read_bytes()
 def verify(self,algorithm,public_key,payload,signature):
  if algorithm not in ("Ed25519","ECDSA-P256-SHA256"):return False
  with tempfile.TemporaryDirectory(prefix="repo43-verify-") as td:
   d=Path(td);m=d/"message";s=d/"signature";m.write_bytes(payload);s.write_bytes(signature)
   if algorithm=="Ed25519":args=["pkeyutl","-verify","-pubin","-inkey",str(public_key),"-rawin","-in",str(m),"-sigfile",str(s)]
   else:args=["dgst","-sha256","-verify",str(public_key),"-signature",str(s),str(m)]
   return self.run(args)
 def envelope(self,algorithm,private_key,public_key,payload):
  return {"payload":payload,"algorithm":algorithm,"key_fingerprint":self.fingerprint(public_key),
   "signature_hex":self.sign(algorithm,private_key,canonical(payload)).hex(),"synthetic":True}
 def verify_envelope(self,envelope,public_key,expected_fingerprint):
  if not isinstance(envelope,dict) or envelope.get("synthetic") is not True:return False
  if envelope.get("algorithm") not in ("Ed25519","ECDSA-P256-SHA256"):return False
  if self.fingerprint(public_key)!=expected_fingerprint or envelope.get("key_fingerprint")!=expected_fingerprint:return False
  try:sig=bytes.fromhex(envelope["signature_hex"])
  except Exception:return False
  return self.verify(envelope["algorithm"],public_key,canonical(envelope["payload"]),sig)

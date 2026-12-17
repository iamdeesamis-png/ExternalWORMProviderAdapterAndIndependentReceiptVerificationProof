import argparse,json,tempfile
from pathlib import Path
from .live import evaluate
from .simulation import run
ROOT=Path(__file__).resolve().parents[1]
REPO42=Path.home()/"work/IndependentExternalAnchorAndWitnessVerificationProof"
def main():
 ap=argparse.ArgumentParser(prog="external-worm-provider-receipt-proof")
 sp=ap.add_subparsers(dest="command",required=True)
 for n in ("live-evaluate","simulate","verify-live-provider","verify-live-receipts"):sp.add_parser(n)
 a=ap.parse_args()
 if a.command=="live-evaluate":
  x=evaluate();(ROOT/"examples/live-evaluation.json").write_text(json.dumps(x,indent=2,sort_keys=True)+"\n")
  print(json.dumps(x,indent=2))
 elif a.command=="simulate":
  x=run(ROOT,REPO42,REPO42/"fixtures/synthetic")
  (ROOT/"examples/synthetic-provider-decision.json").write_text(json.dumps(x,indent=2,sort_keys=True)+"\n")
  print(json.dumps(x,indent=2))
 elif a.command=="verify-live-provider":
  print(json.dumps({"valid":False,"status":"NOT_VERIFIED","providers_connected":0,
   "reason":"No real provider connector, account or signed capability attestation is configured"},indent=2))
 elif a.command=="verify-live-receipts":
  print(json.dumps({"valid":False,"status":"NOT_VERIFIED","provider_receipts_verified":0,
   "reason":"No real provider receipt or independent production verifier is configured"},indent=2))
if __name__=="__main__":main()

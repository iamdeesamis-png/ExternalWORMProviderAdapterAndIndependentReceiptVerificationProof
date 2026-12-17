NAMES = ['./fixtures/synthetic/ecdsa-test-private.pem', './fixtures/synthetic/ed25519-test-private.pem', './fixtures/synthetic/issuer-private.pem', './fixtures/synthetic/provider-private.pem']
"""Run synthetic tests in a throwaway copy. Never export generated keys."""
from pathlib import Path
import shutil, subprocess, tempfile, sys
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)/"proof"
    shutil.copytree(Path(__file__).resolve().parent, root, ignore=shutil.ignore_patterns(".git","__pycache__"))
    for name in NAMES:
        key = root/name
        pub = key.with_name(key.name.replace("-private", "-public"))
        args = ["ED25519"]
        if "ecdsa" in name:
            args = ["EC","-pkeyopt","ec_paramgen_curve:P-256"]
        elif any(x in name for x in ("rsa","root-test","leaf-test","intermediate-test")) or "-private" not in name:
            args = ["RSA","-pkeyopt","rsa_keygen_bits:2048"]
        subprocess.run(["openssl","genpkey","-algorithm",*args,"-out",key], check=True,stderr=subprocess.DEVNULL)
        if pub != key:
            subprocess.run(["openssl","pkey","-in",key,"-pubout","-out",pub],check=True)
    sys.exit(subprocess.call([sys.executable,"-B","-m","unittest","discover","-s","tests","-q"],cwd=root))

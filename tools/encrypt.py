"""Cifra os dados do painel com a senha de acesso.

Uso: SENHA='...' python3 tools/encrypt.py dados.json pasta_das_imagens saida.enc.json
Gera AES-256-GCM com chave PBKDF2-SHA256 (310.000 iterações). As imagens vão
dentro do arquivo cifrado, como data URI, então nada fica legível no repositório.
"""
import base64, json, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 310000
src, imgdir, out = sys.argv[1:4]
pw = os.environ["SENHA"].encode()
data = json.load(open(src, encoding="utf-8"))
imgs = {}
for loja in data["lojas"]:
    for i in loja.get("imgs", []):
        p = i["s"]
        if p not in imgs:
            b = open(os.path.join(imgdir, os.path.basename(p)), "rb").read()
            imgs[p] = "data:image/jpeg;base64," + base64.b64encode(b).decode()
data["img"] = imgs
salt, iv = os.urandom(16), os.urandom(12)
key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(pw)
ct = AESGCM(key).encrypt(iv, json.dumps(data, ensure_ascii=False).encode(), None)
b64 = lambda x: base64.b64encode(x).decode()
json.dump({"v": 1, "iter": ITER, "salt": b64(salt), "iv": b64(iv), "ct": b64(ct)}, open(out, "w"))
print("ok", out, len(ct))

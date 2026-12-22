"""Run on a trusted release publisher workstation only. Private key never ships.
Requires cryptography on the publisher machine; not on Windows Bridge client."""
import argparse, ast, base64, hashlib, json, pathlib, zipfile
import updater

def build(source,version,out,private_pem):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding,rsa
    updater.version(version)
    source=pathlib.Path(source);out=pathlib.Path(out)
    # Ensure the declared version matches the source constant.
    module=ast.parse((source/"bridge.py").read_text(encoding="utf-8"))
    vals=[ast.literal_eval(n.value) for n in module.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="VERSION" for t in n.targets)]
    if vals!=[version]:raise ValueError("Version constant must match")
    key=serialization.load_pem_private_key(pathlib.Path(private_pem).read_bytes(),password=None)
    if not isinstance(key,rsa.RSAPrivateKey) or key.key_size<2048:raise ValueError("RSA >=2048 private key required")
    out.mkdir(exist_ok=False,parents=True)
    name="NganNguyetBridge-"+version+".zip";path=out/name
    with zipfile.ZipFile(path,"x",zipfile.ZIP_DEFLATED) as z:
        for file in sorted(updater.FILES):z.write(source/file,file)
    data=path.read_bytes()
    m={"version":version,"filename":name,"size":len(data),"sha256":hashlib.sha256(data).hexdigest(),"manager_schema":1}
    updater.verify_package(data,m)
    raw=json.dumps(m,separators=(",",":"),sort_keys=True).encode("utf-8")
    (out/"manifest.json").write_bytes(raw);(out/"manifest.json.sig").write_bytes(key.sign(raw,padding.PKCS1v15(),hashes.SHA256()))
    nums=key.public_key().public_numbers()
    b64=lambda n:base64.b64encode(n.to_bytes((n.bit_length()+7)//8,"big")).decode("ascii")
    (out/"public-key.xml").write_text("<RSAKeyValue><Modulus>"+b64(nums.n)+"</Modulus><Exponent>"+b64(nums.e)+"</Exponent></RSAKeyValue>",encoding="ascii")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("source");p.add_argument("version");p.add_argument("out");p.add_argument("private_pem");a=p.parse_args();build(a.source,a.version,a.out,a.private_pem)

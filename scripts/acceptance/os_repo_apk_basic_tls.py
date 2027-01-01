"""在一次性 Linux 容器内验证真实 apk + TLS Basic + 私有 netrc，不输出或调用实际凭证。"""
import base64
import contextlib
import hashlib
import os
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path

def main():
    base=Path("/fixtures");apk="/usr/local/libexec/tenon-apk.static"
    if not os.path.isfile("/.dockerenv") or not (base/"packages.adb").is_file():raise SystemExit("必须在专用验收容器中运行")
    with tempfile.TemporaryDirectory() as d:
        root=Path(d);(root/"keys").mkdir();(root/"home").mkdir()
        for key in (base/"openwrt-keys").glob("*"):shutil.copyfile(key,root/"keys"/key.name)
        cert=root/"ca.pem";secret=root/"key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost",
            "-addext","subjectAltName=DNS:localhost,IP:127.0.0.1","-keyout",str(secret),"-out",str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        pw=secrets.token_urlsafe(28);expected="Basic "+base64.b64encode(("fixture:"+pw).encode()).decode();events=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                if self.path not in ["/packages.adb","/6in4-29.apk"]:self.send_error(404);return
                if self.headers.get("Authorization")!=expected:
                    events.append(401);self.send_response(401);self.send_header("WWW-Authenticate",'Basic realm="Tenon"')
                    self.send_header("Content-Length","0");self.end_headers();return
                body=(base/self.path[1:]).read_bytes()
                events.append(200);self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
        server=ThreadingHTTPServer(("127.0.0.1",0),Handler);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,secret)
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        loop=threading.Thread(target=server.serve_forever,daemon=True);loop.start()
        try:
            repo=root/"repositories";repo.write_text(f"https://127.0.0.1:{server.server_port}/packages.adb\n")
            args=[apk,"--root",str(root),"--arch","aarch64_generic","--keys-dir",str(root/"keys"),"--repositories-file",str(repo),
                  "--no-cache","--quiet","fetch","--stdout","6in4=29"]
            env={"PATH":os.defpath,"HOME":str(root/"home"),"SSL_CERT_FILE":str(cert)}
            def run(e,pass_fds=()):
                return subprocess.run(args,env=e,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                        timeout=15,pass_fds=pass_fds)
            r=run(env)
            assert r.returncode and 401 in events and 200 not in events,(r.returncode,events)
            expected_sha=hashlib.sha256((base/"6in4-29.apk").read_bytes()).hexdigest()
            blob=("machine 127.0.0.1 login fixture password "+pw+"\n").encode();fd=os.memfd_create("fixture-netrc")
            os.fchmod(fd,0o600);os.write(fd,blob);os.lseek(fd,0,os.SEEK_SET)
            try:
                events.clear();r=run({**env,"NETRC":f"/proc/self/fd/{fd}"},(fd,))
                assert r.returncode==0 and hashlib.sha256(r.stdout).hexdigest()==expected_sha,(r.returncode,events,r.stderr.decode().replace(pw,"[redacted]")[-160:])
                print("tmpfs fd netrc verified; HTTP statuses",events,"package SHA256",expected_sha)
            finally:os.close(fd)
            f=root/"netrc";f.write_bytes(blob);f.chmod(0o600);events.clear();r=run({**env,"NETRC":str(f)})
            assert r.returncode==0 and hashlib.sha256(r.stdout).hexdigest()==expected_sha,(r.returncode,events)
            print("file netrc verified; HTTP statuses",events)
        finally:server.shutdown();loop.join(2);server.server_close()

if __name__=="__main__":main()

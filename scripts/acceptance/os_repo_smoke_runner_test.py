"""Validate the deployment smoke runner without creating live leases or contacting a node."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from importlib.util import spec_from_file_location,module_from_spec

SRC=Path(__file__).with_name("os_repo_docker_native.py")
spec=spec_from_file_location("osrepo_native_cli",SRC);m=module_from_spec(spec);spec.loader.exec_module(m)

class Runner(unittest.TestCase):
    def test_native_five_scoped_clients(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);q=root/"qa";q.mkdir(mode=0o700);kit=root/"keys";kit.mkdir();apk=root/"apk";apk.mkdir()
            token="task_"+"x"*43;prefix="qa-osrepo-dec31";img="sha256:"+"3"*64
            for name in ("repo-key.gpg","repo-key.asc","rpm-key.asc"):(kit/name).write_text("test only")
            for name in ("openwrt-keys","alpine-keys"):
                path=apk/name;path.mkdir();(path/"public").write_text("test only")
            (q/"panel-ca.crt").write_text("test only");(q/"transport").mkdir();(q/"transport/wget-client").write_text("not executed")
            kinds=("debian","ubuntu","rocky","alpine","openwrt")
            data={k:dict(slug=prefix+"-"+k,user="tenon-session",password=token,sha256="b"*64,input="stable/fixture",package="inert",ver="1.0",arch="x86_64",inert_marker=True) for k in kinds}
            meta=dict(run_id=prefix,origin="https://panel.example:18443",images={k:img for k in kinds})
            def write(name,content):
                p=q/name;p.write_text(json.dumps(content));p.chmod(0o600)
            write("qa-run.json",meta);write("leases.json",data)
            for k in kinds:
                command=[str(SRC),str(q),str(kit),str(apk),"--production","--client",k]
                def record(argv,**kwargs):
                    self.assertEqual(argv[:4],["docker","run","--pull=never","--rm"])
                    self.assertIn(img,argv);self.assertNotIn(token," ".join(argv))
                    mount=argv[argv.index("--mount")+1].split(",")[1].split("=",1)[1]
                    files=list(Path(mount).rglob("*")); texts={f.name:f.read_text() for f in files if f.is_file()}
                    self.assertTrue(any("panel.example" in s for s in texts.values()))
                    self.assertTrue(any(token in s for s in texts.values()))
                    self.assertFalse(any("host.docker.internal" in s for s in texts.values()))
                    if k in ('debian','ubuntu'):self.assertIn("dpkg --root=/tmp/apt-test-root --install",argv[-1])
                    if k=="openwrt": self.assertIn("inert",texts)
                    return subprocess.CompletedProcess(argv,0,b"verified test harness\n",b"")
                with patch.object(sys,"argv",command),patch.object(m.subprocess,"run",side_effect=record) as real:
                    m.main();real.assert_called_once()
            # No ordinary repository, HTTP, file visible to other users or unrelated Docker image.
            command=[str(SRC),str(q),str(kit),str(apk),"--production","--client","debian"]
            with patch.object(sys,"argv",command),patch.object(m.subprocess,"run") as real:
                for bad in ("http://panel.example","https://u:p@panel.example","https://panel.example/x"):
                    write("qa-run.json",dict(meta,origin=bad))
                    with self.assertRaises(ValueError):m.main()
                write("qa-run.json",meta);data["debian"]["slug"]="existing-production";write("leases.json",data)
                with self.assertRaises(ValueError):m.main()
                (q/"leases.json").chmod(0o640)
                with self.assertRaises(ValueError):m.main()
                real.assert_not_called()

if __name__=="__main__":unittest.main()

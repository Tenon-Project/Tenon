import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    request = json.load(sys.stdin)
    root = Path(tempfile.mkdtemp(dir="/tmp"))
    for path, content in request["files"].items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(base64.b64decode(content, validate=True))
    with tempfile.TemporaryFile(dir="/tmp") as stdout, tempfile.TemporaryFile(dir="/tmp") as stderr:
        completed = subprocess.run(
            [sys.executable, "-I", "-"], cwd=root, input=request["code"].encode(),
            stdout=stdout, stderr=stderr, check=False,
        )
        def tail(stream):
            length = stream.tell()
            stream.seek(max(0, length - 65536))
            return stream.read().decode(errors="replace")
        result = {"exit_code": completed.returncode, "stdout": tail(stdout), "stderr": tail(stderr)}
    if not completed.returncode and request["output"]:
        path = root / request["output"]
        if not path.is_file() or not path.resolve().is_relative_to(root) or path.is_symlink():
            raise ValueError("Missing or invalid output file")
        with path.open("rb") as stream:
            data = stream.read(request["max_bytes"] + 1)
        if len(data) > request["max_bytes"]:
            raise ValueError("Output exceeds workspace limit")
        result["data"] = base64.b64encode(data).decode("ascii")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()

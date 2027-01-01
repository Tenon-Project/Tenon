import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def document(path, options, output):
    if path.suffix.lower() != ".pdf":
        subprocess.run([
            "libreoffice", "-env:UserInstallation=file:///tmp/lo-profile", "--headless", "--norestore",
            "--convert-to", "pdf", "--outdir", str(output), str(path),
        ], check=True, stdout=subprocess.DEVNULL)
        path = output / (path.stem + ".pdf")
    info = subprocess.check_output(["pdfinfo", str(path)]).decode("utf-8", "replace")
    count = int(re.search(r"(?m)^Pages:\s+(\d+)", info)[1])
    page = options["page"]
    if not 1 <= page <= count:
        raise ValueError(f"Page {page} is outside the document range 1..{count}")
    subprocess.run([
        "pdftoppm", "-singlefile", "-png", "-f", str(page), "-l", str(page), "-scale-to",
        str(options["width"]), str(path), str(output / "page"),
    ], check=True)
    return (output / "page.png").read_bytes(), {"page": page, "page_count": count}


def browser(path, options):
    to_browser, writer = os.pipe()
    reader, from_browser = os.pipe()
    def pipes():
        os.dup2(to_browser, 3)
        os.dup2(from_browser, 4)

    process = subprocess.Popen([
        "chromium-headless-shell", "--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
        "--disable-background-networking", "--remote-debugging-pipe", "--user-data-dir=/tmp/browser",
        "about:blank",
    ], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        pass_fds=(to_browser, writer, from_browser), preexec_fn=pipes)
    os.close(to_browser)
    os.close(from_browser)
    sequence = 0
    session = None
    pending = bytearray()
    errors = []
    loaded = set()

    def receive():
        while b"\x00" not in pending:
            chunk = os.read(reader, 65536)
            if not chunk or len(pending) > 16 * 1024 * 1024:
                raise ValueError("Browser response unavailable or too large")
            pending.extend(chunk)
        data, _, rest = pending.partition(b"\x00")
        pending[:] = rest
        reply = json.loads(data)
        if reply.get("method") == "Page.lifecycleEvent" and reply["params"]["name"] == "load":
            loaded.add(reply["params"]["loaderId"])
        if reply.get("method") == "Runtime.exceptionThrown":
            errors.append(reply["params"]["exceptionDetails"]["text"])
        return reply

    def call(method, **params):
        nonlocal sequence
        sequence += 1
        request = {"id": sequence, "method": method, "params": params}
        if session:
            request["sessionId"] = session
        packet = json.dumps(request).encode() + b"\x00"
        while packet:
            packet = packet[os.write(writer, packet):]
        while True:
            response = receive()
            if response.get("id") == sequence:
                if "error" in response:
                    raise ValueError(response["error"]["message"])
                return response["result"]

    try:
        target = call("Target.createTarget", url="about:blank")
        session = call("Target.attachToTarget", targetId=target["targetId"], flatten=True)["sessionId"]
        call("Page.enable")
        call("Page.setLifecycleEventsEnabled", enabled=True)
        call("Runtime.enable")
        call("Emulation.setDeviceMetricsOverride", width=options["width"], height=options["height"],
             deviceScaleFactor=1, mobile=options["width"] < 600)
        call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": options["theme"]}])
        nav = call("Page.navigate", url=path.as_uri())
        if nav.get("errorText"):
            raise ValueError("The browser could not open this file")
        while nav["loaderId"] not in loaded:
            receive()
        for selector in options["click"]:
            root = call("DOM.getDocument")["root"]["nodeId"]
            node = call("DOM.querySelector", nodeId=root, selector=selector)["nodeId"]
            if not node:
                raise ValueError("Click target not found: " + selector)
            call("DOM.scrollIntoViewIfNeeded", nodeId=node)
            box = call("DOM.getBoxModel", nodeId=node)["model"]["content"]
            x, y = sum(box[::2]) / 4, sum(box[1::2]) / 4
            for kind in ("mousePressed", "mouseReleased"):
                call("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)
        metrics = call("Runtime.evaluate", expression="""(async () => {
          await document.fonts.ready
          await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))
          const root = document.documentElement
          return {
            title: document.title,
            width: innerWidth, height: innerHeight,
            scroll_width: root.scrollWidth, scroll_height: root.scrollHeight,
            horizontal_overflow: root.scrollWidth > innerWidth,
            missing_images: [...document.images].filter(i => !i.naturalWidth).length,
            clipped_elements: [...document.querySelectorAll('body *')].filter(el =>
              el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1 &&
              ['hidden','clip'].includes(getComputedStyle(el).overflowX)
            ).map(el => el.id || el.tagName)
          }
        })()""", returnByValue=True, awaitPromise=True)["result"]["value"]
        png = base64.b64decode(call("Page.captureScreenshot", format="png")["data"], validate=True)
        return png, {**metrics, "runtime_errors": errors, "clicks": len(options["click"])}
    finally:
        os.close(writer)
        os.close(reader)
        if process.poll() is None:
            process.kill()
        process.wait()


def main():
    request = json.load(sys.stdin)
    root = Path(tempfile.mkdtemp())
    for name, content in request["files"].items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(base64.b64decode(content, validate=True))
    path = root / request["path"]
    if path.suffix.lower() in (".htm", ".html"):
        picture, metrics = browser(path, request)
    else:
        picture, metrics = document(path, request, Path(tempfile.mkdtemp()))
    if len(picture) > request["max_bytes"]:
        raise ValueError("Rendered page exceeds the image limit. Reduce the viewport size.")
    print(json.dumps({"image": base64.b64encode(picture).decode(), "metrics": metrics}))


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError) as error:
        print(json.dumps({"error": str(error)[:1024]}))

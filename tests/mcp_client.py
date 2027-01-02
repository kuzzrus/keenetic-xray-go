"""Integration smoke test: python tests/mcp_client.py <path-to-keenetic-xray>.
Requires mcp>=1.12,<2. Does not use any existing router config, ndmc or Telegram.
"""

import asyncio
import base64
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client


async def check(root, exe):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = dict(os.environ, KEENETIC_XRAY_CONFIG=str(root / "config.json"))
    url = f"http://127.0.0.1:{port}/mcp"

    def control(*args):
        return subprocess.check_output(
            [exe, "mcp", *args], env=env, timeout=10
        ).decode()

    control("port", str(port))
    control("token")
    token = (root / "mcp" / "local-token").read_text().strip()
    assert token not in control("on")
    target = root / "trial.txt"
    target.write_bytes(b"before")
    for step in ("restart", "revoke"):
        with subprocess.Popen([exe, "internal", "mcp-serve"], env=env) as worker:
            try:
                for _ in range(50):
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=.2):
                            break
                    except OSError:
                        time.sleep(.1)
                control("test")
                async with streamablehttp_client(
                    url, headers={"Authorization": "Bearer " + token}
                ) as (reader, writer, _):
                    async with ClientSession(reader, writer) as client:
                        init = await client.initialize()
                        tools = await client.list_tools()
                        assert len(tools.tools) >= 11
                        print(init.protocolVersion, len(tools.tools), "tools")
                        if step == "restart":
                            args = {"path": str(target), "data": base64.b64encode(b"after").decode()}
                            req = await client.call_tool("file_write", args)
                            assert req.isError and target.read_bytes() == b"before"
                            code = re.search(r"ID ([A-Za-z0-9_-]+) SHA-256", req.content[0].text)
                            assert code and code[1] in control("status")
                            control("approve", code[1])
                            result = await client.call_tool("file_write", args)
                            assert not result.isError and target.read_bytes() == b"after"
                            tx = json.loads(result.content[0].text)["transaction"]
                        else:
                            result = await client.call_tool("rollback", {"id": tx})
                            assert not result.isError and target.read_bytes() == b"before"
                control(step)
                assert worker.wait(timeout=8) == 0
            finally:
                if worker.poll() is None:
                    worker.terminate()
    assert not (root / "mcp" / "local-token").exists()
    assert token not in (root / "mcp" / "audit.log").read_text()
    print("Owner approval, file transfer, restart, restore and revocation OK")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(check(Path(tmp), str(Path(sys.argv[1]).resolve())))

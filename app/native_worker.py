"""Local execution boundary, not a filesystem security boundary."""
import asyncio
import os
import signal
import tempfile

MAX_OUTPUT = 256 * 1024

async def execute(model: str, prompt: str, timeout: float = 90):
    env = {k: v for k, v in os.environ.items() if k in (
        "PATH", "HOME", "CODEX_HOME", "LANG", "SSL_CERT_FILE", "SSL_CERT_DIR"
    )}
    with tempfile.TemporaryDirectory(prefix="codex-worker-") as cwd:
        proc = await asyncio.create_subprocess_exec(
            "codex", "exec", "--sandbox", "read-only", "--skip-git-repo-check",
            "-m", model, "-", cwd=cwd, env=env, start_new_session=True,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        async def exchange():
            proc.stdin.write(("Answer in text only. Do not use tools or access files.\n" + prompt).encode())
            await proc.stdin.drain()
            proc.stdin.close()
            output = bytearray()
            while chunk := await proc.stdout.read(8192):
                if len(output) + len(chunk) > MAX_OUTPUT:
                    raise RuntimeError("Worker output limit exceeded")
                output.extend(chunk)
            if await proc.wait():
                raise RuntimeError("Worker failed")
            return output.decode(errors="replace")[:8000]
        try:
            return await asyncio.wait_for(exchange(), timeout)
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await proc.wait()

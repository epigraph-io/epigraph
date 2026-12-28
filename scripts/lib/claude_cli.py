"""Shared Claude CLI helper for all EpiGraph Python scripts.

Uses the claude CLI with OAuth (Max subscription). Never use the Anthropic SDK
directly -- OAuth was painful to set up and is prepaid.

Pattern: start the CLI with an allow-listed environment (claude_cli_env), use
--output-format json, parse the {"type":"result","result":"..."} envelope.

A script whose prompt quotes claim, paper or evidence text calls
claude_cli_text (or claude_cli_call with NO_TOOLS_ARGS): anyone who can publish
a claim writes part of that prompt, so the model must hold no tool.
"""

import asyncio
import json
import os
import re
import shutil
import subprocess

# Flags that leave the CLI no tool and no customisation, for pure text-in,
# JSON-out calls:
# - `--tools ""` disables every built-in tool;
# - `--strict-mcp-config` with no `--mcp-config` loads no MCP server, so a
#   prompt cannot reach an MCP server configured for the calling user (such
#   as an EpiGraph one);
# - `--safe-mode` loads no CLAUDE.md, plugin, hook, skill or custom agent, so
#   the model's context does not depend on the directory the caller runs
#   from, and no user hook sees the prompt. Auth works as usual.
# A CLI too old to know a flag fails the call (it does not silently drop it).
NO_TOOLS_ARGS = ("--tools", "", "--strict-mcp-config", "--safe-mode")

# The only variables the CLI is started with: what it needs to find its login,
# its locale, its temporary directory and the network. An allow-list, so a
# credential under any name (a database URL, PGPASSWORD, a signing key) stays
# out. ANTHROPIC_API_KEY is left out on purpose (OAuth only, see above).
CLI_ENV_NAMES = frozenset({
    "HOME", "PATH", "USER", "LOGNAME", "SHELL", "TERM", "TZ", "LANG", "LANGUAGE",
    "TMPDIR", "TMP", "TEMP",
    "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_OAUTH_TOKEN",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR",
})
CLI_ENV_PREFIXES = ("LC_", "XDG_")


def claude_cli_env(environ=None) -> dict[str, str]:
    """The Claude CLI's environment: the allow-listed variables of `environ`
    (default: this process's), and nothing else. Names match in any case, as
    proxy variables are often lower-case.

    Not a boundary on its own: a process of the same user can read its
    parent's environment. NO_TOOLS_ARGS is what leaves the model nothing to
    read it with.
    """
    environ = os.environ if environ is None else environ
    return {
        k: v for k, v in environ.items()
        if k.upper() in CLI_ENV_NAMES or k.upper().startswith(CLI_ENV_PREFIXES)
    }


def _command(model: str | None, extra_args) -> list[str]:
    claude_bin = shutil.which("claude")
    if not claude_bin:
        raise RuntimeError("claude CLI not found on PATH")
    cmd = [claude_bin, "-p", "--output-format", "json", "--max-turns", "1"]
    if model:
        cmd.extend(["--model", model])
    cmd.extend(extra_args or ())
    return cmd


def _reported_error(envelope: dict) -> str:
    """What the envelope of a failed call may add to an error message.

    Never `result`: it is the model's answer, or a message that can repeat the
    prompt, and callers print what is raised here. The CLI's own `subtype` is
    shown when it is one plain word, `api_error_status` when it is a number.
    """
    parts = []
    subtype = envelope.get("subtype")
    if isinstance(subtype, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", subtype):
        parts.append(subtype)
    status = envelope.get("api_error_status")
    if isinstance(status, int) and not isinstance(status, bool):
        parts.append(f"status {status}")
    result = envelope.get("result")
    if isinstance(result, str):
        parts.append(f"{len(result)} characters of text not shown")
    return ", ".join(parts) or "no detail"


def _result_text(stdout: str, stderr: str, returncode: int | None) -> str:
    """The answer text of the CLI's JSON envelope, without markdown fences."""
    output = stdout.strip() or stderr.strip()
    if not output:
        raise RuntimeError(f"claude CLI produced no output (exit {returncode})")

    envelope = json.loads(output)
    if not isinstance(envelope, dict):
        raise RuntimeError("claude CLI output is not a result envelope")
    if envelope.get("is_error"):
        raise RuntimeError(
            f"claude CLI error (exit {returncode}): {_reported_error(envelope)}")

    # A null result is no answer, as a missing one is.
    result_text = envelope.get("result")
    if result_text is None:
        result_text = ""
    if not isinstance(result_text, str):
        raise RuntimeError(f"claude CLI result is a {type(result_text).__name__}, not text")
    if result_text.startswith("```"):
        result_text = re.sub(r"^```(?:json)?\n?", "", result_text)
        result_text = re.sub(r"\n?```$", "", result_text)
    return result_text.strip()


def claude_cli_text(prompt: str, timeout_secs: int = 120, model: str | None = None) -> str:
    """Send `prompt` to a Claude CLI that holds no tool; return its answer text.

    The call for prompts that quote text somebody else wrote. It always passes
    NO_TOOLS_ARGS and claude_cli_env, and no argument relaxes either. The
    prompt goes on stdin, so it is not in the process list.

    Raises RuntimeError when the CLI is missing, times out, fails or answers
    nothing, and ValueError when its output is not JSON. No message holds the
    answer's text.
    """
    cmd = _command(model, NO_TOOLS_ARGS)
    try:
        proc = subprocess.run(cmd, input=prompt, capture_output=True, text=True,
                              timeout=timeout_secs, env=claude_cli_env(), check=False)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f"claude CLI timed out after {timeout_secs}s") from e
    text = _result_text(proc.stdout, proc.stderr, proc.returncode)
    if proc.returncode != 0:
        raise RuntimeError(f"claude CLI exit {proc.returncode}: "
                           f"{len(text)} characters of text not shown")
    if not text:
        raise RuntimeError("claude CLI returned an empty answer")
    return text


async def claude_cli_call(
    prompt: str,
    timeout_secs: int = 90,
    model: str | None = None,
    extra_args: list[str] | tuple[str, ...] | None = None,
) -> str:
    """Call claude CLI and return the result text.

    `extra_args` are appended to the command line after the base flags (for
    example NO_TOOLS_ARGS).

    Raises RuntimeError if claude is not found or the call fails/times out.
    """
    proc = await asyncio.create_subprocess_exec(
        *_command(model, extra_args),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=claude_cli_env(),
    )
    stdout, stderr = await asyncio.wait_for(
        proc.communicate(input=prompt.encode()),
        timeout=timeout_secs,
    )

    return _result_text(stdout.decode(), stderr.decode(), proc.returncode)

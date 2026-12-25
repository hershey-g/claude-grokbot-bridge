"""Login-local CLI operations. Never forward diagnostics or raw event streams."""

import errno
import json
import os
import pty
import re
import selectors
import signal
import subprocess
import termios
import threading
import time
import uuid
from contextlib import ExitStack, suppress
from pathlib import Path

from .exclude import cwd_allowed, is_excluded, path_excluded
from .redact import redact, redact_obj

ID = r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}"
CLAUDE = "https://claude.ai/code/"
LINK = re.compile(r"https://claude\.ai/(?:code|session)/" + ID + r"(?=\s|$|\x1b)")
CLOUD_LINK = re.compile(
    r"https://claude\.ai/code/(?P<id>(?:session|cse)_[A-Za-z0-9][A-Za-z0-9_-]{0,119})"
    r"(?=[?\s\x1b\x07]|$)"
)
ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
CURSOR_ROW = re.compile(r"\x1b\[[0-9;]*[ABEFHdf]")
CURSOR_COLUMN = re.compile(r"\x1b\[[0-9;]*[CG`]")
# Claude can move the cursor over spaces instead of writing them.
TRUST_QUESTION = (
    r"(?:Trust\s*this\s*(?:folder|repository)\s*\?"
    r"|Quick\s*safety\s*check:\s*is\s*this\s*a\s*project\s*you\s*created"
    r"\s*or\s*one\s*you\s*trust\s*\?)"
)
TRUST_CHOICE = r"Yes,\s*I\s*trust\s*this\s*(?:folder|repository)\b"
TRUST_TEXT = re.compile(rf"{TRUST_QUESTION}|{TRUST_CHOICE}", re.IGNORECASE)
# The dialog puts its question and its answers on their own lines. Quoted text does not.
TRUST_DIALOG = re.compile(
    r"^[^\w\"'`\u2018\u201c\n]*(?:\d+[.)]\s*)?"
    rf"(?:{TRUST_QUESTION}[^\S\n]*[|\u2500-\u259f]?[^\S\n]*\n|{TRUST_CHOICE})",
    re.IGNORECASE | re.MULTILINE,
)
LIMIT = 1024 * 1024
CODEX_UPGRADE = "install Codex CLI >= 0.175.0 for cloud support"
CLI_FAILED = "CLI failed; check login and environment"
CLI_MISSING = "cannot launch agent CLI; check worker PATH"
CLI_TIMEOUT = "CLI timed out"
SIGN_IN = "cloud requires CLI sign-in"
INTERACTIVE = "cloud requires an interactive terminal"
NO_CLOUD_LINK = "Claude CLI returned no cloud session link"
NO_CLOUD_ACK = "Claude CLI did not confirm delivery to the cloud session"
FOLDER_NOT_TRUSTED = "folder not trusted by Claude yet: choose a trusted folder"
FOLDER_REQUIRED = "choose a folder: no repository was given"
CLOUD_TURN_FAILED = "cloud turn failed"
CLI_DIAGNOSTICS = (
    (SIGN_IN, r"not (?:logged|signed) in|must be (?:logged|signed) in|"
              r"requires (?:a .+? )?(?:sign[- ]in|login|logged.in)|"
              r"(?:run|use) [`'\" ]*(?:claude auth login|codex login)|"
              r"(?:please|must) (?:log|sign) in|authentication required"),
    (INTERACTIVE, r"requires an interactive terminal|stdout is not a tty"),
    ("cloud sessions are disabled by organization policy",
     r"disabled by (?:your )?organization|allow_remote_sessions"),
    ("cloud session is unavailable or archived",
     r"session (?:not found|is archived)|(?:could not|failed to) find (?:the )?session"),
    ("cloud environment is unavailable",
     r"(?:no|not a) (?:cloud )?environment|environment (?:not found|is unavailable)"),
    ("current branch is unavailable on GitHub", r"branch .{1,256} is not on github"),
)
TOOLS = {
    "claude_cloud_start",
    "claude_cloud_steer",
    "codex_cloud_start",
    "codex_cloud_resume",
    "claude_remote_start",
    "claude_remote_status",
    "claude_remote_list",
    "claude_remote_stop",
}
SAFE_ERRORS = {
    CODEX_UPGRADE, CLI_FAILED, CLI_MISSING, CLI_TIMEOUT, NO_CLOUD_LINK, NO_CLOUD_ACK,
    CLOUD_TURN_FAILED, FOLDER_NOT_TRUSTED, FOLDER_REQUIRED,
    *(message for message, _ in CLI_DIAGNOSTICS),
    "working directory outside the allowed folders", "excluded CLI profile",
    "CLI did not stop", "CLI output too large", "invalid session or environment ID",
    "invalid cloud prompt", "excluded result", "stop a managed session first",
    "unknown managed session", "choose one reattach option", "invalid remote name",
    "invalid remote option", "unapproved settings file", "unconfigured worker",
    "cloud tools are off on this worker", "session worker unavailable",
    "worker refused the session operation", "send is disabled for this worker",
    "cloud tools require X-Session-Bridge-Send-Token",
}


def cli_error(output, fallback=CLI_FAILED):
    for message, pattern in CLI_DIAGNOSTICS:
        if re.search(pattern, output, re.IGNORECASE):
            return message
    return fallback


def safe_result(data, credentials):
    """Redact free text and check link components separately from the domain."""
    safe = redact_obj(data, credentials)

    # Codex task IDs contain a public 32-hex suffix that resembles a secret.
    def task_id(value):
        return (
            isinstance(value, str)
            and re.fullmatch(r"task_[0-9a-f]{32}", value)
            and not any(secret in value for secret in credentials)
        )

    if task_id(data.get("session_id")):
        safe["session_id"] = data["session_id"]
    if "sessions" in data:
        safe["sessions"] = [safe_result(row, credentials) for row in data["sessions"]]
    url = data.get("url")
    if url:
        if (
            not isinstance(url, str)
            or not re.fullmatch(
                r"https://(?:claude\.ai/(?:code|session)|chatgpt\.com|chat\.openai\.com)/[A-Za-z0-9_/-]+",
                url,
            )
            or path_excluded(url)
            or any(secret in url for secret in credentials)
        ):
            safe["url"] = None
        elif all(
            task_id(part) or redact(part, credentials) == part
            for part in url.split("/")
        ):
            safe["url"] = url
        else:
            safe["url"] = None
    return safe


def identifier(value):
    if (
        not isinstance(value, str)
        or not re.fullmatch(ID, value)
        or path_excluded(value)
    ):
        raise ValueError("invalid session or environment ID")
    return value


def directory(value, repos):
    if value is None and repos:
        value = repos[0]
    if (
        not value
        or not value.isprintable()
        or ".." in Path(value).parts
        or not os.path.isabs(value)
        or not cwd_allowed(value, repos)
        or not os.path.isdir(value)
    ):
        raise ValueError("working directory outside the allowed folders")
    return os.path.realpath(value)


def launch(argv, cwd, remote=False, terminal=None):
    env = {
        k: os.environ[k]
        for k in ("PATH", "HOME", "USER", "LANG", "CLAUDE_CONFIG_DIR", "CODEX_HOME")
        if k in os.environ
    }
    if path_excluded(
        *env.values(),
        *(
            os.path.realpath(env[k])
            for k in ("HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME")
            if k in env
        ),
    ):
        raise ValueError("excluded CLI profile")
    try:
        return subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            start_new_session=True,
            stdin=subprocess.DEVNULL if terminal is None else terminal,
            stdout=subprocess.PIPE if terminal is None else terminal,
            stderr=subprocess.STDOUT if remote or terminal is not None else subprocess.PIPE,
        )
    except OSError:
        raise ValueError(CLI_MISSING) from None


def terminate(proc):
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            with suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                raise ValueError("CLI did not stop") from None
        except ProcessLookupError:
            proc.poll()


def stop_group(proc):
    try:
        terminate(proc)
    finally:
        # The CLI can exit before children it started in its own process group.
        # Call this only right after a run: once the group is empty its ID can be reused.
        with suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)


def cloud_link(output, prompt):
    for match in CLOUD_LINK.finditer(output):
        if match.group("id") not in prompt:
            return match
    return None


def prompt_echo(prompt):
    """Match the whole prompt however the terminal wrapped, spaced or boxed it."""
    if not TRUST_TEXT.search(prompt):
        return None  # Its echo cannot look like the dialog, so remove nothing.
    gap = r"[\s|\u2500-\u259f]"
    return re.compile(f"{gap}*".join(map(re.escape, re.sub(gap, "", prompt))))


def asks_for_trust(output, echo):
    text = CURSOR_COLUMN.sub(" ", CURSOR_ROW.sub("\n", output))
    text = ANSI_ESCAPE.sub("", text).replace("\r", "")
    if echo:
        text = echo.sub("prompt", text)
    return bool(TRUST_DIALOG.search(text))


def run(argv, cwd, timeout=120, *, cloud_start_prompt=None):
    with ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        output = bytearray()
        errors = bytearray()
        echo = prompt_echo(cloud_start_prompt) if cloud_start_prompt is not None else None
        if cloud_start_prompt is None:
            proc = launch(argv, cwd)
            stack.enter_context(proc.stdout)
            stack.enter_context(proc.stderr)
            stack.callback(stop_group, proc)
            selector.register(proc.stdout.fileno(), selectors.EVENT_READ, output)
            selector.register(proc.stderr.fileno(), selectors.EVENT_READ, errors)
        else:
            try:
                master, slave = pty.openpty()
                stack.callback(os.close, master)
                try:
                    termios.tcsetwinsize(slave, (24, 160))
                    proc = launch(argv, cwd, terminal=slave)
                    stack.callback(stop_group, proc)
                finally:
                    os.close(slave)
            except OSError:
                raise ValueError(INTERACTIVE) from None
            selector.register(master, selectors.EVENT_READ, output)

        end = time.monotonic() + timeout
        try:
            while selector.get_map():
                left = end - time.monotonic()
                if left <= 0 or not (ready := selector.select(left)):
                    raise ValueError(CLI_TIMEOUT)
                for key, _ in ready:
                    try:
                        chunk = os.read(key.fd, 16384)
                    except OSError as exc:
                        if cloud_start_prompt is None or exc.errno != errno.EIO:
                            raise
                        chunk = b""  # Linux PTY EOF after the slave closes.
                    if not chunk:
                        selector.unregister(key.fd)
                        continue
                    key.data.extend(chunk)
                    if len(output) + len(errors) > LIMIT:
                        raise ValueError("CLI output too large")
                if cloud_start_prompt is not None:
                    captured = output.decode(errors="replace")
                    if asks_for_trust(captured, echo):
                        raise ValueError(FOLDER_NOT_TRUSTED)
                    link = cloud_link(captured, cloud_start_prompt)
                    if link and link.end() < len(captured) and proc.poll() is None:
                        return captured
            if proc.wait(timeout=max(0, end - time.monotonic())):
                diagnostic = (errors + b"\n" + output).decode(errors="replace")
                raise ValueError(cli_error(diagnostic))
        except subprocess.TimeoutExpired:
            raise ValueError(CLI_TIMEOUT) from None
        return output.decode(errors="replace")


def check_codex(cwd):
    version = run(["codex", "--version"], cwd, 5).strip()
    match = re.fullmatch(
        r"(?:codex(?:-cli)? )?(\d{1,5})\.(\d{1,5})\.(\d{1,5})", version
    )
    if not match or tuple(map(int, match.groups())) < (0, 175, 0):
        raise ValueError(CODEX_UPGRADE)


def parse_codex(output, sid):
    result = {"status": "submitted"}
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(event, dict):
            continue
        kind = event.get("type")
        if kind in ("error", "turn.failed") or event.get("is_error"):
            raise ValueError(cli_error(line, CLOUD_TURN_FAILED))
        sid = event.get("thread_id") or event.get("session_id") or sid
        if event.get("status") in (
            "queued",
            "running",
            "completed",
            "failed",
            "cancelled",
        ):
            result["status"] = event["status"]
        url = event.get("url") or event.get("session_url")
        if isinstance(url, str) and re.fullmatch(
            r"https://(?:chatgpt\.com|chat\.openai\.com)/[A-Za-z0-9_/-]+", url
        ):
            result["url"] = url
        item = event.get("item")
        if (
            kind == "item.completed"
            and isinstance(item, dict)
            and item.get("type") == "agent_message"
        ):
            result["message"] = item.get("text")
        if kind == "result":
            result["message"] = event.get("result")
        if kind in ("turn.completed", "result"):
            result["status"] = "completed"
    result["session_id"] = identifier(sid)
    if not isinstance(result.get("message"), str):
        result.pop("message", None)
    return result


def parse_claude_steer(output, sid):
    try:
        event = json.loads(output)
    except (ValueError, RecursionError):
        raise ValueError(cli_error(output, NO_CLOUD_ACK)) from None
    if not isinstance(event, dict):
        raise ValueError(NO_CLOUD_ACK)
    if event.get("ok") is False:
        raise ValueError(cli_error(output, CLOUD_TURN_FAILED))
    url = event.get("url")
    link = CLOUD_LINK.match(url) if isinstance(url, str) else None
    if (
        event.get("ok") is not True
        or event.get("session_id") != sid
        or not link
        or link.group("id") != sid
    ):
        raise ValueError(NO_CLOUD_ACK)
    return {"session_id": sid, "url": CLAUDE + sid, "status": "queued"}


def cloud(cwd, claude, prompt, env_id=None, session_id=None):
    if (
        not prompt.strip()
        or len(prompt) > 8000
        or not prompt.isprintable()
        or prompt.lstrip().startswith(("-", "!", "/"))
        or prompt.strip().casefold() in {"exit", "quit", ":q", ":q!", ":wq", ":wq!"}
        or is_excluded(prompt)
    ):
        raise ValueError("invalid cloud prompt")
    sid = None
    if session_id is not None:
        sid = identifier(session_id.removeprefix(CLAUDE) if claude else session_id)
    env = (
        []
        if env_id is None
        else ["--environment" if claude else "--env", identifier(env_id)]
    )
    if claude:
        if sid:
            argv = ["claude", "-p", prompt, "--cloud", sid, "--output-format", "json"]
            return parse_claude_steer(run(argv + env, cwd), sid)
        argv = ["claude", "--cloud", prompt] + env
        output = run(argv, cwd, cloud_start_prompt=prompt)
        link = cloud_link(output, prompt)
        if not link:
            raise ValueError(cli_error(output, NO_CLOUD_LINK))
        sid = identifier(link.group("id"))
        return {"session_id": sid, "url": CLAUDE + sid, "status": "submitted"}

    check_codex(cwd)
    argv = (
        ["codex", "exec"]
        + (["resume"] if sid else [])
        + ["--cloud", "--json"]
        + env
        + ([sid] if sid else [])
        + ["--", prompt]
    )
    return parse_codex(run(argv, cwd), sid)


class Remote:
    def __init__(self, argv, cwd):
        self.proc = launch(argv, cwd, True)
        self.url = None
        self.cwd = cwd
        self.ready = threading.Event()
        threading.Thread(target=self.drain, daemon=True).start()

    def drain(self):
        tail = b""
        with self.proc.stdout as pipe:
            while chunk := pipe.read1(8192):
                tail = (tail + chunk)[-16384:]
                # A pipe read can split the session ID mid-link.
                text = tail.decode(errors="replace")
                link = LINK.search(text)
                if not self.url and link and link.end() < len(text):
                    self.url = link.group()
                    self.ready.set()
            if not self.url and (link := LINK.search(tail.decode(errors="replace"))):
                self.url = link.group()
        self.ready.set()

    def info(self, key, repos):
        return {
            "handle": key,
            "status": "running" if self.proc.poll() is None else "exited",
            "url": self.url if cwd_allowed(self.cwd, repos) else None,
        }


class Service:
    def __init__(self, cfg):
        self.cfg = cfg
        self.jobs = {}
        self.lock = threading.Lock()

    def call(self, tool, **args):
        if "_cloud_" in tool:
            cwd = args.pop("cwd", None)
            if cwd is None and tool == "claude_cloud_start":
                raise ValueError(FOLDER_REQUIRED)
            cwd = directory(cwd, self.cfg.allowed_repos)
            claude = tool.startswith("claude")
            data = cloud(cwd, claude, **args)
        else:
            with self.lock:
                data = self.remote(tool, **args)
        if is_excluded(str(data)):
            raise ValueError("excluded result")
        if tool in ("codex_cloud_start", "codex_cloud_resume"):
            data["warning"] = (
                "Codex --cloud sessions cannot use the local Grok Bot MCP connector override "
                "or report back automatically. Check the session directly in Codex."
            )
        result = safe_result(data, self.cfg.credentials)
        if "message" in result:
            result["message"] = result["message"][:16000]
        return result

    def remote(self, tool, handle=None, **args):
        if tool == "claude_remote_list":
            return {
                "sessions": [
                    job.info(key, self.cfg.allowed_repos)
                    for key, job in self.jobs.items()
                ]
            }
        if tool == "claude_remote_start":
            if len(self.jobs) >= 16:
                raise ValueError("stop a managed session first")
            cwd = directory(args.pop("cwd"), self.cfg.allowed_repos)
            argv = remote_args(self.cfg, **args)
            handle = str(uuid.uuid4())
            job = Remote(argv, cwd)
            self.jobs[handle] = job
            job.ready.wait(2)
        job = self.jobs.get(identifier(handle))
        if not job:
            raise ValueError("unknown managed session")
        if tool == "claude_remote_stop":
            terminate(job.proc)
            del self.jobs[handle]
        return job.info(handle, self.cfg.allowed_repos)


def remote_args(
    cfg,
    session_id=None,
    continue_session=False,
    name=None,
    session_name_prefix=None,
    spawn=None,
    permission_mode=None,
    settings=None,
):
    argv = ["claude", "remote-control"]
    if continue_session:
        if session_id is not None:
            raise ValueError("choose one reattach option")
        argv.append("--continue")
    if session_id is not None:
        argv += ["--session-id", identifier(session_id)]
    for flag, value in (
        ("--name", name),
        ("--remote-control-session-name-prefix", session_name_prefix),
    ):
        if value is not None:
            if not re.fullmatch(
                r"[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,79}", value
            ) or path_excluded(value):
                raise ValueError("invalid remote name")
            argv += [flag, value]
    for flag, value, choices in (
        ("--spawn", spawn, ("same-dir", "worktree", "session")),
        ("--permission-mode", permission_mode, ("default", "plan", "acceptEdits")),
    ):
        if value is not None:
            if value not in choices:
                raise ValueError("invalid remote option")
            argv += [flag, value]
    if settings is not None:
        path = Path(settings)
        if (
            settings != cfg.remote_settings
            or not path.is_absolute()
            or path.suffix != ".json"
            or os.path.realpath(settings) != settings
            or not path.is_file()
            or path_excluded(settings)
        ):
            raise ValueError("unapproved settings file")
        directory(str(path.parent), cfg.allowed_repos)
        argv += ["--settings", settings]
    return argv
